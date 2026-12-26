// SPDX-License-Identifier: Apache-2.0

//! Versioned elevated-setup discovery and read-back.

pub(crate) mod pinned;
pub(crate) mod protocol;
pub(crate) mod state;
pub(crate) mod state_path;
pub(crate) mod verification;

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::capability::state::CapabilityState;
use crate::capability::store::{CapabilityStateStore, CapabilityStateStoreError};
use crate::config::{
    CommandRunnerSource, SetupHelperSource, WindowsSetupConfig, WindowsStateDirectorySource,
};
use crate::error::WindowsSetupError;
use crate::filesystem::acl::FilesystemAclEnforcement;
use crate::filesystem::path::ValidatedPath;
use crate::runner::installation::COMMAND_RUNNER_NAME;
use crate::setup::protocol::{
    MAX_SETUP_MESSAGE_BYTES, SETUP_HELPER_NAME, SETUP_PROTOCOL_VERSION, SetupMessageReadError,
    SetupOperation, SetupOutcome, SetupRequest, SetupResponse, read_bounded_message,
};
use crate::setup::state::{SETUP_STATE_VERSION, SetupMarker, WindowsSetupTarget};
use crate::setup::verification::Verification;

/// Current on-disk Windows setup contract version.
pub const WINDOWS_SETUP_VERSION: u32 = SETUP_STATE_VERSION;

const RESOURCES_DIRNAME: &str = "cageforge-resources";

/// Current state of elevated Windows provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsSetupStatus {
    /// No setup marker exists at the selected location.
    Missing {
        /// Expected marker path.
        marker_path: PathBuf,
    },
    /// A marker exists but is not valid for this crate or signed-in user.
    Stale {
        /// Existing marker path.
        marker_path: PathBuf,
        /// Exact mismatch.
        reason: WindowsSetupStaleReason,
    },
    /// Marker and native account state passed read-back.
    Ready(Box<WindowsSetupDetails>),
}

/// Persistent filesystem state. Reading statistics never starts recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSetupStats {
    /// Length of the primary SQLite file in bytes.
    pub database_bytes: u64,
    /// Number of distinct objects with saved permissions.
    pub objects: usize,
    /// Project associations, ordered by ID.
    pub projects: Vec<WindowsProject>,
    /// An imported journal needs full cleanup before selective pruning.
    pub unassigned: bool,
}

/// Read-back details for one current elevated Windows installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSetupDetails {
    version: u32,
    owner_sid: String,
    state_directory: PathBuf,
    backends: WindowsSetupTarget,
    accounts: Option<WindowsSandboxAccounts>,
    runner_reader: String,
    proxy_ports: Vec<u16>,
    firewall_policy_id: String,
    wfp_provider_id: String,
    setup_helper_sha256: String,
    command_runner_sha256: String,
    runner_manifest_sha256: String,
    credential_sha256: String,
}

/// Project metadata from the protected installation journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsProject {
    /// Stable volume and file ID of the working directory.
    pub id: String,
    /// Directory path for display only.
    pub root: PathBuf,
    /// Number of distinct policy registrations.
    pub profiles: usize,
}

/// Dedicated local identities used by the elevated Windows boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxAccounts {
    offline_name: String,
    offline_sid: String,
    online_name: String,
    online_sid: String,
    group_name: String,
    group_sid: String,
}

/// Why an existing Windows setup marker is stale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsSetupStaleReason {
    /// An ACL setup predates backend selection. Call [`WindowsSetup::install`] to keep ACL.
    /// For MXC alone, check [`WindowsSetup::automatic_target`] first. Only after
    /// [`WindowsSetup::uninstall`] succeeds, call [`WindowsSetup::install_for`] with MXC.
    LegacyAcl,
    /// The helper/state schema changed.
    Version {
        /// Required version.
        expected: u32,
        /// Stored version.
        actual: u32,
    },
    /// State belongs to another signed-in user.
    Owner {
        /// Current user SID.
        expected: String,
        /// Stored owner SID.
        actual: String,
    },
    /// Stored deterministic account names do not match the owner SID.
    AccountIdentity,
}

/// Number of ACL changes planned or verified by cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsPruneReport {
    /// Objects released from management.
    pub restored: usize,
    /// Objects with remaining owners and narrower permissions.
    pub shared: usize,
}

/// Windows setup inspection, verification and explicit provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSetup {
    config: WindowsSetupConfig,
}

impl WindowsSetupDetails {
    /// Returns the setup schema version.
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns the real-user SID that owns this setup.
    pub fn owner_sid(&self) -> &str {
        &self.owner_sid
    }

    /// Returns the protected per-user state directory.
    pub fn state_directory(&self) -> &Path {
        &self.state_directory
    }

    /// Returns the installed components. An MXC-only setup has no ACL accounts.
    pub const fn backends(&self) -> WindowsSetupTarget {
        self.backends
    }

    /// Returns the two local users and group only when ACL is installed.
    pub const fn accounts(&self) -> Option<&WindowsSandboxAccounts> {
        self.accounts.as_ref()
    }

    pub(crate) fn runner_reader(&self) -> &str {
        &self.runner_reader
    }

    pub(crate) fn acl_accounts(
        &self,
    ) -> Result<&WindowsSandboxAccounts, crate::WindowsSetupVerificationError> {
        self.accounts().ok_or_else(|| {
            crate::WindowsSetupVerificationError::RunnerManifestFieldMismatch {
                field: "backend",
                expected: "acl".into(),
                actual: "mxc".into(),
            }
        })
    }

    /// Returns the fixed IPv4 loopback ingress ports opened for this owner.
    pub fn proxy_ports(&self) -> &[u16] {
        &self.proxy_ports
    }

    /// Returns the stable identifier of the installed offline firewall policy.
    pub fn firewall_policy_id(&self) -> &str {
        &self.firewall_policy_id
    }

    /// Returns the stable identifier of the installed WFP provider.
    pub fn wfp_provider_id(&self) -> &str {
        &self.wfp_provider_id
    }

    /// Returns the SHA-256 digest recorded for the installed setup helper.
    pub fn setup_helper_sha256(&self) -> &str {
        &self.setup_helper_sha256
    }

    /// Returns the SHA-256 digest recorded for the installed command runner.
    pub fn command_runner_sha256(&self) -> &str {
        &self.command_runner_sha256
    }

    /// Returns the SHA-256 digest of the protected command-runner manifest.
    pub fn runner_manifest_sha256(&self) -> &str {
        &self.runner_manifest_sha256
    }

    /// Returns the digest of the ACL credential record, or an empty string for MXC alone.
    pub fn credential_sha256(&self) -> &str {
        &self.credential_sha256
    }
}

/// Require a ready result from an existing status check without accessing the host again.
impl TryFrom<WindowsSetupStatus> for WindowsSetupDetails {
    type Error = WindowsSetupError;

    fn try_from(status: WindowsSetupStatus) -> Result<Self, Self::Error> {
        match status {
            WindowsSetupStatus::Missing { marker_path } => {
                Err(WindowsSetupError::Missing { path: marker_path })
            }
            WindowsSetupStatus::Stale { reason, .. } => Err(stale_error(reason)),
            WindowsSetupStatus::Ready(details) => Ok(*details),
        }
    }
}

impl WindowsSandboxAccounts {
    /// Returns the account used for disabled and proxy-routed networking.
    pub fn offline_name(&self) -> &str {
        &self.offline_name
    }

    /// Returns the offline account SID captured during setup.
    pub fn offline_sid(&self) -> &str {
        &self.offline_sid
    }

    /// Returns the account used for unrestricted direct networking.
    pub fn online_name(&self) -> &str {
        &self.online_name
    }

    /// Returns the online account SID captured during setup.
    pub fn online_sid(&self) -> &str {
        &self.online_sid
    }

    /// Returns the Cageforge-managed local group name.
    pub fn group_name(&self) -> &str {
        &self.group_name
    }

    /// Returns the managed group SID captured during setup.
    pub fn group_sid(&self) -> &str {
        &self.group_sid
    }
}

impl WindowsSetup {
    /// Creates an inspector for one setup configuration.
    pub const fn new(config: WindowsSetupConfig) -> Self {
        Self { config }
    }

    /// Returns the immutable setup configuration.
    pub const fn config(&self) -> &WindowsSetupConfig {
        &self.config
    }

    /// Resolves the protected state directory for the current signed-in user.
    pub fn state_directory(&self) -> Result<PathBuf, WindowsSetupError> {
        let owner_sid = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        self.state_directory_for(&owner_sid)
    }

    /// Report the installation state without modifying it or invoking the elevated helper.
    ///
    /// Missing and stale installations are successful observations. A missing or
    /// invalid primary capability state is an error, even if a backup exists.
    /// Use [`Self::verify`] to allow recovery and require a ready installation.
    pub fn status(&self) -> Result<WindowsSetupStatus, WindowsSetupError> {
        self.status_inner(Verification::ReadOnly)
    }

    // Retain the journal already checked by setup. Never take a second
    // uncoordinated snapshot or use a report as proof for a native write.
    fn inventory(&self) -> Result<(WindowsSetupDetails, CapabilityState, u64), WindowsSetupError> {
        let mut image = None;
        let details = self.verify_inner(Verification::Inventory(&mut image))?;
        let (state, bytes) = image.ok_or_else(|| WindowsSetupError::ProjectCleanup {
            source: Box::new(CapabilityStateStoreError::ReadBackMismatch),
        })?;
        Ok((details, state, bytes))
    }

    /// Inspect the journal without migrating it or repairing the installation.
    pub fn stats(&self) -> Result<WindowsSetupStats, WindowsSetupError> {
        let (_, state, database_bytes) = self.inventory()?;
        let mut projects = std::collections::BTreeMap::new();
        for project in state.projects {
            let id = crate::filesystem::acl::project_id(&project.identity);
            let entry = projects
                .entry(id.clone())
                .or_insert_with(|| WindowsProject {
                    id,
                    root: project.root.clone(),
                    profiles: 0,
                });
            entry.profiles += 1;
            entry.root = project.root;
        }
        Ok(WindowsSetupStats {
            database_bytes,
            objects: state.acl_objects.paths.len(),
            projects: projects.into_values().collect(),
            unassigned: state.unassigned,
        })
    }

    /// Restore permissions for one project ID. Use None for all projects.
    /// Stop all sessions and children first. A dry run leaves the journal unchanged.
    pub fn prune(
        &self,
        project: Option<&str>,
        dry_run: bool,
    ) -> Result<WindowsPruneReport, WindowsSetupError> {
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let store = CapabilityStateStore::new(&self.state_directory_for(&owner)?, &owner);
        let _guard = store
            .acquire_uninstall_guard()
            .map_err(|source| match source {
                CapabilityStateStoreError::ActiveChildren => WindowsSetupError::ActiveSandboxes,
                source => WindowsSetupError::ProjectCleanup {
                    source: Box::new(source),
                },
            })?;
        let (details, image, _) = self.inventory()?;
        let accounts = details
            .accounts()
            .ok_or(WindowsSetupError::BackendMissing { backend: "acl" })?;
        let (restored, shared) =
            FilesystemAclEnforcement::prune(&store, image, accounts.group_sid(), project, dry_run)
                .map_err(|source| WindowsSetupError::ProjectCleanup {
                    source: Box::new(source),
                })?;
        Ok(WindowsPruneReport { restored, shared })
    }

    fn status_inner(
        &self,
        mode: Verification<'_>,
    ) -> Result<WindowsSetupStatus, WindowsSetupError> {
        let owner_sid = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let state_directory = self.state_directory_for(&owner_sid)?;
        let marker_path = state_directory.join(protocol::SETUP_MARKER_FILE);
        let Some((marker, marker_file)) = SetupMarker::read(&marker_path)? else {
            return Ok(WindowsSetupStatus::Missing { marker_path });
        };
        if marker.version != WINDOWS_SETUP_VERSION {
            return Ok(WindowsSetupStatus::Stale {
                marker_path,
                reason: WindowsSetupStaleReason::Version {
                    expected: WINDOWS_SETUP_VERSION,
                    actual: marker.version,
                },
            });
        }
        if !marker.owner_sid.eq_ignore_ascii_case(&owner_sid) {
            return Ok(WindowsSetupStatus::Stale {
                marker_path,
                reason: WindowsSetupStaleReason::Owner {
                    expected: owner_sid,
                    actual: marker.owner_sid,
                },
            });
        }
        let expected = account_names(&owner_sid);
        let has_acl = marker.backends.is_none_or(WindowsSetupTarget::includes_acl);
        if marker.accounts.is_some() != has_acl
            || marker.accounts.as_ref().is_some_and(|a| {
                a.offline_name != expected.offline_name
                    || a.online_name != expected.online_name
                    || a.group_name != expected.group_name
            })
            || (!has_acl
                && (!marker.credential_sha256.is_empty() || !marker.wfp_provider_id.is_empty()))
        {
            return Ok(WindowsSetupStatus::Stale {
                marker_path,
                reason: WindowsSetupStaleReason::AccountIdentity,
            });
        }
        let legacy = marker.backends.is_none();
        let details = marker.into_details(state_directory)?;
        if let Some(accounts) = details.accounts() {
            verify_accounts(accounts)?;
        }
        if legacy {
            // Old helper hashes cannot establish readiness for a new build.
            // Check the recovery evidence without migrating or launching anything.
            verification::inspect_legacy(&details, marker_file)?;
            return Ok(WindowsSetupStatus::Stale {
                marker_path,
                reason: WindowsSetupStaleReason::LegacyAcl,
            });
        }
        // Report an outdated helper pair before probing the current WFP layout.
        self.check_pair(
            details.setup_helper_sha256(),
            details.command_runner_sha256(),
        )?;
        crate::setup::verification::verify(&details, marker_file, mode)?;
        Ok(WindowsSetupStatus::Ready(Box::new(details)))
    }

    /// Require a ready installation, allowing recovery of interrupted state updates.
    ///
    /// This can restore a missing primary from a validated protected backup,
    /// checkpoint the journal and remove stale replacement files. Missing or
    /// stale installations return errors. Use [`Self::status`] for a read-only check.
    pub fn verify(&self) -> Result<WindowsSetupDetails, WindowsSetupError> {
        self.verify_inner(Verification::Recover)
    }

    pub(crate) fn verify_inner(
        &self,
        mode: Verification<'_>,
    ) -> Result<WindowsSetupDetails, WindowsSetupError> {
        let needs_acl = matches!(mode, Verification::Backend(_));
        let details = WindowsSetupDetails::try_from(self.status_inner(mode)?)?;
        if needs_acl && !details.backends().includes_acl() {
            return Err(WindowsSetupError::BackendMissing { backend: "acl" });
        }
        Ok(details)
    }

    /// Select MXC on supported hosts. Only a known lack of support selects ACL.
    pub fn automatic_target() -> Result<WindowsSetupTarget, WindowsSetupError> {
        match crate::WindowsBackend::select_mode(crate::WindowsBackendMode::Auto)
            .map_err(|_| WindowsSetupError::MxcUnavailable)?
        {
            crate::WindowsBackendMode::Mxc => Ok(WindowsSetupTarget::Mxc),
            crate::WindowsBackendMode::Acl => Ok(WindowsSetupTarget::Acl),
            _ => Err(WindowsSetupError::MxcUnavailable),
        }
    }

    /// Returns the two Cageforge user names for this owner without creating them.
    pub fn acl_account_names() -> Result<[String; 2], WindowsSetupError> {
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let names = crate::account_identity::ManagedAccountNames::for_owner(&owner);
        Ok([names.offline, names.online])
    }

    /// Install the default backend. MXC creates no users. ACL creates two.
    /// [Windows setup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection)
    /// explains the components and the ACL startup cost.
    ///
    /// Stop active sandboxes before changing the source pair. No prior
    /// uninstall is required. A repeat can prompt again even if the desired
    /// installation already exists. Ordinary launches never call this method.
    ///
    /// The helper is elevated through the Windows `runas` shell verb. Cancelling
    /// the UAC prompt is returned as [`WindowsSetupError::ElevationCanceled`].
    /// Setup is persistent and owner-scoped: repeated calls with the same
    /// state directory are serialized and idempotent, while a different state
    /// directory for the same signed-in owner is rejected before global
    /// account, firewall, or WFP reconciliation. Runtime isolation belongs to
    /// [`WindowsBackend`](crate::WindowsBackend) and its children, not to
    /// creating another setup root.
    pub fn install(&self) -> Result<WindowsSetupDetails, WindowsSetupError> {
        self.install_for(Self::automatic_target()?)
    }

    /// Install or repair the selected components. Preserve previously installed backends.
    /// MXC and Both require MXC support. There is no fallback on failure.
    pub fn install_for(
        &self,
        target: WindowsSetupTarget,
    ) -> Result<WindowsSetupDetails, WindowsSetupError> {
        if target.includes_mxc() {
            crate::WindowsBackend::select_mode(crate::WindowsBackendMode::Mxc)
                .map_err(|_| WindowsSetupError::MxcUnavailable)?;
        }
        // Do not overwrite an unrecognized marker. Let an explicit repair
        // replace old helpers without trusting them or opening them first.
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let path = self
            .state_directory_for(&owner)?
            .join(protocol::SETUP_MARKER_FILE);
        if let Some((marker, _)) = SetupMarker::read(&path)? {
            if !marker.owner_sid.eq_ignore_ascii_case(&owner) {
                return Err(WindowsSetupError::OwnerMismatch {
                    expected: owner,
                    actual: marker.owner_sid,
                });
            }
            // Check the legacy accounts and journal before asking for elevation.
            // The helper still obtains the exclusive lease before migrating.
            if marker.backends.is_none()
                && let WindowsSetupStatus::Stale { reason, .. } = self.status()?
                && reason != WindowsSetupStaleReason::LegacyAcl
            {
                return Err(stale_error(reason));
            }
        }
        self.run_helper(match target {
            WindowsSetupTarget::Mxc => SetupOperation::InstallMxc,
            WindowsSetupTarget::Acl => SetupOperation::InstallAcl,
            WindowsSetupTarget::Both => SetupOperation::Install,
        })?;
        let details = self.verify()?;
        if target.includes_acl() && !details.backends.includes_acl() {
            return Err(WindowsSetupError::BackendMissing { backend: "acl" });
        }
        if target.includes_mxc() && !details.backends.includes_mxc() {
            return Err(WindowsSetupError::BackendMissing { backend: "mxc" });
        }
        Ok(details)
    }

    /// Explicitly removes only the owner-scoped Cageforge setup objects.
    ///
    /// Call this after dropping every [`crate::WindowsBackend`] created from
    /// this setup and waiting for or dropping every [`crate::WindowsChild`].
    /// Backends pin the installed runner and manifest handles for their whole
    /// lifetime, so Windows correctly refuses to remove those files while a
    /// backend remains alive.
    ///
    /// Windows removes the local profiles of the verified ACL accounts,
    /// including their settings. Stop active sandboxes before retrying a busy profile.
    /// A missing state directory succeeds. Removal leaves the application
    /// files and user cache in place. Keep a trusted source pair available
    /// until this operation finishes.
    ///
    /// Cleanup refuses to recursively delete unknown state. Unexpected files
    /// therefore produce a typed helper failure instead of widening deletion.
    pub fn uninstall(&self) -> Result<(), WindowsSetupError> {
        let owner_sid = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let state_directory = self.state_directory_for(&owner_sid)?;
        let uninstall_guard = match fs::symlink_metadata(&state_directory) {
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(WindowsSetupError::StateRead {
                    path: state_directory,
                    source,
                });
            }
            Ok(_) => {
                let store = CapabilityStateStore::new(&state_directory, &owner_sid);
                let guard = store
                    .acquire_uninstall_guard()
                    .map_err(|source| match source {
                        CapabilityStateStoreError::ActiveChildren => {
                            WindowsSetupError::ActiveSandboxes
                        }
                        source => WindowsSetupError::UninstallCoordination {
                            source: Box::new(source),
                        },
                    })?;
                FilesystemAclEnforcement::cleanup_persistent(&store).map_err(|source| {
                    WindowsSetupError::UninstallFilesystemCleanup {
                        source: Box::new(source),
                    }
                })?;
                guard
            }
        };
        uninstall_guard.release();
        self.run_helper(SetupOperation::Uninstall)?;
        match self.status()? {
            WindowsSetupStatus::Missing { .. } => Ok(()),
            WindowsSetupStatus::Stale { .. } | WindowsSetupStatus::Ready(_) => {
                Err(WindowsSetupError::HelperExitMismatch { exit_code: 0 })
            }
        }
    }

    fn check_pair(&self, setup: &str, runner: &str) -> Result<(), WindowsSetupError> {
        for (index, (name, actual)) in [(SETUP_HELPER_NAME, setup), (COMMAND_RUNNER_NAME, runner)]
            .into_iter()
            .enumerate()
        {
            if let Some(pins) = self.config.digests {
                let expected: String = pins[index].iter().map(|b| format!("{b:02x}")).collect();
                if expected != actual {
                    return Err(crate::HelperError::Checksum(name.into()).into());
                }
            } else if let Some(set) = &self.config.helpers {
                set.check_digest(name, actual)?;
            } else {
                crate::helpers().verify_release_file(name, actual)?;
            }
        }
        Ok(())
    }

    fn run_helper(&self, operation: SetupOperation) -> Result<(), WindowsSetupError> {
        let owner_sid = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let state_directory = self.state_directory_for(&owner_sid)?;
        let managed = if self.config.automatic {
            crate::helpers().automatic()?
        } else {
            None
        };
        let (helper_source, runner_source) = match &managed {
            Some(set) => (
                set.directory().join(SETUP_HELPER_NAME),
                set.directory().join(COMMAND_RUNNER_NAME),
            ),
            None => (self.resolve_setup_helper()?, self.resolve_command_runner()?),
        };
        let helper = pin_setup_resource(&helper_source)?;
        let runner = pin_setup_resource(&runner_source)?;
        let helper_path = helper.final_path().to_path_buf();
        let runner_path = runner.final_path().to_path_buf();
        let helper_sha256 = file_digest(&helper, &helper_path)?;
        let runner_sha256 = file_digest(&runner, &runner_path)?;
        // Compare both pinned handles with a trust root outside the selected directory
        // before constructing either the direct or the UAC request.
        self.check_pair(&helper_sha256, &runner_sha256)?;
        let proxy_ports = vec![
            crate::firewall_contract::proxy_port_pair_for_state_directory(&state_directory)[0],
        ];
        let request = SetupRequest {
            version: SETUP_PROTOCOL_VERSION,
            operation,
            owner_sid,
            state_directory,
            setup_helper_sha256: helper_sha256,
            command_runner_source: runner_path,
            command_runner_sha256: runner_sha256,
            proxy_ports,
        };
        let transport = tempfile::Builder::new()
            .prefix("cageforge-windows-setup-")
            .tempdir()
            .map_err(|source| WindowsSetupError::RequestTemporaryDirectory {
                parent: std::env::temp_dir(),
                source,
            })?;
        let request_path = transport.path().join("request.json");
        let response_path = transport.path().join("response.json");
        let encoded =
            serde_json::to_vec(&request).map_err(|source| WindowsSetupError::RequestSerialize {
                path: request_path.clone(),
                source,
            })?;
        if encoded.len() > MAX_SETUP_MESSAGE_BYTES {
            return Err(WindowsSetupError::RequestTooLarge {
                path: request_path,
                actual: encoded.len(),
                maximum: MAX_SETUP_MESSAGE_BYTES,
            });
        }
        let _request_file = write_pinned_setup_request(&request_path, &encoded)?;
        let arguments = [
            protocol::REQUEST_ARG.to_string(),
            request_path.to_string_lossy().into_owned(),
            protocol::RESPONSE_ARG.to_string(),
            response_path.to_string_lossy().into_owned(),
        ];
        let elevated = crate::win::current_process_is_elevated().map_err(|source| {
            WindowsSetupError::HelperLaunch {
                path: helper_path.clone(),
                source,
            }
        })?;
        let launched = if elevated {
            let mut command = std::process::Command::new(&helper_path);
            if operation == SetupOperation::Uninstall {
                // The original console may have closed during ACL recovery.
                command.creation_flags(CREATE_NO_WINDOW);
            }
            command
                .args(&arguments)
                .status()
                .map(|status| status.code().map_or(125, |code| code as u32))
                .map_err(|source| crate::error::WindowsElevationError::DirectLaunch { source })
        } else {
            crate::win::run_elevated(&helper_path, &arguments)
        };
        let exit_code = match launched {
            Ok(code) => code,
            Err(crate::error::WindowsElevationError::ShellExecute { source })
                if source.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_CANCELLED as i32) =>
            {
                return Err(WindowsSetupError::ElevationCanceled);
            }
            Err(source) => {
                return Err(WindowsSetupError::HelperLaunch {
                    path: helper_path,
                    source,
                });
            }
        };
        let response_bytes = match read_bounded_message(&response_path) {
            Ok(response) => response,
            Err(SetupMessageReadError::Io { source })
                if source.kind() == io::ErrorKind::NotFound =>
            {
                let last_checkpoint = fs::read_to_string(response_path.with_extension("progress"))
                    .ok()
                    .filter(|checkpoint| !checkpoint.is_empty());
                return Err(WindowsSetupError::HelperResponseMissing {
                    path: response_path,
                    exit_code,
                    last_checkpoint,
                    source,
                });
            }
            Err(SetupMessageReadError::Io { source }) => {
                return Err(WindowsSetupError::ResponseRead {
                    path: response_path.clone(),
                    source,
                });
            }
            Err(SetupMessageReadError::TooLarge { actual, maximum }) => {
                return Err(WindowsSetupError::ResponseTooLarge {
                    path: response_path,
                    actual,
                    maximum,
                });
            }
        };
        let response: SetupResponse =
            serde_json::from_slice(&response_bytes).map_err(|source| {
                WindowsSetupError::ResponseDecode {
                    path: response_path,
                    source,
                }
            })?;
        if response.version != SETUP_PROTOCOL_VERSION {
            return Err(WindowsSetupError::ResponseVersionMismatch {
                expected: SETUP_PROTOCOL_VERSION,
                actual: response.version,
            });
        }
        match response.outcome {
            SetupOutcome::Complete if exit_code == 0 => Ok(()),
            SetupOutcome::Complete => Err(WindowsSetupError::HelperExitMismatch { exit_code }),
            SetupOutcome::Failed {
                code: crate::setup::protocol::SetupFailureCode::ActiveSandboxes,
                ..
            } => Err(WindowsSetupError::ActiveSandboxes),
            SetupOutcome::Failed {
                code: crate::setup::protocol::SetupFailureCode::OwnerSetupConflict,
                detail,
                ..
            } => Err(WindowsSetupError::OwnerSetupConflict { detail }),
            SetupOutcome::Failed {
                code: crate::setup::protocol::SetupFailureCode::SetupLifecycleActive,
                ..
            } => Err(WindowsSetupError::SetupLifecycleActive),
            SetupOutcome::Failed {
                stage,
                code,
                native_code,
                detail,
            } => Err(WindowsSetupError::HelperFailed {
                stage,
                code,
                native_code,
                detail,
            }),
        }
    }

    fn state_directory_for(&self, owner_sid: &str) -> Result<PathBuf, WindowsSetupError> {
        let base = match self.config.state_directory_source() {
            WindowsStateDirectorySource::ProgramData => {
                return crate::setup::state_path::default_state_directory(owner_sid)
                    .map_err(|code| WindowsSetupError::ProgramDataUnavailable { code });
            }
            WindowsStateDirectorySource::Explicit(path) => path.clone(),
        };
        Ok(base.join(crate::owner_identity::owner_key(owner_sid)))
    }

    fn resolve_setup_helper(&self) -> Result<PathBuf, WindowsSetupError> {
        resolve_resource(self.config.setup_helper_source(), SETUP_HELPER_NAME)
    }

    fn resolve_command_runner(&self) -> Result<PathBuf, WindowsSetupError> {
        match self.config.command_runner_source() {
            CommandRunnerSource::Bundled => bundled_resource(COMMAND_RUNNER_NAME),
            CommandRunnerSource::Sibling => sibling_resource(COMMAND_RUNNER_NAME),
            CommandRunnerSource::Explicit(path) => Ok(path.clone()),
        }
    }
}

impl SetupMarker {
    fn read(marker_path: &Path) -> Result<Option<(Self, fs::File)>, WindowsSetupError> {
        match fs::symlink_metadata(marker_path) {
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(source) => {
                return Err(WindowsSetupError::StateRead {
                    path: marker_path.to_owned(),
                    source,
                });
            }
            Ok(_) => {}
        }
        let mut marker_file = crate::setup::pinned::file::open_for_readback(marker_path, true)
            .map_err(|source| WindowsSetupError::StatePathUnsafe {
                path: marker_path.to_owned(),
                source,
            })?;
        let mut marker_bytes = Vec::new();
        marker_file
            .read_to_end(&mut marker_bytes)
            .map_err(|source| WindowsSetupError::StateRead {
                path: marker_path.to_owned(),
                source,
            })?;
        let marker: SetupMarker = serde_json::from_slice(&marker_bytes).map_err(|source| {
            WindowsSetupError::StateDecode {
                path: marker_path.to_owned(),
                source,
            }
        })?;
        Ok(Some((marker, marker_file)))
    }

    fn into_details(
        self,
        state_directory: PathBuf,
    ) -> Result<WindowsSetupDetails, WindowsSetupError> {
        let runner_reader = match &self.accounts {
            Some(accounts) => accounts.group_sid.clone(),
            None => crate::peer_firewall::mxc_receiver_sid(&self.owner_sid, &self.proxy_ports)
                .map_err(
                    |_| crate::WindowsSetupVerificationError::InvalidProxyPorts {
                        ports: self.proxy_ports.clone(),
                    },
                )?,
        };
        Ok(WindowsSetupDetails {
            version: self.version,
            owner_sid: self.owner_sid,
            state_directory,
            runner_reader,
            backends: self.backends.unwrap_or(WindowsSetupTarget::Acl),
            accounts: self.accounts.map(|accounts| WindowsSandboxAccounts {
                offline_name: accounts.offline_name,
                offline_sid: accounts.offline_sid,
                online_name: accounts.online_name,
                online_sid: accounts.online_sid,
                group_name: accounts.group_name,
                group_sid: accounts.group_sid,
            }),
            proxy_ports: self.proxy_ports,
            firewall_policy_id: self.firewall_policy_id,
            wfp_provider_id: self.wfp_provider_id,
            setup_helper_sha256: self.setup_helper_sha256,
            command_runner_sha256: self.command_runner_sha256,
            runner_manifest_sha256: self.runner_manifest_sha256,
            credential_sha256: self.credential_sha256,
        })
    }
}

fn account_names(owner_sid: &str) -> WindowsSandboxAccounts {
    let names = crate::account_identity::ManagedAccountNames::for_owner(owner_sid);
    WindowsSandboxAccounts {
        offline_name: names.offline,
        offline_sid: String::new(),
        online_name: names.online,
        online_sid: String::new(),
        group_name: names.group,
        group_sid: String::new(),
    }
}

fn verify_accounts(accounts: &WindowsSandboxAccounts) -> Result<(), WindowsSetupError> {
    for (label, name, expected_sid) in [
        (
            "offline account",
            accounts.offline_name(),
            accounts.offline_sid(),
        ),
        (
            "online account",
            accounts.online_name(),
            accounts.online_sid(),
        ),
        ("sandbox group", accounts.group_name(), accounts.group_sid()),
    ] {
        let actual_sid =
            crate::win::account_sid(name).map_err(|source| WindowsSetupError::AccountLookup {
                component: label,
                source,
            })?;
        if !actual_sid.eq_ignore_ascii_case(expected_sid) {
            return Err(
                crate::error::WindowsSetupVerificationError::AccountSidMismatch {
                    component: label,
                    expected: expected_sid.to_string(),
                    actual: actual_sid,
                }
                .into(),
            );
        }
    }
    for account in [accounts.offline_name(), accounts.online_name()] {
        crate::win::verify_sandbox_account(account, accounts.group_name())?;
    }
    Ok(())
}

fn stale_error(reason: WindowsSetupStaleReason) -> WindowsSetupError {
    match reason {
        WindowsSetupStaleReason::LegacyAcl => WindowsSetupError::LegacyAcl,
        WindowsSetupStaleReason::Version { expected, actual } => {
            WindowsSetupError::VersionMismatch { expected, actual }
        }
        WindowsSetupStaleReason::Owner { expected, actual } => {
            WindowsSetupError::OwnerMismatch { expected, actual }
        }
        WindowsSetupStaleReason::AccountIdentity => WindowsSetupError::AccountIdentityMismatch,
    }
}

fn resolve_resource(
    source: &SetupHelperSource,
    resource: &'static str,
) -> Result<PathBuf, WindowsSetupError> {
    match source {
        SetupHelperSource::Bundled => bundled_resource(resource),
        SetupHelperSource::Sibling => sibling_resource(resource),
        SetupHelperSource::Explicit(path) => Ok(path.clone()),
    }
}

fn bundled_resource(resource: &'static str) -> Result<PathBuf, WindowsSetupError> {
    let executable = std::env::current_exe()
        .map_err(|source| WindowsSetupError::CurrentExecutable { source })?;
    bundled_resource_path_for_exe(&executable, resource).ok_or(
        WindowsSetupError::BundledResourceMissing {
            resource,
            executable,
        },
    )
}

fn bundled_resource_path_for_exe(executable: &Path, name: &str) -> Option<PathBuf> {
    let directory = executable.parent()?;
    let direct = directory.join(name);
    if direct.is_file() {
        return Some(direct);
    }

    if directory
        .file_name()
        .is_some_and(|file_name| file_name == protocol::SETUP_BIN_DIR)
        && let Some(package_directory) = directory.parent()
    {
        let package_resource = package_directory.join(RESOURCES_DIRNAME).join(name);
        if package_resource.is_file() {
            return Some(package_resource);
        }
    }

    let resource = directory.join(RESOURCES_DIRNAME).join(name);
    resource.is_file().then_some(resource)
}

fn sibling_resource(name: &str) -> Result<PathBuf, WindowsSetupError> {
    let executable = std::env::current_exe()
        .map_err(|source| WindowsSetupError::CurrentExecutable { source })?;
    let parent = executable
        .parent()
        .ok_or(WindowsSetupError::ExecutableDirectoryMissing {
            executable: executable.clone(),
        })?;
    Ok(parent.join(name))
}

fn pin_setup_resource(path: &Path) -> Result<ValidatedPath, WindowsSetupError> {
    ValidatedPath::open_file_for_execution(path).map_err(|error| {
        WindowsSetupError::HelperResourceUnsafe {
            path: path.to_path_buf(),
            source: error,
        }
    })
}

fn write_pinned_setup_request(path: &Path, encoded: &[u8]) -> Result<fs::File, WindowsSetupError> {
    let mut request_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|source| WindowsSetupError::RequestWrite {
            path: path.to_path_buf(),
            source,
        })?;
    request_file
        .write_all(encoded)
        .and_then(|()| request_file.sync_all())
        .map_err(|source| WindowsSetupError::RequestWrite {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(request_file)
}

fn file_digest(resource: &ValidatedPath, path: &Path) -> Result<String, WindowsSetupError> {
    let mut file =
        resource
            .try_clone_file()
            .map_err(|source| WindowsSetupError::HelperResourceRead {
                path: path.to_path_buf(),
                source,
            })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let read =
            file.read(&mut buffer)
                .map_err(|source| WindowsSetupError::HelperResourceRead {
                    path: path.to_path_buf(),
                    source,
                })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    use super::{bundled_resource_path_for_exe, pin_setup_resource, write_pinned_setup_request};

    #[test]
    fn proxy_ports_stay_outside_the_windows_dynamic_range() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let ports = crate::firewall_contract::proxy_port_pair_for_state_directory(temporary.path());

        assert_eq!(ports.len(), 2);
        assert!(ports.iter().all(|port| (40_000..49_152).contains(port)));
    }

    #[test]
    fn pinned_setup_resource_cannot_be_rewritten_or_replaced() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("helper.exe");
        fs::write(&path, b"verified helper").expect("write helper fixture");

        let resource = pin_setup_resource(&path).expect("pin helper fixture");
        let write_error = fs::write(&path, b"replacement").expect_err("rewrite must be excluded");
        let delete_error = fs::remove_file(&path).expect_err("replacement must be excluded");

        assert_eq!(
            write_error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        assert_eq!(
            delete_error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        drop(resource);
        fs::remove_file(path).expect("pin release permits cleanup");
    }

    #[test]
    fn pinned_setup_request_cannot_be_rewritten_or_replaced() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("request.json");

        let request = write_pinned_setup_request(&path, b"request").expect("pin request fixture");
        let write_error = fs::write(&path, b"replacement").expect_err("rewrite must be excluded");
        let delete_error = fs::remove_file(&path).expect_err("replacement must be excluded");

        assert_eq!(
            write_error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        assert_eq!(
            delete_error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        drop(request);
        fs::remove_file(path).expect("pin release permits cleanup");
    }

    #[test]
    fn bundled_resource_lookup_prefers_a_direct_sibling() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let resources = temporary.path().join(super::RESOURCES_DIRNAME);
        fs::create_dir_all(&resources).expect("resource directory");
        let executable = temporary.path().join("application.exe");
        let sibling = temporary.path().join(super::SETUP_HELPER_NAME);
        let resource = resources.join(super::SETUP_HELPER_NAME);
        fs::write(&executable, b"application").expect("application");
        fs::write(&sibling, b"sibling").expect("sibling");
        fs::write(&resource, b"resource").expect("resource");

        assert_eq!(
            bundled_resource_path_for_exe(&executable, super::SETUP_HELPER_NAME),
            Some(sibling)
        );
    }

    #[test]
    fn bundled_resource_lookup_checks_package_resources_for_bin_executables() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let bin = temporary.path().join(super::protocol::SETUP_BIN_DIR);
        let resources = temporary.path().join(super::RESOURCES_DIRNAME);
        fs::create_dir_all(&bin).expect("bin directory");
        fs::create_dir_all(&resources).expect("resource directory");
        let executable = bin.join("application.exe");
        let resource = resources.join(super::COMMAND_RUNNER_NAME);
        fs::write(&executable, b"application").expect("application");
        fs::write(&resource, b"runner").expect("runner");

        assert_eq!(
            bundled_resource_path_for_exe(&executable, super::COMMAND_RUNNER_NAME),
            Some(resource)
        );
    }

    #[test]
    fn bundled_resource_lookup_returns_none_for_missing_resources() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let executable = temporary.path().join("application.exe");
        fs::write(&executable, b"application").expect("application");

        assert_eq!(
            bundled_resource_path_for_exe(&executable, super::SETUP_HELPER_NAME),
            None
        );
    }
}
