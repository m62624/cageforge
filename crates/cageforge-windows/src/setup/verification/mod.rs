// SPDX-License-Identifier: Apache-2.0

pub(crate) mod credentials;
mod firewall;
pub(crate) mod paths;
mod rights;
mod runner;
mod wfp;

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::capability::snapshot::LaunchSnapshot;
use crate::capability::store::{
    CapabilityLocalIpcLease, CapabilityStateStore, CapabilityStateStoreError,
};
use crate::error::WindowsSetupVerificationError;
use crate::runner::installation::COMMAND_RUNNER_NAME;
use crate::setup::WindowsSetupDetails;
use crate::setup::protocol::SETUP_HELPER_NAME;

pub(crate) enum Verification<'a> {
    ReadOnly,
    Summary(&'a mut Option<crate::capability::store::JournalSummary>),
    Inventory(&'a mut Option<(crate::capability::state::CapabilityState, u64)>),
    Recover,
    Backend(&'a mut CheckedResources),
}

/// Handles retained only when setup verification constructs a backend.
#[derive(Default)]
pub(crate) struct CheckedResources {
    pub(crate) snapshot: Option<LaunchSnapshot>,
    pub(crate) clean_ipc: Option<CapabilityLocalIpcLease>,
    pub(crate) runner: Option<PinnedRunnerResources>,
}

pub(crate) struct PinnedRunnerResources {
    command_runner_path: PathBuf,
    runner_manifest_path: PathBuf,
    command_runner: fs::File,
    runner_manifest: fs::File,
}

impl CheckedResources {
    fn verify_store(
        &mut self,
        store: &CapabilityStateStore,
    ) -> Result<(), CapabilityStateStoreError> {
        // Match recovery's lock order. Never wait for an active pipe owner
        // and never hold the mutation lock across the remaining setup checks.
        let lease = store.try_acquire_local_ipc_lease()?;
        if lease.is_some()
            && let Some(snapshot) = store.launch_snapshot()?
        {
            self.snapshot = Some(snapshot);
            self.clean_ipc = lease;
            return Ok(());
        }
        let session = store.begin()?;
        let empty = session.named_pipe_acl_objects().is_empty();
        session.finish()?;
        if empty {
            self.clean_ipc = lease;
        }
        Ok(())
    }
}

impl PinnedRunnerResources {
    pub(crate) fn open(
        details: &WindowsSetupDetails,
    ) -> Result<Self, WindowsSetupVerificationError> {
        let bin_directory = details
            .state_directory()
            .join(crate::setup::protocol::SETUP_BIN_DIR);
        let command_runner_path = bin_directory.join(COMMAND_RUNNER_NAME);
        let runner_manifest_path =
            bin_directory.join(crate::runner::installation::RUNNER_MANIFEST_NAME);
        let mut command_runner = paths::verify_runner_executable_dacl(
            &command_runner_path,
            details.owner_sid(),
            details.runner_reader(),
        )?;
        let mut runner_manifest = paths::verify_runner_manifest_dacl(
            &runner_manifest_path,
            details.owner_sid(),
            details.runner_reader(),
        )?;
        verify_resource_digest(
            "command runner",
            &command_runner_path,
            details.command_runner_sha256(),
            &mut command_runner,
        )?;
        runner::verify(details, &runner_manifest_path, &mut runner_manifest)?;
        Ok(Self {
            command_runner_path,
            runner_manifest_path,
            command_runner,
            runner_manifest,
        })
    }

    pub(crate) fn command_runner_path(&self) -> &Path {
        &self.command_runner_path
    }

    pub(crate) fn verify_launch_security(
        &self,
        owner_sid: &str,
        group_sid: &str,
    ) -> Result<(), WindowsSetupVerificationError> {
        paths::verify_open_runner_resource_dacl(
            &self.command_runner,
            &self.command_runner_path,
            owner_sid,
            group_sid,
            crate::runner::resource_security::RunnerResourceKind::Executable,
        )?;
        paths::verify_open_runner_resource_dacl(
            &self.runner_manifest,
            &self.runner_manifest_path,
            owner_sid,
            group_sid,
            crate::runner::resource_security::RunnerResourceKind::Manifest,
        )
    }
}

pub(super) fn verify(
    details: &WindowsSetupDetails,
    setup_marker: fs::File,
    mut mode: Verification<'_>,
) -> Result<(), WindowsSetupVerificationError> {
    if details.backends().includes_acl()
        && !crate::volume_acl::SystemVolume::open(false)
            .and_then(|root| root.inspect(details.owner_sid()))
            .map_err(WindowsSetupVerificationError::VolumeSync)?
            .present()
    {
        return Err(WindowsSetupVerificationError::VolumeSync(
            std::io::Error::other("missing synchronize ACE"),
        ));
    }
    let state = details.state_directory();
    let [active_port, _] = crate::firewall_contract::proxy_port_pair_for_state_directory(state);
    if details.proxy_ports() != [active_port] {
        return Err(WindowsSetupVerificationError::InvalidProxyPorts {
            ports: details.proxy_ports().to_vec(),
        });
    }
    let bin_directory = state.join(crate::setup::protocol::SETUP_BIN_DIR);
    let credentials_path = state.join(crate::setup::protocol::CREDENTIALS_FILE);
    let capability_lock_path = state.join(crate::capability::state::CAPABILITY_LOCK_NAME);
    let setup_helper_path = bin_directory.join(SETUP_HELPER_NAME);
    let _state_directory = paths::verify_protected_dacl(state, details.owner_sid(), true)?;
    let _bin_directory = paths::verify_runner_directory_dacl(
        &bin_directory,
        details.owner_sid(),
        details.runner_reader(),
    )?;
    let _capability_lock =
        paths::verify_protected_dacl(&capability_lock_path, details.owner_sid(), false)?;
    // The store pins and verifies the mutable record under its mutation lock.
    // Subsequent setup checks must leave it available for atomic replacement.
    verify_capability_state(state, details.owner_sid(), &mut mode)?;
    let mut setup_helper =
        paths::verify_protected_dacl(&setup_helper_path, details.owner_sid(), false)?;
    let _setup_marker = paths::verify_open_protected_dacl(
        setup_marker,
        &state.join(crate::setup::protocol::SETUP_MARKER_FILE),
        details.owner_sid(),
        false,
    )?;
    let runner_resources = PinnedRunnerResources::open(details)?;
    if let Some(accounts) = details.accounts() {
        let mut credentials =
            paths::verify_protected_dacl(&credentials_path, details.owner_sid(), false)?;
        rights::verify(accounts.offline_sid())?;
        rights::verify(accounts.online_sid())?;
        credentials::verify(details, &credentials_path, &mut credentials)?;
    }
    verify_resource_digest(
        "setup helper",
        &setup_helper_path,
        details.setup_helper_sha256(),
        &mut setup_helper,
    )?;
    firewall::verify(details)?;
    if details.backends().includes_acl() {
        wfp::verify(details)?;
    }
    if let Verification::Backend(checked) = mode {
        checked.runner = Some(runner_resources);
    }
    Ok(())
}

/// Inspect recovery inputs without requiring a current helper or firewall layout.
pub(super) fn inspect_legacy(
    details: &WindowsSetupDetails,
    marker: fs::File,
) -> Result<(), WindowsSetupVerificationError> {
    let state = details.state_directory();
    let owner = details.owner_sid();
    let _directory = paths::verify_protected_dacl(state, owner, true)?;
    let _marker = paths::verify_open_protected_dacl(
        marker,
        &state.join(crate::setup::protocol::SETUP_MARKER_FILE),
        owner,
        false,
    )?;
    let _lock = paths::verify_protected_dacl(
        &state.join(crate::capability::state::CAPABILITY_LOCK_NAME),
        owner,
        false,
    )?;
    let _credentials = open_verified_credentials(details)?;
    verify_capability_state(state, owner, &mut Verification::ReadOnly)
}

fn verify_capability_state(
    state_directory: &Path,
    owner_sid: &str,
    mode: &mut Verification<'_>,
) -> Result<(), WindowsSetupVerificationError> {
    let store = CapabilityStateStore::new(state_directory, owner_sid);
    match mode {
        Verification::ReadOnly => store.validate_primary(),
        Verification::Summary(stats) => store.summary().map(|snapshot| **stats = Some(snapshot)),
        Verification::Inventory(image) => store.inspect().map(|checked| **image = Some(checked)),
        Verification::Recover => store.verify(),
        Verification::Backend(checked) => checked.verify_store(&store),
    }
    .map_err(
        |source| WindowsSetupVerificationError::CapabilityStateInvalid {
            path: state_directory.join(crate::capability::state::CAPABILITY_STATE_NAME),
            source: Box::new(source),
        },
    )
}

pub(crate) fn open_verified_credentials(
    details: &WindowsSetupDetails,
) -> Result<fs::File, WindowsSetupVerificationError> {
    let path = details
        .state_directory()
        .join(crate::setup::protocol::CREDENTIALS_FILE);
    let mut file = paths::verify_protected_dacl(&path, details.owner_sid(), false)?;
    credentials::verify(details, &path, &mut file)?;
    file.seek(SeekFrom::Start(0)).map_err(|source| {
        WindowsSetupVerificationError::CredentialRead {
            path: path.clone(),
            source,
        }
    })?;
    Ok(file)
}

fn verify_resource_digest(
    component: &'static str,
    path: &Path,
    expected: &str,
    file: &mut fs::File,
) -> Result<(), WindowsSetupVerificationError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| WindowsSetupVerificationError::ResourceRead {
            path: path.to_path_buf(),
            source,
        })?;
    let actual = hex_digest(&bytes);
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(WindowsSetupVerificationError::DigestMismatch {
            component,
            expected: expected.to_string(),
            actual,
        })
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
