// SPDX-License-Identifier: Apache-2.0

//! Owner-scoped ACL maintenance settings. Hold a setup lease before byte
//! five. Collect database statistics before locking settings, so a scheduler
//! under the mutation lock never waits on a writer that needs the database.

mod files;
mod settings;

use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{WindowsSetup, pinned, protocol, verification::paths};
use crate::WindowsSetupError;
use crate::capability::lock::{CapabilityLock, LockWait};
use crate::capability::state::{CAPABILITY_LOCK_NAME, database::DatabaseError, storage};
use crate::capability::store::CapabilityStateStore;

pub use settings::WindowsMaintenanceSettings;

const SETTINGS_LOCK: u32 = 5;

/// Maintenance settings and the latest cleanup result for a Windows ACL installation.
///
/// See [automatic ACL maintenance](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsMaintenanceStatus {
    path: PathBuf,
    settings: WindowsMaintenanceSettings,
    issue: Option<String>,
    uses_defaults: bool,
    last_cleanup_unix_seconds: Option<u64>,
    deferred_records: u64,
}

enum Access {
    Background,
    Inspect,
    Update(WindowsMaintenanceSettings),
}

impl WindowsMaintenanceStatus {
    /// Resolved path of this owner's maintenance.toml, even when absent.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current settings. If [`Self::issue`] reports a problem, automatic
    /// cleanup is paused and this returns built-in values for a complete repair.
    pub fn settings(&self) -> &WindowsMaintenanceSettings {
        &self.settings
    }

    /// True when the file is absent and the built-in settings apply.
    pub const fn uses_defaults(&self) -> bool {
        self.uses_defaults
    }

    /// Reason automatic cleanup paused due to invalid settings, if any.
    pub fn issue(&self) -> Option<&str> {
        self.issue.as_deref()
    }

    /// Last completed automatic cleanup in UTC seconds since the Unix epoch.
    pub const fn last_cleanup_unix_seconds(&self) -> Option<u64> {
        self.last_cleanup_unix_seconds
    }

    /// Number of records deferred by the last cleanup.
    pub const fn deferred_records(&self) -> u64 {
        self.deferred_records
    }
}

impl WindowsSetup {
    /// Read installation-wide settings without creating files or running cleanup.
    ///
    /// Requires an ACL or Both installation. Check [`WindowsMaintenanceStatus::issue`]
    /// before displaying or editing the settings.
    pub fn maintenance(&self) -> Result<WindowsMaintenanceStatus, WindowsSetupError> {
        self.maintenance_snapshot(Access::Inspect)
    }

    /// Validate and atomically publish a complete settings snapshot without elevation.
    ///
    /// Clone [`WindowsMaintenanceStatus::settings`] and change the desired fields.
    /// A stale revision returns [`WindowsSetupError::MaintenanceConflict`]. Read
    /// the latest settings and reapply the intended changes. Updating an invalid
    /// document replaces it with the supplied settings and standard comments.
    /// Reduce files larger than 64 KiB before attempting an update.
    pub fn update_maintenance(
        &self,
        settings: WindowsMaintenanceSettings,
    ) -> Result<WindowsMaintenanceStatus, WindowsSetupError> {
        self.maintenance_snapshot(Access::Update(settings))
    }

    fn maintenance_snapshot(
        &self,
        access: Access,
    ) -> Result<WindowsMaintenanceStatus, WindowsSetupError> {
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let directory = self.state_directory_for(&owner)?;
        let marker = directory.join(protocol::SETUP_MARKER_FILE);
        if let Err(error) = fs::symlink_metadata(&marker) {
            return Err(if error.kind() == io::ErrorKind::NotFound {
                WindowsSetupError::Missing { path: marker }
            } else {
                WindowsSetupError::StateRead {
                    path: marker,
                    source: error,
                }
            });
        }
        let _chain = pin_directory(&directory, &owner)?;
        let store = CapabilityStateStore::new(&directory, &owner);
        let _lease = store
            .acquire_active_lease()
            .map_err(|error| failure(&directory.join(CAPABILITY_LOCK_NAME), error))?;
        let stats = self.summary()?.cleanup;
        let mut status = snapshot(&directory, &owner, access)?;
        (status.last_cleanup_unix_seconds, status.deferred_records) = stats;
        Ok(status)
    }
}

/// The scheduler already holds the installation lease. A configuration
/// error pauses automatic cleanup without changing launch or manual prune.
pub(crate) fn read_settings(
    directory: &Path,
    owner_sid: &str,
) -> Result<WindowsMaintenanceSettings, WindowsSetupError> {
    let _chain = pin_directory(directory, owner_sid)?;
    let status = snapshot(directory, owner_sid, Access::Background)?;
    match status.issue {
        Some(detail) => Err(WindowsSetupError::MaintenanceInvalid { detail }),
        None => Ok(status.settings),
    }
}

fn pin_directory(directory: &Path, owner: &str) -> Result<Vec<File>, WindowsSetupError> {
    let mut chain = Vec::new();
    for path in directory
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        chain.push(pinned::setup::open_for_pin(path).map_err(|error| failure(path, error))?);
    }
    chain.push(paths::verify_protected_dacl(directory, owner, true)?);
    Ok(chain)
}

fn snapshot(
    directory: &Path,
    owner: &str,
    access: Access,
) -> Result<WindowsMaintenanceStatus, WindowsSetupError> {
    let path = directory.join(files::NAME);
    let lock_path = directory.join(CAPABILITY_LOCK_NAME);
    let files = storage::Files {
        path: &path,
        owner,
        verify: |path, file, owner| {
            paths::verify_open_protected_dacl(file.try_clone()?, path, owner, false)
                .map(drop)
                .map_err(io::Error::other)
        },
    };
    let lock = files
        .open_file(&lock_path, 0)
        .map_err(|error| failure(&lock_path, error))?;
    let mut installation = Sha256::new();
    installation.update(owner.as_bytes());
    fingerprint(&mut installation, &lock).map_err(|error| failure(&lock_path, error))?;
    // Even a metadata query can hold the destination open during replacement.
    // Queue foreground requests without touching maintenance.toml until byte
    // five is ours. A busy edit can defer a background cleanup pass.
    let wait = match access {
        Access::Background => LockWait::Immediate,
        Access::Inspect | Access::Update(_) => LockWait::Bounded,
    };
    let _guard = CapabilityLock::acquire_file(
        lock,
        SETTINGS_LOCK,
        matches!(access, Access::Update(_)),
        wait,
        "maintenance settings",
    )
    .map_err(|error| failure(&lock_path, error))?;
    let previous = files::open(&files, 0).map_err(|error| failure(&path, error))?;
    let (bytes, mut status) = read(&path, &installation, previous.as_ref())?;
    if let Access::Update(proposal) = access {
        if bytes.len() > settings::MAX_BYTES {
            // No revision can authorize replacement of an incomplete read.
            return Err(WindowsSetupError::MaintenanceInvalid {
                detail: "Reduce maintenance.toml to 64 KiB before editing it through the API."
                    .into(),
            });
        }
        if proposal.revision() != status.settings.revision() {
            return Err(WindowsSetupError::MaintenanceConflict);
        }
        let original =
            (!status.uses_defaults && status.issue.is_none()).then_some(bytes.as_slice());
        let output = proposal
            .render(original)
            .map_err(|detail| WindowsSetupError::MaintenanceInvalid { detail })?;
        files::discard_pending(&files).map_err(|error| failure(&path, error))?;
        let published = files::publish(&files, output.as_bytes(), previous)
            .map_err(|error| failure(&path, error))?;
        let (actual, updated) = read(&path, &installation, Some(&published))?;
        if actual != output.as_bytes() {
            return Err(failure(
                &path,
                io::Error::other("maintenance.toml read-back mismatch"),
            ));
        }
        status = updated;
    }
    Ok(status)
}

fn read(
    path: &Path,
    installation: &Sha256,
    file: Option<&File>,
) -> Result<(Vec<u8>, WindowsMaintenanceStatus), WindowsSetupError> {
    let mut bytes = Vec::new();
    let mut digest = installation.clone();
    if let Some(mut file) = file {
        fingerprint(&mut digest, file).map_err(|error| failure(path, error))?;
        file.rewind().map_err(|error| failure(path, error))?;
        file.take(settings::MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| failure(path, error))?;
        digest.update(&bytes);
    }
    let revision: String = if bytes.len() > settings::MAX_BYTES {
        String::new()
    } else {
        digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let (settings, issue) = match WindowsMaintenanceSettings::parse(&bytes, &revision) {
        Ok(settings) => (settings, None),
        Err(detail) => (
            WindowsMaintenanceSettings::from_revision(&revision),
            Some(detail),
        ),
    };
    Ok((
        bytes,
        WindowsMaintenanceStatus {
            path: path.to_owned(),
            settings,
            issue,
            uses_defaults: file.is_none(),
            last_cleanup_unix_seconds: None,
            deferred_records: 0,
        },
    ))
}

fn fingerprint(hash: &mut Sha256, file: &File) -> Result<(), DatabaseError> {
    let (volume, high, low) = storage::single_link_identity(file)?;
    for n in [volume, high, low] {
        hash.update(n.to_le_bytes());
    }
    Ok(())
}

fn failure(
    path: &Path,
    source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> WindowsSetupError {
    WindowsSetupError::MaintenanceFile {
        path: path.to_owned(),
        source: io::Error::other(source),
    }
}
