// SPDX-License-Identifier: Apache-2.0

//! Run all workload recovery as the original caller. The elevated helper
//! checks the checkpoint again and handles machine resources only.

use std::fs;
use std::io;
use std::path::Path;

use super::{SetupMarker, WindowsSetup, WindowsSetupStatus, account_names, protocol};
use crate::WindowsSetupError;
use crate::capability::state::{CAPABILITY_STATE_NAME, storage};
use crate::capability::store::{CapabilityStateStore, CapabilityStateStoreError};
use crate::filesystem::acl::FilesystemAclEnforcement;

/// Progress through one Windows permissions journal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsUninstallProgress {
    /// Records examined so far, including records retained for a retry.
    pub completed: u64,
    /// Records in this journal. Zero while opening a journal.
    pub total: u64,
}

/// Cleanup counts for the current operation, measured in journal records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsUninstallReport {
    /// Records resolved, or explicitly discarded when requested by the caller.
    pub restored: u64,
    /// Records kept for the next uninstall. No user file is deleted to resolve a conflict.
    pub unresolved: u64,
}

impl WindowsSetup {
    /// Remove the verified setup for the current user, including ACL accounts and profiles.
    ///
    /// Close backends and wait for their children first. The CLI and user cache stay in place.
    /// A missing installation succeeds. Repeating this call retries saved permissions.
    /// After reinstalling, use [Self::prune_recovery] to retry without removing the new setup.
    /// Use [Self::uninstall_with_progress] for updates while scanning ACL journals.
    pub fn uninstall(&self) -> Result<WindowsUninstallReport, WindowsSetupError> {
        self.uninstall_with_progress(|_| {})
    }

    /// Remove the setup and report progress for ACL journals. MXC alone emits no progress.
    ///
    /// The callback runs synchronously under the cleanup lock. Do not call setup from it.
    /// Counts restart for each previous installation. An unresolved record keeps its
    /// protected recovery data. Retry this operation when the original is available.
    pub fn uninstall_with_progress(
        &self,
        mut progress: impl FnMut(WindowsUninstallProgress),
    ) -> Result<WindowsUninstallReport, WindowsSetupError> {
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let directory = self.state_directory_for(&owner)?;
        if !exists(&directory)? {
            return Ok(WindowsUninstallReport::default());
        }
        let store = CapabilityStateStore::new(&directory, &owner);
        let guard = store
            .acquire_uninstall_guard()
            .map_err(coordination_error)?;
        let marker = SetupMarker::read(&directory.join(protocol::SETUP_MARKER_FILE))?;
        let marker_digest = marker
            .as_ref()
            .map(|(_, file)| protocol::marker_digest(file))
            .transpose()
            .map_err(cleanup_error)?;
        let show_progress = marker
            .as_ref()
            .is_none_or(|(m, _)| m.backends.is_none_or(|b| b.includes_acl()));
        let group = marker.and_then(|(m, _)| m.accounts).and_then(|accounts| {
            let expected = account_names(&owner);
            (accounts.group_name == expected.group_name
                && crate::win::account_sid(&accounts.group_name)
                    .is_ok_and(|sid| sid == accounts.group_sid))
            .then_some(accounts.group_sid)
        });
        let active = directory.join(CAPABILITY_STATE_NAME);
        let live = exists(&active)?
            || exists(&active.with_extension("json"))?
            || exists(&active.with_extension("json.backup"))?
            || marker_digest.is_some();
        let mut report = WindowsUninstallReport::default();
        let mut recover = |store: &CapabilityStateStore, group: Option<&str>| {
            if show_progress {
                progress(WindowsUninstallProgress::default());
            }
            let (restored, remaining) = FilesystemAclEnforcement::cleanup_uninstall(
                store,
                group,
                &mut |completed, total| {
                    if show_progress {
                        progress(WindowsUninstallProgress {
                            completed: completed as u64,
                            total: total as u64,
                        });
                    }
                },
            )
            .map_err(cleanup_error)?;
            report.restored += restored as u64;
            report.unresolved += remaining as u64;
            Ok::<_, WindowsSetupError>(remaining != 0)
        };
        let deferred = live && recover(&store, group.as_deref())?;
        // Newer installations can have restored an older descriptor. Retry
        // retired installations only under the same exclusive lifetime lease.
        for (path, saved_group) in storage::retired_databases(&directory).map_err(cleanup_error)? {
            let saved = store.retired(path);
            saved
                .verify_retired(saved_group.as_deref())
                .map_err(cleanup_error)?;
            recover(&saved, saved_group.as_deref())?;
        }
        let proof = protocol::CleanupProof {
            marker: marker_digest,
            database: live
                .then(|| store.uninstall_digest())
                .transpose()
                .map_err(cleanup_error)?,
            group_sid: group,
            deferred,
        };
        guard.release();
        self.run_helper(protocol::SetupOperation::Uninstall, Some(proof))?;
        match self.status()? {
            WindowsSetupStatus::Missing { .. } => Ok(report),
            _ => Err(WindowsSetupError::HelperExitMismatch { exit_code: 0 }),
        }
    }

    /// Retry permissions saved by earlier uninstalls without removing the current setup.
    ///
    /// A dry run counts records in `unresolved` without modifying any files.
    /// With `discard`, permanently forget the saved permissions instead of retrying.
    /// This leaves file permissions unchanged and counts discarded records in `restored`.
    /// Stop all runners first. Neither operation requests elevation.
    pub fn prune_recovery(
        &self,
        discard: bool,
        dry_run: bool,
    ) -> Result<WindowsUninstallReport, WindowsSetupError> {
        let owner = crate::win::current_user_sid()
            .map_err(|source| WindowsSetupError::CurrentUserSid { source })?;
        let directory = self.state_directory_for(&owner)?;
        let mut report = WindowsUninstallReport::default();
        if !exists(&directory)? {
            return Ok(report);
        }
        let store = CapabilityStateStore::new(&directory, &owner);
        let _guard = store
            .acquire_uninstall_guard()
            .map_err(coordination_error)?;
        for (path, group) in storage::retired_databases(&directory).map_err(cleanup_error)? {
            let saved = store.retired(path);
            let group = group.as_deref();
            if dry_run {
                report.unresolved += saved.inspect_retired(group).map_err(cleanup_error)? as u64;
            } else if discard {
                report.restored +=
                    saved.discard_retired(group, false).map_err(cleanup_error)? as u64;
            } else {
                saved.verify_retired(group).map_err(cleanup_error)?;
                let (restored, remaining) =
                    FilesystemAclEnforcement::cleanup_uninstall(&saved, group, &mut |_, _| {})
                        .map_err(cleanup_error)?;
                report.restored += restored as u64;
                report.unresolved += remaining as u64;
                if remaining == 0 {
                    saved.discard_retired(group, true).map_err(cleanup_error)?;
                }
            }
        }
        Ok(report)
    }
}

fn coordination_error(source: CapabilityStateStoreError) -> WindowsSetupError {
    match source {
        CapabilityStateStoreError::ActiveChildren => WindowsSetupError::ActiveSandboxes,
        source => WindowsSetupError::UninstallCoordination {
            source: Box::new(source),
        },
    }
}

fn cleanup_error(source: impl std::error::Error + Send + Sync + 'static) -> WindowsSetupError {
    WindowsSetupError::UninstallFilesystemCleanup {
        source: Box::new(source),
    }
}

fn exists(path: &Path) -> Result<bool, WindowsSetupError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(WindowsSetupError::StateRead {
            path: path.to_owned(),
            source,
        }),
    }
}
