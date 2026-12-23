// SPDX-License-Identifier: Apache-2.0

//! Serialized multi-process access to protected capability-SID state.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};

use thiserror::Error;
use windows_sys::Win32::Foundation::{
    ERROR_LOCK_VIOLATION, GENERIC_WRITE, GetLastError, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL, REPLACEFILE_WRITE_THROUGH, ReplaceFileW,
};

use crate::ValidatedPathError;
use crate::capability::lock::{CapabilityLock, CapabilityLockError};
use crate::capability::state::journal::{self, Record};
use crate::capability::state::{
    CAPABILITY_LOCK_NAME, CAPABILITY_STATE_NAME, CapabilityRole, CapabilityState,
    CapabilityStateError, FilesystemCapability, ManagedAclObject, ManagedAclParent,
    MaterializedObject, NamedPipeAclObject, PersistedDacl, PersistedFileIdentity, authority_key,
    entry_key,
};
use crate::capability::state_runtime::{
    AclMutationRecovery, CapabilityStateTransitionError, InheritedAclReleaseRecovery,
    MaterializationEvidence, MaterializationRecovery, PendingMaterializationRemovalView,
    PendingMaterializationView,
};
use crate::error::WindowsSetupVerificationError;
use crate::filesystem::path::ValidatedPath;
use crate::native_strings::wide_path;

pub(crate) struct CapabilityStateSession<'store> {
    store: &'store CapabilityStateStore,
    journal: Option<JournalWriter>,
    failed: bool,
    lock: CapabilityLock,
    state: CapabilityState,
}

struct JournalWriter {
    file: File,
    digest: [u8; 32],
    last: Option<journal::DescriptorChange>,
    offset: u64,
    buffer: Vec<u8>,
    readback: Vec<u8>,
    verified: Option<File>,
}

#[derive(Clone)]
pub(crate) struct CapabilityStateStore {
    state_path: PathBuf,
    lock_path: PathBuf,
    owner_sid: String,
}

pub(crate) struct CapabilityActiveLease {
    _lock: CapabilityLock,
}

/// Serializes named-pipe ACL transactions across Cageforge processes while a
/// local-IPC boundary is active. The lock is independent from the filesystem
/// mutation and active-child ranges so unrelated sandboxes remain concurrent.
pub(crate) struct CapabilityLocalIpcLease {
    _lock: CapabilityLock,
}

pub(crate) struct CapabilityUninstallGuard {
    lock: CapabilityLock,
}

struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

#[derive(Debug, Error)]
pub(crate) enum CapabilityStateStoreError {
    #[error(transparent)]
    Model(#[from] CapabilityStateError),
    #[error(transparent)]
    Transition(#[from] CapabilityStateTransitionError),
    #[error(transparent)]
    Security(#[from] WindowsSetupVerificationError),
    #[error(transparent)]
    Lock(#[from] CapabilityLockError),
    #[error("cannot launch a Windows sandbox while setup uninstall is active")]
    UninstallInProgress,
    #[error("cannot uninstall Windows setup while a sandbox child is active")]
    ActiveChildren,
    #[error("protected capability-state path {path:?} is unsafe: {source}")]
    UnsafeProtectedPath {
        path: PathBuf,
        #[source]
        source: ValidatedPathError,
    },
    #[error("failed to clone the pinned protected capability-state handle {path:?}: {source}")]
    ProtectedHandleClone {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read protected capability-SID state {path:?}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to prepare atomic capability-SID state replacement {path:?}: {source}")]
    ReplacementOpen {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to write protected capability-SID state {path:?}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to atomically replace protected capability-SID state {path:?}: {source}")]
    Replace {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "failed to recover protected capability-SID state from {backup:?} to {state:?}: Windows error {code}"
    )]
    RecoveryMove {
        backup: PathBuf,
        state: PathBuf,
        code: u32,
    },
    #[error("capability-SID state differs after durable write read-back")]
    ReadBackMismatch,
}

#[allow(unsafe_code)]
fn verify_single_link(file: &File, path: &Path) -> Result<(), CapabilityStateStoreError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &raw mut info) } == 0 {
        return Err(CapabilityStateStoreError::Read {
            path: path.to_owned(),
            source: io::Error::last_os_error(),
        });
    }
    if info.nNumberOfLinks != 1 {
        return Err(CapabilityStateStoreError::Read {
            path: path.to_owned(),
            source: io::Error::other("journal must have a single link"),
        });
    }
    Ok(())
}

impl CapabilityStateSession<'_> {
    pub(crate) fn owner_sid(&self) -> &str {
        &self.store.owner_sid
    }

    pub(crate) fn ensure_authorities(
        &mut self,
        profile_sha256: &str,
        roots: impl IntoIterator<Item = (PathBuf, CapabilityRole)>,
    ) -> Result<Vec<String>, CapabilityStateStoreError> {
        let mut seen = BTreeSet::new();
        let mut created = Vec::new();
        let mut capabilities = Vec::new();
        for (path, role) in roots {
            let key = authority_key(profile_sha256, &role, &path);
            if seen.contains(&key) {
                continue;
            }
            let found = self
                .state
                .entries
                .binary_search_by(|entry| entry_key(entry).cmp(&key));
            seen.insert(key);
            if let Ok(index) = found {
                capabilities.push(self.state.entries[index].sid.clone());
                continue;
            }
            self.ensure_journal()?;
            let sid = self
                .state
                .ensure_authority(profile_sha256, role.clone(), path.clone())?
                .to_owned();
            created.push(FilesystemCapability {
                profile_sha256: profile_sha256.to_owned(),
                role,
                path,
                sid: sid.clone(),
            });
            capabilities.push(sid);
        }
        if !created.is_empty() {
            self.state.validate()?;
            self.append(Record::Authorities(created))?;
        }
        Ok(capabilities)
    }

    pub(crate) fn read_base_sid(&self) -> Result<String, CapabilityStateStoreError> {
        self.state.read_base_sid().map_err(Into::into)
    }

    pub(crate) fn pending_acl_path(&self) -> Option<&Path> {
        self.state.pending_acl_path()
    }

    pub(crate) fn pending_inherited_acl_release(&self) -> Option<&ManagedAclObject> {
        self.state.pending_inherited_acl_release()
    }

    pub(crate) fn begin_acl_mutation(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state
            .begin_acl_mutation(path, identity, before, after)?;
        self.append_acl_intent()
    }

    pub(crate) fn begin_inherited_acl_mutation(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
        parent: ManagedAclParent,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state
            .begin_inherited_acl_mutation(path, identity, before, after, parent)?;
        self.append_acl_intent()
    }

    pub(crate) fn resolve_acl_mutation(
        &mut self,
        identity: &PersistedFileIdentity,
        actual: &PersistedDacl,
    ) -> Result<AclMutationRecovery, CapabilityStateStoreError> {
        self.ensure_journal()?;
        let recovery = self.state.resolve_acl_mutation(identity, actual)?;
        self.append(Record::Resolved {
            applied: recovery == AclMutationRecovery::Next,
        })?;
        Ok(recovery)
    }

    /// Only for successful handle readback in a series of ACL changes.
    /// Until the next flush the durable intent is the recovery point. Keep
    /// one no-delete handle pinned through that flush. Reconciliation, failure
    /// and rollback paths use the synchronous resolve method above.
    pub(crate) fn confirm_verified_acl(
        &mut self,
        path: &ValidatedPath,
        identity: &PersistedFileIdentity,
        actual: &PersistedDacl,
    ) -> Result<AclMutationRecovery, CapabilityStateStoreError> {
        self.ensure_journal()?;
        let journal = self
            .journal
            .as_mut()
            .ok_or(CapabilityStateStoreError::ReadBackMismatch)?;
        if journal.verified.is_some() {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        let recovery = self.state.resolve_acl_mutation(identity, actual)?;
        if recovery == AclMutationRecovery::Next
            && let Ok(pin) = path.try_clone_file()
        {
            journal.verified = Some(pin);
        } else {
            self.append(Record::Resolved {
                applied: recovery == AclMutationRecovery::Next,
            })?;
        }
        Ok(recovery)
    }

    pub(crate) fn begin_inherited_acl_release(
        &mut self,
        path: &Path,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.begin_inherited_acl_release(path, identity)?;
        self.append(Record::Release(Box::new(
            self.state
                .pending_inherited_acl_release
                .clone()
                .ok_or(CapabilityStateError::InvalidAclMutation)?,
        )))
    }

    pub(crate) fn resolve_inherited_acl_release(
        &mut self,
        identity: &PersistedFileIdentity,
        recovery: InheritedAclReleaseRecovery,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state
            .resolve_inherited_acl_release(identity, recovery)?;
        self.append(Record::Resolved {
            applied: recovery == InheritedAclReleaseRecovery::Released,
        })
    }

    pub(crate) fn begin_read_revocation(
        &mut self,
        object: &ManagedAclObject,
        replacement: &PersistedFileIdentity,
        after: &PersistedDacl,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.managed_identity(object.identity()) != Some(object)
            || self.managed_identity(replacement).is_some()
            || self.pending_acl_path().is_some()
            || self.pending_inherited_acl_release().is_some()
            || self.pending_materialization().is_some()
            || self.pending_materialization_removal().is_some()
        {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        self.ensure_journal()?;
        self.append(Record::RevokeCopiedReads(Box::new(
            journal::ReadRevocation {
                path: object.path().to_owned(),
                deleted: object.identity().clone(),
                replacement: replacement.clone(),
                before: object.current().clone(),
                after: after.clone(),
            },
        )))
    }

    pub(crate) fn finish_read_revocation(
        &mut self,
        object: &ManagedAclObject,
    ) -> Result<(), CapabilityStateStoreError> {
        self.append(Record::Resolved { applied: true })?;
        self.state.acl_objects.replace(object.path(), None)?;
        Ok(())
    }

    /// No descriptor was written. Until the final checkpoint a retry must
    /// independently prove deletion again, even if other records were flushed.
    pub(crate) fn retire_deleted_acl(
        &mut self,
        object: &ManagedAclObject,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.managed_identity(object.identity()) != Some(object)
            || self.pending_acl_path().is_some()
            || self.pending_inherited_acl_release().is_some()
        {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        self.ensure_journal()?;
        self.state.acl_objects.replace(object.path(), None)?;
        Ok(())
    }

    pub(crate) fn managed_acl_objects(&self) -> impl Iterator<Item = &ManagedAclObject> {
        self.state.acl_objects.paths.values()
    }

    pub(crate) fn checked_acl_object(
        &self,
        path: &Path,
        identity: &PersistedFileIdentity,
        current: &PersistedDacl,
    ) -> Result<Option<&ManagedAclObject>, CapabilityStateTransitionError> {
        self.state.checked_acl_object(path, identity, current)
    }

    pub(crate) fn managed_identity(
        &self,
        identity: &PersistedFileIdentity,
    ) -> Option<&ManagedAclObject> {
        let records = &self.state.acl_objects;
        records.paths.get(records.identities.get(identity)?)
    }

    pub(crate) fn managed_ancestor(&self, path: &Path) -> Option<&ManagedAclObject> {
        cageforge_path::NativePathKey::new(path).ancestor_in(&self.state.acl_objects.paths)
    }

    pub(crate) fn named_pipe_acl_objects(&self) -> &[NamedPipeAclObject] {
        self.state.named_pipe_acl_objects()
    }

    pub(crate) fn resolve_named_pipe_acl(
        &mut self,
        name: &str,
        actual: &PersistedDacl,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.resolve_named_pipe_acl(name, actual)?;
        self.append(Record::PipeRestored {
            name: name.to_owned(),
            original: actual.clone(),
        })
    }

    pub(crate) fn materialized_object(&self, path: &Path) -> Option<&MaterializedObject> {
        self.state.materialized_object(path)
    }

    pub(crate) fn materialized_objects(&self) -> &[MaterializedObject] {
        self.state.materialized_objects()
    }

    pub(crate) fn filesystem_cleanup_complete(&self) -> bool {
        self.state.filesystem_cleanup_complete()
    }

    pub(crate) fn pending_materialization(&self) -> Option<PendingMaterializationView<'_>> {
        self.state.pending_materialization()
    }

    pub(crate) fn begin_materialization(
        &mut self,
        path: PathBuf,
        descriptor: PersistedDacl,
        marker_path: PathBuf,
        marker_descriptor: PersistedDacl,
        marker_nonce: [u8; 32],
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.begin_materialization(
            path,
            descriptor,
            marker_path,
            marker_descriptor,
            marker_nonce,
        )?;
        self.append(Record::Create(Box::new(
            self.state
                .pending_materialization
                .clone()
                .ok_or(CapabilityStateError::InvalidMaterialization)?,
        )))
    }

    pub(crate) fn resolve_materialization(
        &mut self,
        evidence: Option<MaterializationEvidence>,
    ) -> Result<MaterializationRecovery, CapabilityStateStoreError> {
        self.ensure_journal()?;
        let ids = evidence.as_ref().map(MaterializationEvidence::identities);
        let recovery = self.state.resolve_materialization(evidence)?;
        self.append(Record::Created(ids))?;
        Ok(recovery)
    }

    pub(crate) fn pending_materialization_removal(
        &self,
    ) -> Option<PendingMaterializationRemovalView<'_>> {
        self.state.pending_materialization_removal()
    }

    pub(crate) fn begin_materialization_removal(
        &mut self,
        path: &Path,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.begin_materialization_removal(path)?;
        self.append(Record::Remove(path.to_owned()))
    }

    pub(crate) fn arm_materialized_directory_removal(
        &mut self,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.arm_materialized_directory_removal(identity)?;
        self.append(Record::MarkerRemoved(identity.clone()))
    }

    pub(crate) fn resolve_materialization_removal(
        &mut self,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.state.resolve_materialization_removal(identity)?;
        self.append(Record::DirectoryRemoved(identity.clone()))
    }

    pub(crate) fn finish(mut self) -> Result<(), CapabilityStateStoreError> {
        if self.failed {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        if self
            .journal
            .as_ref()
            .is_some_and(|writer| writer.verified.is_some())
        {
            self.flush_records(None)?;
        }
        if self.journal.take().is_some() {
            self.store.write_locked(&self.state)?;
        }
        drop(self.lock);
        Ok(())
    }

    fn ensure_journal(&mut self) -> Result<(), CapabilityStateStoreError> {
        if self.failed {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        if self.journal.is_some() {
            return Ok(());
        }
        let path = &self.store.state_path;
        let pinned = ValidatedPath::open_for_journal(path).map_err(|source| {
            CapabilityStateStoreError::UnsafeProtectedPath {
                path: path.clone(),
                source,
            }
        })?;
        let file = pinned.try_clone_file().map_err(|source| {
            CapabilityStateStoreError::ProtectedHandleClone {
                path: path.clone(),
                source,
            }
        })?;
        let mut file = crate::setup::verification::paths::verify_open_protected_dacl(
            file,
            path,
            &self.store.owner_sid,
            false,
        )?;
        verify_single_link(&file, path)?;
        let mut snapshot = Vec::new();
        file.read_to_end(&mut snapshot)
            .map_err(|source| CapabilityStateStoreError::Read {
                path: path.clone(),
                source,
            })?;
        if snapshot.contains(&0) || CapabilityState::decode(&snapshot)? != self.state {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        self.journal = Some(JournalWriter {
            file,
            digest: journal::digest(&snapshot),
            offset: snapshot.len() as u64,
            buffer: Vec::new(),
            readback: Vec::new(),
            verified: None,
            last: None,
        });
        Ok(())
    }

    fn append_acl_intent(&mut self) -> Result<(), CapabilityStateStoreError> {
        let pending = self
            .state
            .pending_acl_mutation
            .as_ref()
            .ok_or(CapabilityStateError::InvalidAclMutation)?;
        let journal = self
            .journal
            .as_mut()
            .ok_or(CapabilityStateStoreError::ReadBackMismatch)?;
        let record = Record::intent(pending, &mut journal.last);
        self.append(record)
    }

    fn append(&mut self, record: Record) -> Result<(), CapabilityStateStoreError> {
        self.flush_records(Some(&record))
    }

    fn flush_records(&mut self, record: Option<&Record>) -> Result<(), CapabilityStateStoreError> {
        self.failed = true;
        let journal = self
            .journal
            .as_mut()
            .ok_or(CapabilityStateStoreError::ReadBackMismatch)?;
        journal.flush(&self.store.state_path, record)?;
        self.failed = false;
        Ok(())
    }
}

impl JournalWriter {
    fn flush(
        &mut self,
        path: &Path,
        record: Option<&Record>,
    ) -> Result<(), CapabilityStateStoreError> {
        let bytes = &mut self.buffer;
        let next = journal::encode_batch(bytes, &self.digest, self.verified.is_some(), record)?;
        self.readback.resize(bytes.len(), 0);
        let file = &mut self.file;
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            file.seek(SeekFrom::Start(self.offset))?;
            file.read_exact(&mut self.readback)
        })();
        result.map_err(|source| CapabilityStateStoreError::Write {
            path: path.to_owned(),
            source,
        })?;
        if self.readback != *bytes {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        self.offset += bytes.len() as u64;
        self.digest = next;
        self.verified = None;
        Ok(())
    }
}

impl CapabilityStateStore {
    pub(crate) fn new(state_directory: &Path, owner_sid: &str) -> Self {
        Self {
            state_path: state_directory.join(CAPABILITY_STATE_NAME),
            lock_path: state_directory.join(CAPABILITY_LOCK_NAME),
            owner_sid: owner_sid.to_string(),
        }
    }

    /// Decode under the same lock as a writer, leaving all recovery artifacts in place.
    pub(crate) fn validate_primary(&self) -> Result<(), CapabilityStateStoreError> {
        let _lock = self.lock()?;
        self.read_protected_state(&self.state_path)?;
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<(), CapabilityStateStoreError> {
        self.begin()?.finish()
    }

    pub(crate) fn acquire_active_lease(
        &self,
    ) -> Result<CapabilityActiveLease, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        match CapabilityLock::acquire_file(file, 1, false, None, "active-sandbox lifetime") {
            Err(CapabilityLockError::Acquire {
                code: ERROR_LOCK_VIOLATION,
                ..
            }) => Err(CapabilityStateStoreError::UninstallInProgress),
            Err(error) => Err(error.into()),
            Ok(lock) => Ok(CapabilityActiveLease { _lock: lock }),
        }
    }

    pub(crate) fn try_acquire_local_ipc_lease(
        &self,
    ) -> Result<Option<CapabilityLocalIpcLease>, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        let lock = match CapabilityLock::acquire_file(file, 2, true, None, "local-IPC ACL") {
            Ok(lock) => lock,
            Err(CapabilityLockError::Acquire {
                code: ERROR_LOCK_VIOLATION,
                ..
            }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(CapabilityLocalIpcLease { _lock: lock }))
    }

    pub(crate) fn acquire_uninstall_guard(
        &self,
    ) -> Result<CapabilityUninstallGuard, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        match CapabilityLock::acquire_file(file, 1, true, None, "setup-uninstall exclusion") {
            Err(CapabilityLockError::Acquire {
                code: ERROR_LOCK_VIOLATION,
                ..
            }) => Err(CapabilityStateStoreError::ActiveChildren),
            Err(error) => Err(error.into()),
            Ok(lock) => Ok(CapabilityUninstallGuard { lock }),
        }
    }

    pub(crate) fn begin(&self) -> Result<CapabilityStateSession<'_>, CapabilityStateStoreError> {
        let lock = self.lock()?;
        let state = self.read_locked()?;
        Ok(CapabilityStateSession {
            store: self,
            journal: None,
            failed: false,
            lock,
            state,
        })
    }

    fn lock(&self) -> Result<CapabilityLock, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        CapabilityLock::acquire_file(
            file,
            0,
            true,
            Some(&self.state_path),
            "capability-state mutation",
        )
        .map_err(Into::into)
    }

    #[allow(unsafe_code)]
    fn create_protected_replacement(&self, path: &Path) -> Result<File, CapabilityStateStoreError> {
        let parent = path
            .parent()
            .ok_or_else(|| CapabilityStateStoreError::ReplacementOpen {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "capability-state replacement has no parent",
                ),
            })?;
        let _parent = ValidatedPath::open_for_acl(parent).map_err(|source| {
            CapabilityStateStoreError::UnsafeProtectedPath {
                path: parent.to_path_buf(),
                source,
            }
        })?;
        let descriptor = state_file_security_descriptor(&self.owner_sid)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let path_wide = wide_path(path);
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL | DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &raw const attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(CapabilityStateStoreError::ReplacementOpen {
                path: path.to_path_buf(),
                source: io::Error::from_raw_os_error(unsafe { GetLastError() } as i32),
            });
        }
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        crate::setup::verification::paths::verify_open_protected_dacl(
            file,
            path,
            &self.owner_sid,
            false,
        )
        .map_err(CapabilityStateStoreError::Security)
    }

    fn open_protected_file(&self, path: &Path) -> Result<std::fs::File, CapabilityStateStoreError> {
        let pinned = ValidatedPath::open_file_for_readback(path).map_err(|source| {
            CapabilityStateStoreError::UnsafeProtectedPath {
                path: path.to_path_buf(),
                source,
            }
        })?;
        crate::setup::verification::paths::verify_protected_dacl(path, &self.owner_sid, false)?;
        pinned
            .try_clone_file()
            .map_err(|source| CapabilityStateStoreError::ProtectedHandleClone {
                path: path.to_path_buf(),
                source,
            })
    }

    fn read_protected_state(
        &self,
        path: &Path,
    ) -> Result<CapabilityState, CapabilityStateStoreError> {
        Ok(CapabilityState::decode(&self.read_protected_bytes(path)?)?)
    }

    fn read_protected_bytes(&self, path: &Path) -> Result<Vec<u8>, CapabilityStateStoreError> {
        let mut file =
            crate::setup::verification::paths::verify_protected_dacl(path, &self.owner_sid, false)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| CapabilityStateStoreError::Read {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(bytes)
    }

    fn read_locked(&self) -> Result<CapabilityState, CapabilityStateStoreError> {
        self.recover_missing_state_from_backup()?;
        let bytes = self.read_protected_bytes(&self.state_path)?;
        let state = CapabilityState::decode(&bytes)?;
        if bytes.contains(&0) {
            self.write_locked(&state)?;
        }
        remove_stale_replacement(&self.state_path.with_extension("json.next"))?;
        remove_stale_replacement(&self.state_path.with_extension("json.backup"))?;
        Ok(state)
    }

    #[allow(unsafe_code)]
    fn write_locked(&self, state: &CapabilityState) -> Result<(), CapabilityStateStoreError> {
        let encoded = state.encode()?;
        let replacement_path = self.state_path.with_extension("json.next");
        let backup_path = self.state_path.with_extension("json.backup");
        verify_existing_regular_replacement(&backup_path)?;
        remove_stale_replacement(&replacement_path)?;
        remove_stale_replacement(&backup_path)?;
        let mut file = self.create_protected_replacement(&replacement_path)?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|source| CapabilityStateStoreError::Write {
                path: replacement_path.clone(),
                source,
            })?;
        drop(file);
        let state_path_wide = wide_path(&self.state_path);
        let replacement_path_wide = wide_path(&replacement_path);
        let backup_path_wide = wide_path(&backup_path);
        if unsafe {
            ReplaceFileW(
                state_path_wide.as_ptr(),
                replacement_path_wide.as_ptr(),
                backup_path_wide.as_ptr(),
                REPLACEFILE_WRITE_THROUGH,
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0
        {
            let source = io::Error::last_os_error();
            self.recover_missing_state_from_backup()?;
            return Err(CapabilityStateStoreError::Replace {
                path: self.state_path.clone(),
                source,
            });
        }
        // encode() validated this image. An exact readback verifies the entire
        // replacement without decoding and validating the same journal again.
        if self.read_protected_bytes(&self.state_path)? != encoded {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        remove_stale_replacement(&backup_path)
    }

    #[allow(unsafe_code)]
    fn recover_missing_state_from_backup(&self) -> Result<(), CapabilityStateStoreError> {
        match fs::symlink_metadata(&self.state_path) {
            Ok(_) => return Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CapabilityStateStoreError::Read {
                    path: self.state_path.clone(),
                    source,
                });
            }
        }

        let backup_path = self.state_path.with_extension("json.backup");
        let expected = self.read_protected_state(&backup_path)?;
        let backup_path_wide = wide_path(&backup_path);
        let state_path_wide = wide_path(&self.state_path);
        if unsafe {
            MoveFileExW(
                backup_path_wide.as_ptr(),
                state_path_wide.as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(CapabilityStateStoreError::RecoveryMove {
                backup: backup_path,
                state: self.state_path.clone(),
                code: unsafe { GetLastError() },
            });
        }
        if self.read_protected_state(&self.state_path)? == expected {
            Ok(())
        } else {
            Err(CapabilityStateStoreError::ReadBackMismatch)
        }
    }
}

impl CapabilityUninstallGuard {
    pub(crate) fn release(self) {
        drop(self.lock);
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn remove_stale_replacement(path: &Path) -> Result<(), CapabilityStateStoreError> {
    match fs::symlink_metadata(path) {
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CapabilityStateStoreError::ReplacementOpen {
            path: path.to_path_buf(),
            source,
        }),
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 =>
        {
            fs::remove_file(path).map_err(|source| CapabilityStateStoreError::ReplacementOpen {
                path: path.to_path_buf(),
                source,
            })
        }
        Ok(_) => Err(CapabilityStateStoreError::ReplacementOpen {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "atomic state replacement path is not a regular file",
            ),
        }),
    }
}

fn verify_existing_regular_replacement(path: &Path) -> Result<(), CapabilityStateStoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 =>
        {
            Ok(())
        }
        Ok(_) => Err(CapabilityStateStoreError::ReplacementOpen {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "atomic state replacement path is not a regular non-reparse file",
            ),
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CapabilityStateStoreError::ReplacementOpen {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[allow(unsafe_code)]
fn state_file_security_descriptor(
    owner_sid: &str,
) -> Result<LocalSecurityDescriptor, CapabilityStateStoreError> {
    if owner_sid.contains('\0') {
        return Err(CapabilityStateStoreError::ReplacementOpen {
            path: PathBuf::from(CAPABILITY_STATE_NAME),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "capability-state owner SID contains NUL",
            ),
        });
    }
    let sddl = format!("O:{owner_sid}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner_sid})");
    let sddl = sddl
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(CapabilityStateStoreError::ReplacementOpen {
            path: PathBuf::from(CAPABILITY_STATE_NAME),
            source: io::Error::from_raw_os_error(unsafe { GetLastError() } as i32),
        });
    }
    Ok(LocalSecurityDescriptor(descriptor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_journal_io_never_advances_the_chain_or_releases_the_pin() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let path = fixture.path();
        for file in [File::open(path).unwrap(), fixture.reopen().unwrap()] {
            // Read-only handle rejects the write. The writable handle starts
            // one byte earlier than expected, so exact readback must fail.
            let mut writer = JournalWriter {
                file,
                digest: [9; 32],
                offset: 1,
                last: None,
                buffer: Vec::new(),
                readback: Vec::new(),
                verified: Some(fixture.reopen().unwrap()),
            };
            assert!(matches!(
                writer.flush(path, None),
                Err(CapabilityStateStoreError::Write { .. })
            ));
            assert_eq!(writer.digest, [9; 32]);
            assert_eq!(writer.offset, 1);
            assert!(writer.verified.is_some());
        }
    }
}
