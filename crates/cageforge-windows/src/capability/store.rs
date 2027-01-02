// SPDX-License-Identifier: Apache-2.0

//! Serialized multi-process access to protected capability-SID state.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cageforge_path::NativePathKey;
use thiserror::Error;
use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;

use crate::ValidatedPathError;
use crate::capability::lock::{
    CapabilityLock, CapabilityLockError,
    LockWait::{Immediate, Journal},
};
use crate::capability::snapshot::{AclIndex, CacheKey, LaunchSnapshot, SessionCache};
use crate::capability::state::journal::{self, Record};
use crate::capability::state::{
    CAPABILITY_LOCK_NAME, CAPABILITY_STATE_NAME, CapabilityRole, CapabilityState,
    CapabilityStateError, FilesystemCapability, ManagedAclObject, ManagedAclParent,
    MaterializedObject, NamedPipeAclObject, PersistedDacl, PersistedFileIdentity, authority_key,
    entry_key, managed_acl_key,
};
use crate::capability::state::{database, storage};
use crate::capability::state_runtime::{
    AclMutationRecovery, CapabilityStateTransitionError, InheritedAclReleaseRecovery,
    MaterializationEvidence, MaterializationRecovery, PendingMaterializationRemovalView,
    PendingMaterializationView,
};
use crate::error::WindowsSetupVerificationError;
use crate::filesystem::path::ValidatedPath;

pub(crate) type DatabaseProof = ((u32, u32, u32), [u8; 32]);

/// A read-only report cannot be passed to a native mutation or recovery path.
#[derive(Debug)]
pub(crate) struct JournalSummary {
    pub(crate) projects: Vec<super::state::ProjectUse>,
    pub(crate) unassigned: bool,
    pub(crate) objects: usize,
    pub(crate) database_bytes: u64,
    pub(crate) cleanup: (Option<u64>, u64),
}

pub(crate) struct CapabilityStateSession<'store> {
    pub(super) store: &'store CapabilityStateStore,
    pub(super) database: storage::ProtectedDatabase,
    index: Option<AclIndex>,
    cache: Option<Arc<CacheKey>>,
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
    receipts: Vec<u8>,
    verified: Option<File>,
}

/// Tracks verified writes under the same lock as the durable batch intent.
pub(crate) struct LeafProgress<'a> {
    writer: &'a mut JournalWriter,
    path: &'a Path,
    applied: u8,
    writing: bool,
}

#[derive(Clone)]
pub(crate) struct CapabilityStateStore {
    pub(crate) cache: Arc<SessionCache>,
    state_path: PathBuf,
    lock_path: PathBuf,
    pub(super) owner_sid: String,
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
    #[error(transparent)]
    Database(#[from] database::DatabaseError),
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
    #[error("failed to write protected capability-SID state {path:?}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("capability-SID state differs after durable write read-back")]
    ReadBackMismatch,
}

impl CapabilityStateSession<'_> {
    // PolicyUse consumes this once, under byte zero, before any ACL change.
    pub(super) fn launch_maintenance(
        &mut self,
    ) -> Result<Option<database::Maintenance>, CapabilityStateStoreError> {
        if let Some(index) = &mut self.index {
            return Ok(index.maintenance.take());
        }
        Ok(self.database.maintenance()?)
    }

    pub(crate) fn track_project(
        &mut self,
        project: super::state::ProjectUse,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.state.projects.iter().any(|p| {
            p.identity == project.identity
                && p.profile == project.profile
                && p.package == project.package
                && p.capability == project.capability
        }) {
            return Ok(());
        }
        self.ensure_journal()?;
        self.state.projects.push(project.clone());
        self.state.validate_metadata()?;
        self.append(Record::Project(project))
    }

    pub(crate) fn forget_projects(
        &mut self,
        id: Option<PersistedFileIdentity>,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.state.projects.is_empty() && self.state.entries.is_empty() && !self.state.unassigned
        {
            return Ok(());
        }
        self.ensure_journal()?;
        self.state.forget_projects(id.as_ref())?;
        self.state.validate_metadata()?;
        // Commit membership retirement only in the final SQLite transaction.
        // A crash must keep ownership for all objects awaiting new deletion proof.
        Ok(())
    }

    pub(crate) fn forget_profile(
        &mut self,
        profile: &str,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.state.unassigned || !self.state.projects.iter().any(|p| p.profile == profile) {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        self.ensure_journal()?;
        self.state.projects.retain(|p| p.profile != profile);
        self.state.entries.retain(|e| e.profile_sha256 != profile);
        self.state.validate_metadata()?;
        Ok(())
    }

    pub(crate) fn metadata(&self) -> &CapabilityState {
        &self.state
    }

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

    /// Keep the journal armed until the entire verified prefix is durable.
    /// The caller pins every leaf and its parent until this call returns.
    pub(crate) fn apply_leaf_batch<E>(
        &mut self,
        batch: journal::LeafBatch,
        change: impl FnOnce(&journal::LeafBatch, &mut LeafProgress<'_>) -> Result<(), E>,
    ) -> Result<(usize, Option<E>), CapabilityStateStoreError> {
        self.ensure_journal()?;
        if let Some(index) = &self.index
            && (batch.members.first().is_some_and(|(path, _)| {
                NativePathKey::new(path)
                    .ancestor_lookup(|ancestor| index.find(ancestor))
                    .is_some()
            }) || batch.members.iter().any(|(path, id)| {
                index.identity(id).is_some() || index.find(&NativePathKey::new(path)).is_some()
            }))
        {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        let validated = batch.validate(&self.state)?;
        let intent = Record::LeafBatch(Box::new(batch));
        self.flush_records(Some(&intent))?;
        self.failed = true;
        let Record::LeafBatch(batch) = intent else {
            unreachable!()
        };
        let mut progress = LeafProgress {
            writer: self
                .journal
                .as_mut()
                .ok_or(CapabilityStateStoreError::ReadBackMismatch)?,
            path: &self.store.state_path,
            applied: 0,
            writing: false,
        };
        let failure = change(&batch, &mut progress).err();
        let applied = progress.applied;
        let count = usize::from(applied);
        if progress.writing || failure.is_none() && count != batch.members.len() {
            // A write or its confirmation failed. Keep the last durable intent.
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        if failure.is_some() && self.state.recover_leaf_prefix(&batch)?.0 < count {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        validated.apply_prefix(&mut self.state, count)?;
        self.append(Record::LeafCommit { applied })?;
        Ok((count, failure))
    }

    pub(crate) fn begin_acl_mutation(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
    ) -> Result<(), CapabilityStateStoreError> {
        self.ensure_journal()?;
        self.promote(&path, &identity)?;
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
        self.promote(&path, &identity)?;
        self.state
            .begin_inherited_acl_mutation(path, identity, before, after, parent)?;
        self.append_acl_intent()
    }

    // Only between arming a restoration and the first attempt to write it.
    // A concurrent editor may have changed the DACL during the journal flush.
    // Keep the managed row intact without claiming we verified its contents.
    pub(crate) fn cancel_unwritten_restore(
        &mut self,
        object: &ManagedAclObject,
    ) -> Result<(), CapabilityStateStoreError> {
        if self
            .state
            .pending_acl_mutation
            .take_if(|pending| {
                pending.prior.as_ref() == Some(object) && pending.identity == object.identity
            })
            .is_none()
            && self
                .state
                .pending_inherited_acl_release
                .take_if(|pending| &pending.object == object)
                .is_none()
        {
            return Err(CapabilityStateError::InvalidAclMutation.into());
        }
        self.append(Record::Resolved { applied: false })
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
        self.promote(path, identity)?;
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
        self.promote(object.path(), object.identity())?;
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
        self.promote(object.path(), object.identity())?;
        self.state.acl_objects.replace(object.path(), None)?;
        Ok(())
    }

    pub(crate) fn has_writes(&self) -> bool {
        self.journal.is_some()
    }

    pub(crate) fn verified_index(&self) -> Option<DatabaseProof> {
        if self.journal.is_some() {
            return None;
        }
        self.cache.as_ref()?;
        self.index.as_ref()?.verification()
    }

    pub(crate) fn record_count(&self) -> usize {
        self.state.acl_objects.paths.len() + self.index.as_ref().map_or(0, AclIndex::len)
    }

    pub(crate) fn compact_records(
        &self,
    ) -> impl Iterator<Item = (&PersistedFileIdentity, &Path, usize, &database::Descriptors)> {
        self.index.iter().flat_map(AclIndex::records)
    }

    pub(crate) fn in_use(&self, profile: &str) -> bool {
        self.store
            .range(super::maintenance::policy_slot(profile), true)
            .is_err()
    }

    pub(crate) fn managed_acl_objects(&self) -> impl Iterator<Item = &ManagedAclObject> {
        self.state
            .acl_objects
            .paths
            .values()
            .chain(self.index.iter().flat_map(AclIndex::iter))
    }

    pub(crate) fn matches_current_acl(
        &self,
        path: &Path,
        identity: &PersistedFileIdentity,
        current: &PersistedDacl,
    ) -> Result<bool, CapabilityStateTransitionError> {
        if self
            .index
            .as_ref()
            .is_some_and(|index| index.matches_current(path, identity, current))
        {
            return Ok(true);
        }
        Ok(self.checked_acl_object(path, identity, current)?.is_some())
    }

    pub(crate) fn checked_acl_object(
        &self,
        path: &Path,
        identity: &PersistedFileIdentity,
        current: &PersistedDacl,
    ) -> Result<Option<&ManagedAclObject>, CapabilityStateTransitionError> {
        if let Some(index) = &self.index {
            let key = NativePathKey::new(path);
            let alias = index
                .identity(identity)
                .is_some_and(|other| managed_acl_key(other) != key);
            if alias || index.find(&key).is_some() {
                return CapabilityState::check_record(
                    path,
                    identity,
                    current,
                    index.find(&key),
                    alias,
                );
            }
        }
        self.state.checked_acl_object(path, identity, current)
    }

    pub(crate) fn managed_identity(
        &self,
        identity: &PersistedFileIdentity,
    ) -> Option<&ManagedAclObject> {
        let records = &self.state.acl_objects;
        records
            .identities
            .get(identity)
            .and_then(|key| records.paths.get(key))
            .or_else(|| self.index.as_ref()?.identity(identity))
    }

    pub(crate) fn managed_ancestor(&self, path: &Path) -> Option<&ManagedAclObject> {
        let key = NativePathKey::new(path);
        match &self.index {
            Some(index) => key.ancestor_lookup(|ancestor| {
                self.state
                    .acl_objects
                    .paths
                    .get(ancestor)
                    .or_else(|| index.find(ancestor))
            }),
            None => key.ancestor_in(&self.state.acl_objects.paths),
        }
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
        self.index.as_ref().is_none_or(AclIndex::is_empty)
            && self.state.filesystem_cleanup_complete()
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

    /// Both identities are already gone. Keep this change in memory until
    /// checkpoint. A retry must prove deletion again, without replaying a
    /// marker or directory delete against a later occupant of the path.
    pub(crate) fn retire_deleted_materialization(
        &mut self,
        object: &MaterializedObject,
    ) -> Result<(), CapabilityStateStoreError> {
        if self.materialized_object(object.path()) != Some(object)
            || self.managed_identity(object.identity()).is_some()
            || self.managed_identity(object.marker_identity()).is_some()
        {
            return Err(CapabilityStateError::InvalidMaterializationRemoval.into());
        }
        self.ensure_journal()?;
        self.state.begin_materialization_removal(object.path())?;
        self.state
            .arm_materialized_directory_removal(object.identity())?;
        self.state
            .resolve_materialization_removal(object.identity())?;
        Ok(())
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

    pub(crate) fn finish(self) -> Result<(), CapabilityStateStoreError> {
        self.finish_observed().map(|_| ())
    }

    // Return the proof from the same locked transaction that checked every
    // restored row. No other writer can intervene between commit and readback.
    pub(crate) fn finish_observed(
        mut self,
    ) -> Result<Option<DatabaseProof>, CapabilityStateStoreError> {
        let mut proof = self.verified_index();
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
        if let Some(writer) = self.journal.take() {
            let digest = match self.index.take() {
                Some(index) => index.checkpoint(&self.database, &mut self.state)?,
                None => self.database.checkpoint(&mut self.state, None)?,
            };
            if self.cache.is_some() {
                proof = Some((self.database.identity()?, digest));
            }
            storage::delete(&writer.file).map_err(database::DatabaseError::Io)?;
        }
        drop(self.database);
        drop(self.lock);
        if let (Some(key), Some(index)) = (self.cache, self.index)
            && let Some(snapshot) = LaunchSnapshot::recycle(self.state, index)
        {
            key.put(snapshot);
        }
        Ok(proof)
    }

    fn promote(
        &mut self,
        path: &Path,
        id: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateStoreError> {
        if let Some(index) = &mut self.index {
            index.promote(&mut self.state.acl_objects, path, id)?;
        }
        Ok(())
    }

    fn ensure_journal(&mut self) -> Result<(), CapabilityStateStoreError> {
        if self.failed {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        if self.journal.is_some() {
            return Ok(());
        }
        self.failed = true;
        // Both indexes stay pinned under the mutation lock through read-back.
        let path = self.store.state_path.with_extension("intent");
        let mut file = self.store.files().create(&path)?;
        let mut digest = [0; 32];
        getrandom::fill(&mut digest).map_err(|source| CapabilityStateError::Random { source })?;
        let mut confirmed = [0; 32];
        file.write_all(&digest)
            .and_then(|()| file.sync_all())
            .and_then(|()| file.rewind())
            .and_then(|()| file.read_exact(&mut confirmed))
            .map_err(|source| CapabilityStateStoreError::Write { path, source })?;
        if confirmed != digest {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        self.database.arm(&digest)?;
        self.state.acl_objects.changed = Some(Default::default());
        self.journal = Some(JournalWriter {
            file,
            digest,
            offset: 32,
            buffer: Vec::new(),
            readback: Vec::new(),
            receipts: Vec::new(),
            verified: None,
            last: None,
        });
        self.failed = false;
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

impl LeafProgress<'_> {
    pub(crate) fn write<E: From<CapabilityStateStoreError>>(
        &mut self,
        write_and_verify: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        self.writing = true;
        write_and_verify()?;
        let applied = self
            .applied
            .checked_add(1)
            .ok_or(CapabilityStateStoreError::ReadBackMismatch)?;
        self.writer.record_leaf(self.path, applied)?;
        self.applied = applied;
        self.writing = false;
        Ok(())
    }
}

impl JournalWriter {
    // Make each successful readback visible to a new process. Sync and
    // read back the entire chain with the group commit before releasing pins.
    // A missing receipt never authorizes recovery of an extra target ACL.
    fn record_leaf(&mut self, path: &Path, applied: u8) -> Result<(), CapabilityStateStoreError> {
        let record = Record::LeafVerified { applied };
        let next = journal::encode_log(&mut self.buffer, &self.digest, false, Some(&record))?;
        self.file
            .write_all(&self.buffer)
            .map_err(|source| CapabilityStateStoreError::Write {
                path: path.with_extension("intent"),
                source,
            })?;
        self.receipts.extend_from_slice(&self.buffer);
        self.digest = next;
        Ok(())
    }

    fn flush(
        &mut self,
        path: &Path,
        record: Option<&Record>,
    ) -> Result<(), CapabilityStateStoreError> {
        let bytes = &mut self.buffer;
        let next = journal::encode_log(bytes, &self.digest, self.verified.is_some(), record)?;
        self.readback.resize(self.receipts.len() + bytes.len(), 0);
        let file = &mut self.file;
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            file.seek(SeekFrom::Start(self.offset))?;
            file.read_exact(&mut self.readback)
        })();
        result.map_err(|source| CapabilityStateStoreError::Write {
            path: path.with_extension("intent"),
            source,
        })?;
        let (receipts, frame) = self.readback.split_at(self.receipts.len());
        if receipts != self.receipts || frame != bytes {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        self.offset += self.readback.len() as u64;
        self.receipts.clear();
        self.digest = next;
        self.verified = None;
        Ok(())
    }
}

impl CapabilityStateStore {
    pub(crate) fn new(state_directory: &Path, owner_sid: &str) -> Self {
        Self {
            cache: Arc::default(),
            state_path: state_directory.join(CAPABILITY_STATE_NAME),
            lock_path: state_directory.join(CAPABILITY_LOCK_NAME),
            owner_sid: owner_sid.to_string(),
        }
    }

    /// Retired journals share the lifecycle lock, but never the live cache or namespace.
    pub(crate) fn retired(&self, path: PathBuf) -> Self {
        Self {
            cache: Arc::default(),
            state_path: path,
            lock_path: self.lock_path.clone(),
            owner_sid: self.owner_sid.clone(),
        }
    }

    pub(crate) fn uninstall_digest(&self) -> Result<[u8; 32], CapabilityStateStoreError> {
        let _lock = self.lock()?;
        let files = self.files();
        // Do not let a stale legacy source become authoritative again
        // after the primary checkpoint has been moved out of the way.
        files.require_settled_files()?;
        let db = files
            .clean_database()?
            .ok_or(database::DatabaseError::Invalid)?;
        Ok(db.cleanup_digest()?)
    }

    fn check_retired_path(&self, group: Option<&str>) -> Result<(), CapabilityStateStoreError> {
        if self.state_path.parent() != self.lock_path.parent()
            || storage::retired_group(&self.state_path)? != group
        {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        Ok(())
    }

    pub(crate) fn inspect_retired(
        &self,
        group: Option<&str>,
    ) -> Result<usize, CapabilityStateStoreError> {
        self.check_retired_path(group)?;
        let _lock = self.lock()?;
        let (count, _) = self.files().read_retired(group)?;
        Ok(count)
    }

    pub(crate) fn discard_retired(
        &self,
        group: Option<&str>,
        only_empty: bool,
    ) -> Result<usize, CapabilityStateStoreError> {
        self.check_retired_path(group)?;
        let _lock = self.lock()?;
        let files = self.files();
        let (count, db) = files.read_retired(group)?;
        if only_empty && count != 0 {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        let digest = db.cleanup_digest()?;
        drop(db);
        let pinned = files.retire_handle(digest)?;
        storage::delete(&pinned).map_err(database::DatabaseError::Io)?;
        Ok(count)
    }

    pub(crate) fn verify_retired(
        &self,
        group: Option<&str>,
    ) -> Result<(), CapabilityStateStoreError> {
        self.check_retired_path(group)?;
        let _lock = self.lock()?;
        let (state, _db) = self.files().open(None)?;
        if self.state_path.file_name() != Some(std::ffi::OsStr::new(&state.retired_name(group)?)) {
            return Err(CapabilityStateStoreError::ReadBackMismatch);
        }
        Ok(())
    }

    /// Inspect every binding, but do not build a second mutable path tree just
    /// to count objects. Use the full decoder for legacy, pending or ambiguous state.
    pub(crate) fn summary(&self) -> Result<JournalSummary, CapabilityStateStoreError> {
        // A progress reader waits for a consistent checkpoint. Announcing
        // foreground work here would continually restart a large directory
        // walk whenever a UI refreshed stats. Launches can still preempt it.
        let _lock = self.checkpoint_lock()?;
        self.locked_summary()
    }

    fn locked_summary(&self) -> Result<JournalSummary, CapabilityStateStoreError> {
        let files = self.files();
        let database_bytes = self.database_bytes()?;
        let (header, objects, usage) = if database_bytes > 0
            && let Some(snapshot) =
                LaunchSnapshot::read(&files.database(&self.state_path, true, false)?)?
        {
            let (header, index) = snapshot.into_parts();
            (header, index.len(), index.maintenance)
        } else {
            let (state, usage) = files.inspect_with_maintenance()?;
            let objects = state.acl_objects.paths.len();
            (state, objects, usage)
        };
        Ok(JournalSummary {
            projects: header.projects,
            unassigned: header.unassigned,
            objects,
            database_bytes,
            cleanup: usage.map_or((None, 0), |data| (data.last_cleanup, data.deferred)),
        })
    }

    /// Decode under the same lock as a writer, leaving all recovery artifacts in place.
    pub(crate) fn inspect(&self) -> Result<(CapabilityState, u64), CapabilityStateStoreError> {
        let _lock = self.lock()?;
        let state = self.files().inspect()?;
        Ok((state, self.database_bytes()?))
    }

    fn database_bytes(&self) -> Result<u64, CapabilityStateStoreError> {
        let bytes = match std::fs::symlink_metadata(&self.state_path) {
            Ok(entry) if entry.is_file() => entry.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            _ => return Err(CapabilityStateStoreError::ReadBackMismatch),
        };
        Ok(bytes)
    }

    pub(crate) fn validate_primary(&self) -> Result<(), CapabilityStateStoreError> {
        let _lock = self.lock()?;
        self.locked_summary().map(drop)
    }

    pub(crate) fn verify(&self) -> Result<(), CapabilityStateStoreError> {
        self.begin()?.finish()
    }

    pub(crate) fn acquire_active_lease(
        &self,
    ) -> Result<CapabilityActiveLease, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        match CapabilityLock::acquire_file(file, 1, false, Immediate, "active-sandbox lifetime") {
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
        let lock = match CapabilityLock::acquire_file(file, 2, true, Immediate, "local-IPC ACL") {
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
        match CapabilityLock::acquire_file(file, 1, true, Immediate, "setup-uninstall exclusion") {
            Err(CapabilityLockError::Acquire {
                code: ERROR_LOCK_VIOLATION,
                ..
            }) => Err(CapabilityStateStoreError::ActiveChildren),
            Err(error) => Err(error.into()),
            Ok(lock) => Ok(CapabilityUninstallGuard { lock }),
        }
    }

    pub(crate) fn begin(&self) -> Result<CapabilityStateSession<'_>, CapabilityStateStoreError> {
        self.open_session(None, None)
    }

    pub(crate) fn launch_snapshot(
        &self,
    ) -> Result<Option<LaunchSnapshot>, CapabilityStateStoreError> {
        // A size hint only. The protected handles and validated rows decide reuse.
        const MIN_SNAPSHOT_BYTES: u64 = 512 * 1024;
        if !std::fs::symlink_metadata(&self.state_path)
            .is_ok_and(|file| file.is_file() && file.len() >= MIN_SNAPSHOT_BYTES)
        {
            return Ok(None);
        }
        let _lock = self.lock()?;
        let Some(database) = self.files().clean_database()? else {
            return Ok(None);
        };
        Ok(LaunchSnapshot::read(&database)?)
    }

    pub(crate) fn begin_launch(
        &self,
        snapshot: Option<LaunchSnapshot>,
    ) -> Result<CapabilityStateSession<'_>, CapabilityStateStoreError> {
        self.open_session(snapshot, self.cache.pin())
    }

    fn open_session(
        &self,
        snapshot: Option<LaunchSnapshot>,
        cache: Option<Arc<CacheKey>>,
    ) -> Result<CapabilityStateSession<'_>, CapabilityStateStoreError> {
        let lock = self.lock()?;
        let files = self.files();
        let snapshot = snapshot.or_else(|| cache.as_ref().and_then(CacheKey::take));
        // Even a tiny journal can describe a large inherited tree. Start
        // observation at any size. A stale handoff still uses full recovery.
        let fresh_session = cache.is_some() && snapshot.is_none();
        let reused = if let Some(snapshot) = snapshot
            && let Some(db) = files.clean_database()?
            && let Some((state, index)) = snapshot.recheck(&db, cache.is_some())?
        {
            Some((state, db, Some(index)))
        } else if fresh_session
            && let Some(db) = files.clean_database()?
            && let Some(snapshot) = LaunchSnapshot::load(&db, true)?
        {
            let (state, index) = snapshot.into_parts();
            Some((state, db, Some(index)))
        } else {
            None
        };
        let (state, database, index) = match reused {
            Some(verified) => verified,
            None => {
                let (state, database) = files.open(None)?;
                (state, database, None)
            }
        };
        Ok(CapabilityStateSession {
            store: self,
            database,
            index,
            cache,
            journal: None,
            failed: false,
            lock,
            state,
        })
    }

    pub(super) fn directory(&self) -> &Path {
        self.state_path.parent().unwrap_or(&self.state_path)
    }

    pub(super) fn range(
        &self,
        byte: u32,
        exclusive: bool,
    ) -> Result<CapabilityLock, CapabilityStateStoreError> {
        let file = self.open_protected_file(&self.lock_path)?;
        Ok(CapabilityLock::acquire_file(
            file,
            byte,
            exclusive,
            Immediate,
            "ACL maintenance",
        )?)
    }

    pub(super) fn idle_database(&self) -> Option<(CapabilityLock, storage::ProtectedDatabase)> {
        let lock = self.range(0, true).ok()?;
        let db = self.files().clean_database().ok()??;
        Some((lock, db))
    }

    pub(super) fn background_session(
        &self,
        lock: CapabilityLock,
        database: storage::ProtectedDatabase,
    ) -> Result<CapabilityStateSession<'_>, CapabilityStateStoreError> {
        let snapshot = LaunchSnapshot::read(&database)?.ok_or(database::DatabaseError::Invalid)?;
        let (state, index) = snapshot.into_parts();
        Ok(CapabilityStateSession {
            store: self,
            database,
            index: Some(index),
            cache: None,
            journal: None,
            failed: false,
            lock,
            state,
        })
    }

    fn lock(&self) -> Result<CapabilityLock, CapabilityStateStoreError> {
        // Queue even if the worker is probing byte four at this instant.
        // It never holds a probe while waiting for byte zero. Keep our shared
        // signal until the mutation lock is ours, so a batch can yield to us.
        let progress = self.state_path.with_extension("intent");
        let _waiting = CapabilityLock::acquire_file(
            self.open_protected_file(&self.lock_path)?,
            super::maintenance::FOREGROUND,
            false,
            Journal(&progress),
            "foreground ACL request",
        )?;
        self.checkpoint_lock()
    }

    fn checkpoint_lock(&self) -> Result<CapabilityLock, CapabilityStateStoreError> {
        let progress = self.state_path.with_extension("intent");
        CapabilityLock::acquire_file(
            self.open_protected_file(&self.lock_path)?,
            0,
            true,
            Journal(&progress),
            "capability-state mutation",
        )
        .map_err(Into::into)
    }

    fn files(&self) -> storage::Files<'_> {
        storage::Files {
            path: &self.state_path,
            owner: &self.owner_sid,
            verify: |path, file, owner| {
                crate::setup::verification::paths::verify_open_protected_dacl(
                    file.try_clone()?,
                    path,
                    owner,
                    false,
                )
                .map(drop)
                .map_err(io::Error::other)
            },
        }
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
}

impl CapabilityUninstallGuard {
    pub(crate) fn release(self) {
        drop(self.lock);
    }
}

#[cfg(test)]
pub(crate) use tests::test_store;

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
