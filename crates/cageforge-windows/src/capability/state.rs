// SPDX-License-Identifier: Apache-2.0

//! Serialized capability-state model shared by runtime and elevated setup.

#[path = "database.rs"]
pub(crate) mod database;
#[path = "journal.rs"]
pub(crate) mod journal;
#[path = "storage.rs"]
pub(crate) mod storage;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cageforge_path::{NativePathKey, contains_parent_traversal, is_within, paths_equal};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows_sys::Win32::Foundation::{GetLastError, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{ACL, IsValidAcl, IsValidSid};

use crate::native_strings::local_sid_string;

pub(crate) const CAPABILITY_STATE_NAME: &str = "capabilities.db";
pub(crate) const CAPABILITY_LOCK_NAME: &str = "capabilities.lock";
pub(crate) const CAPABILITY_STATE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CapabilityState {
    pub(crate) version: u32,
    pub(crate) namespace_sid: String,
    pub(crate) entries: Vec<FilesystemCapability>,
    pub(crate) acl_objects: ManagedAcls,
    #[serde(default)]
    pub(crate) named_pipe_acls: Vec<NamedPipeAclObject>,
    pub(crate) pending_acl_mutation: Option<PendingAclMutation>,
    #[serde(default)]
    pub(crate) pending_inherited_acl_release: Option<PendingInheritedAclRelease>,
    pub(crate) materialized_objects: Vec<MaterializedObject>,
    pub(crate) pending_materialization: Option<PendingMaterialization>,
    pub(crate) pending_materialization_removal: Option<PendingMaterializationRemoval>,
    #[serde(default)]
    pub(crate) projects: Vec<ProjectUse>,
    #[serde(default = "legacy_ownership")]
    pub(crate) unassigned: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ManagedAcls {
    pub(crate) paths: BTreeMap<Arc<NativePathKey>, ManagedAclObject>,
    pub(crate) identities: HashMap<PersistedFileIdentity, Arc<NativePathKey>>,
    // Enabled only after loading a checkpoint. Consume before read-back comparison.
    pub(crate) changed: Option<HashSet<PersistedFileIdentity>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingAclMutation {
    pub(crate) path: PathBuf,
    pub(crate) identity: PersistedFileIdentity,
    pub(crate) before: PersistedDacl,
    pub(crate) after: PersistedDacl,
    pub(crate) prior: Option<ManagedAclObject>,
    pub(crate) next: Option<ManagedAclObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingInheritedAclRelease {
    pub(crate) object: ManagedAclObject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ManagedAclObject {
    pub(crate) path: PathBuf,
    pub(crate) identity: PersistedFileIdentity,
    pub(crate) original: PersistedDacl,
    pub(crate) current: PersistedDacl,
    #[serde(default)]
    pub(crate) restore_parent: Option<ManagedAclParent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingMaterializationRemoval {
    pub(crate) object: MaterializedObject,
    pub(crate) phase: MaterializationRemovalPhase,
}

/// One edge per directory and filesystem policy. Explicit file ACLs already
/// record membership through the policy SID. Never persist file contents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ProjectUse {
    pub(crate) root: PathBuf,
    pub(crate) identity: PersistedFileIdentity,
    pub(crate) profile: String,
    pub(crate) package: String,
    pub(crate) capability: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FilesystemCapability {
    pub(crate) profile_sha256: String,
    pub(crate) role: CapabilityRole,
    pub(crate) path: PathBuf,
    pub(crate) sid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ManagedAclParent {
    pub(crate) path: PathBuf,
    pub(crate) identity: PersistedFileIdentity,
    pub(crate) release_descriptor: PersistedDacl,
}

/// Durable journal for a launch-scoped named-pipe ACL transaction.
///
/// The record is written before the native ACL mutation.  A future backend
/// instance can therefore distinguish an untouched pipe, Cageforge's exact
/// post-mutation descriptor, and an unexpected third-party mutation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct NamedPipeAclObject {
    pub(crate) name: String,
    pub(crate) capability_sid: String,
    pub(crate) original: PersistedDacl,
    pub(crate) current: PersistedDacl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MaterializedObject {
    pub(crate) path: PathBuf,
    pub(crate) identity: PersistedFileIdentity,
    pub(crate) descriptor: PersistedDacl,
    pub(crate) marker_path: PathBuf,
    pub(crate) marker_identity: PersistedFileIdentity,
    pub(crate) marker_descriptor: PersistedDacl,
    pub(crate) marker_nonce: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingMaterialization {
    pub(crate) path: PathBuf,
    pub(crate) descriptor: PersistedDacl,
    pub(crate) marker_path: PathBuf,
    pub(crate) marker_descriptor: PersistedDacl,
    pub(crate) marker_nonce: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub(crate) struct PersistedFileIdentity {
    pub(crate) volume_serial_number: u64,
    pub(crate) file_id: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PersistedDacl {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CapabilityRole {
    ProfileGuard,
    WriteRoot,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MaterializationRemovalPhase {
    MarkerDeleteArmed,
    DirectoryDeleteArmed,
}

struct ManagedAclVisitor;

struct LocalSid(*mut c_void);

#[derive(Debug, Error)]
pub(crate) enum CapabilityStateError {
    #[error("failed to generate a cryptographically random capability SID: {source}")]
    Random {
        #[source]
        source: getrandom::Error,
    },
    #[error("failed to decode the capability-SID state: {source}")]
    Decode {
        #[source]
        source: serde_json::Error,
    },
    #[cfg(test)]
    #[error("failed to encode the capability-SID state: {source}")]
    Encode {
        #[source]
        source: serde_json::Error,
    },
    #[error("capability-SID state version mismatch: expected {expected}, found {actual}")]
    Version { expected: u32, actual: u32 },
    #[error("capability-SID state contains an invalid policy-profile SHA-256 identity")]
    InvalidProfileIdentity,
    #[error(
        "capability-SID state contains an invalid filesystem capability SID: Windows error {code}"
    )]
    InvalidSid { code: u32 },
    #[error("capability-SID state contains a non-canonical filesystem capability SID")]
    NonCanonicalSid,
    #[error("capability-SID state contains an authority outside its installation namespace")]
    ForeignAuthoritySid,
    #[error("capability-SID state repeats one SID across separate authority entries")]
    DuplicateSid,
    #[error("capability-SID state contains a non-absolute root: {path:?}")]
    RelativeRoot { path: PathBuf },
    #[error("capability-SID state contains parent traversal in root {path:?}")]
    ParentTraversal { path: PathBuf },
    #[error("capability-SID state repeats one profile/access/root authority identity")]
    DuplicateAuthority,
    #[error("capability-SID state entries are not in canonical identity order")]
    NonCanonicalOrder,
    #[error("capability-SID state contains an invalid persisted DACL")]
    InvalidDacl,
    #[error("capability-SID state contains an invalid local named-pipe name: {name:?}")]
    InvalidNamedPipe { name: String },
    #[error("capability-SID state repeats one named-pipe ACL object")]
    DuplicateNamedPipe,
    #[error("capability-SID state named-pipe ACL objects are not in canonical order")]
    NonCanonicalNamedPipeOrder,
    #[error("capability-SID state contains an incomplete named-pipe ACL journal")]
    InvalidNamedPipeAcl,
    #[error("capability-SID state repeats one managed ACL object identity")]
    DuplicateAclObject,
    #[error("capability-SID state managed ACL objects are not in canonical path order")]
    NonCanonicalAclOrder,
    #[error("capability-SID state retains a managed ACL object whose descriptor is unchanged")]
    RedundantAclObject,
    #[error("capability-SID state contains an incomplete or inconsistent ACL mutation journal")]
    InvalidAclMutation,
    #[error("capability-SID state contains an invalid inherited ACL restore dependency")]
    InvalidInheritedAclDependency,
    #[error("capability-SID state repeats one materialized filesystem object")]
    DuplicateMaterializedObject,
    #[error("capability-SID state materialized objects are not in canonical path order")]
    NonCanonicalMaterializedOrder,
    #[error("capability-SID state contains an incomplete materialization record")]
    InvalidMaterialization,
    #[error("capability-SID state contains an incomplete materialization-removal journal")]
    InvalidMaterializationRemoval,
}

impl CapabilityState {
    pub(crate) fn materialized_object(&self, path: &Path) -> Option<&MaterializedObject> {
        let key = NativePathKey::new(path);
        let index = self
            .materialized_objects
            .binary_search_by(|entry| materialized_object_key(entry).cmp(&key))
            .ok()?;
        self.materialized_objects.get(index)
    }

    pub(crate) fn commit_created_directory(
        &mut self,
        identity: PersistedFileIdentity,
        marker_identity: PersistedFileIdentity,
    ) -> Result<(), CapabilityStateError> {
        let pending = self
            .pending_materialization
            .as_ref()
            .ok_or(CapabilityStateError::InvalidMaterialization)?;
        let candidate = MaterializedObject {
            path: pending.path.clone(),
            identity,
            descriptor: pending.descriptor.clone(),
            marker_path: pending.marker_path.clone(),
            marker_identity,
            marker_descriptor: pending.marker_descriptor.clone(),
            marker_nonce: pending.marker_nonce,
        };
        candidate.validate()?;
        let key = materialized_object_key(&candidate);
        let marker = NativePathKey::new(&candidate.marker_path);
        let index = self
            .materialized_objects
            .partition_point(|entry| materialized_object_key(entry) < key);
        // The existing set was validated at load. Only the two new identities
        // and names can introduce a collision.
        if key == marker
            || self.materialized_objects.iter().any(|object| {
                [&object.identity, &object.marker_identity]
                    .into_iter()
                    .any(|id| id == &candidate.identity || id == &candidate.marker_identity)
                    || [
                        materialized_object_key(object),
                        NativePathKey::new(&object.marker_path),
                    ]
                    .into_iter()
                    .any(|path| path == key || path == marker)
            })
        {
            return Err(CapabilityStateError::DuplicateMaterializedObject);
        }
        self.materialized_objects.insert(index, candidate);
        self.pending_materialization = None;
        Ok(())
    }

    pub(crate) fn advance_removal(
        &mut self,
        identity: &PersistedFileIdentity,
        phase: MaterializationRemovalPhase,
    ) -> Result<(), CapabilityStateError> {
        let pending = self
            .pending_materialization_removal
            .as_mut()
            .ok_or(CapabilityStateError::InvalidMaterializationRemoval)?;
        if pending.phase != phase || &pending.object.identity != identity {
            return Err(CapabilityStateError::InvalidMaterializationRemoval);
        }
        match phase {
            MaterializationRemovalPhase::MarkerDeleteArmed => {
                pending.phase = MaterializationRemovalPhase::DirectoryDeleteArmed
            }
            MaterializationRemovalPhase::DirectoryDeleteArmed => {
                let key = materialized_object_key(&pending.object);
                let index = self
                    .materialized_objects
                    .binary_search_by(|entry| materialized_object_key(entry).cmp(&key))
                    .map_err(|_| CapabilityStateError::InvalidMaterializationRemoval)?;
                if self.materialized_objects[index] != pending.object {
                    return Err(CapabilityStateError::InvalidMaterializationRemoval);
                }
                self.materialized_objects.remove(index);
                self.pending_materialization_removal = None;
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_named_pipe_acl(
        &mut self,
        name: &str,
        actual: &PersistedDacl,
    ) -> Result<(), CapabilityStateError> {
        let Some(object) = self
            .named_pipe_acls
            .iter()
            .find(|object| object.name.eq_ignore_ascii_case(name))
        else {
            return Err(CapabilityStateError::InvalidNamedPipeAcl);
        };
        if &object.original != actual {
            return Err(CapabilityStateError::InvalidNamedPipeAcl);
        }
        self.named_pipe_acls
            .retain(|object| !object.name.eq_ignore_ascii_case(name));
        Ok(())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CapabilityStateError> {
        let mut state = Self::replay(bytes)?;
        // A released JSON journal has no evidence of project ownership.
        if state.entries.is_empty()
            && state.acl_objects.is_empty()
            && state.named_pipe_acls.is_empty()
            && state.materialized_objects.is_empty()
            && state.pending_acl_mutation.is_none()
            && state.pending_inherited_acl_release.is_none()
            && state.pending_materialization.is_none()
            && state.pending_materialization_removal.is_none()
        {
            state.unassigned = false;
        }
        Ok(state)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn encode(&self) -> Result<Vec<u8>, CapabilityStateError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|source| CapabilityStateError::Encode { source })
    }

    pub(crate) fn validate(&self) -> Result<(), CapabilityStateError> {
        for (key, object) in &self.acl_objects.paths {
            object.validate()?;
            if &managed_acl_key(object) != key.as_ref()
                || self.acl_objects.identities.get(&object.identity) != Some(key)
            {
                return Err(CapabilityStateError::DuplicateAclObject);
            }
        }
        self.validate_metadata()
    }

    // Check the rest of a snapshot after all ACL rows have been validated.
    // Pending operations may reference the indexes, so they must run last.
    pub(crate) fn validate_metadata(&self) -> Result<(), CapabilityStateError> {
        if self.version != CAPABILITY_STATE_VERSION {
            return Err(CapabilityStateError::Version {
                expected: CAPABILITY_STATE_VERSION,
                actual: self.version,
            });
        }
        let namespace = canonical_sid(&self.namespace_sid)?;
        if namespace != self.namespace_sid {
            return Err(CapabilityStateError::NonCanonicalSid);
        }
        let mut associations = BTreeSet::new();
        let profiles: BTreeSet<_> = self
            .entries
            .iter()
            .map(|entry| &entry.profile_sha256)
            .collect();
        for project in &self.projects {
            validate_root(&project.root)?;
            validate_profile_identity(&project.profile)?;
            validate_profile_identity(&project.package)?;
            if !profiles.contains(&project.profile)
                || !associations.insert((
                    project.identity.key(),
                    &project.profile,
                    &project.package,
                    project.capability,
                ))
            {
                return Err(CapabilityStateError::DuplicateAuthority);
            }
        }
        let mut identities = BTreeSet::new();
        let mut sids = BTreeSet::new();
        let mut previous = None;
        for entry in &self.entries {
            validate_profile_identity(&entry.profile_sha256)?;
            validate_root(&entry.path)?;
            let key = entry_key(entry);
            if previous.as_ref().is_some_and(|previous| previous >= &key) {
                return Err(CapabilityStateError::NonCanonicalOrder);
            }
            previous = Some(key.clone());
            if !identities.insert(key) {
                return Err(CapabilityStateError::DuplicateAuthority);
            }
            let sid = canonical_sid(&entry.sid)?;
            if sid != entry.sid {
                return Err(CapabilityStateError::NonCanonicalSid);
            }
            if !sid.starts_with(&format!("{}-", self.namespace_sid)) {
                return Err(CapabilityStateError::ForeignAuthoritySid);
            }
            if !sids.insert(sid) {
                return Err(CapabilityStateError::DuplicateSid);
            }
        }
        if self.acl_objects.paths.len() != self.acl_objects.identities.len() {
            return Err(CapabilityStateError::DuplicateAclObject);
        }
        let mut named_pipes = BTreeSet::new();
        let mut previous_named_pipe = None;
        for object in &self.named_pipe_acls {
            object.validate()?;
            let key = object.name.to_ascii_lowercase();
            if previous_named_pipe
                .as_ref()
                .is_some_and(|previous| previous >= &key)
            {
                return Err(CapabilityStateError::NonCanonicalNamedPipeOrder);
            }
            previous_named_pipe = Some(key.clone());
            if !named_pipes.insert(key) {
                return Err(CapabilityStateError::DuplicateNamedPipe);
            }
        }
        if let Some(pending) = &self.pending_acl_mutation {
            pending.validate(&self.acl_objects)?;
        }
        if let Some(pending) = &self.pending_inherited_acl_release {
            pending.validate(&self.acl_objects)?;
        }
        validate_materialized_objects(&self.materialized_objects)?;
        let pending_journal_count = usize::from(self.pending_acl_mutation.is_some())
            + usize::from(self.pending_inherited_acl_release.is_some())
            + usize::from(self.pending_materialization.is_some())
            + usize::from(self.pending_materialization_removal.is_some());
        if pending_journal_count > 1 {
            return Err(CapabilityStateError::InvalidMaterialization);
        }
        if let Some(pending) = &self.pending_materialization {
            pending.validate(&self.materialized_objects)?;
        }
        if let Some(pending) = &self.pending_materialization_removal {
            pending.validate(&self.materialized_objects)?;
        }
        Ok(())
    }
}

impl ManagedAcls {
    pub(crate) fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    // Only used to build a fresh index. Loading a duplicate must fail even
    // when a normal mutation would be allowed to replace an existing row.
    pub(crate) fn insert_decoded(
        &mut self,
        key: Arc<NativePathKey>,
        object: ManagedAclObject,
    ) -> Result<(), CapabilityStateError> {
        if self
            .identities
            .insert(object.identity.clone(), Arc::clone(&key))
            .is_some()
            || self.paths.insert(key, object).is_some()
        {
            return Err(CapabilityStateError::DuplicateAclObject);
        }
        Ok(())
    }

    pub(crate) fn replace(
        &mut self,
        path: &Path,
        next: Option<ManagedAclObject>,
    ) -> Result<(), CapabilityStateError> {
        let key = NativePathKey::new(path);
        if let Some(object) = &next
            && (managed_acl_key(object) != key
                || self
                    .identities
                    .get(&object.identity)
                    .is_some_and(|other| other.as_ref() != &key))
        {
            return Err(CapabilityStateError::DuplicateAclObject);
        }
        if let Some(old) = self.paths.remove(&key) {
            self.identities.remove(&old.identity);
            if let Some(changed) = &mut self.changed {
                changed.insert(old.identity);
            }
        }
        if let Some(object) = next {
            if let Some(changed) = &mut self.changed {
                changed.insert(object.identity.clone());
            }
            let key = Arc::new(key);
            self.identities
                .insert(object.identity.clone(), Arc::clone(&key));
            self.paths.insert(key, object);
        }
        Ok(())
    }
}

impl Serialize for ManagedAcls {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.paths.values())
    }
}

impl<'de> Deserialize<'de> for ManagedAcls {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(ManagedAclVisitor)
    }
}

impl PendingAclMutation {
    pub(crate) fn build(
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
        prior: Option<ManagedAclObject>,
        restore_parent: Option<ManagedAclParent>,
    ) -> Result<Self, CapabilityStateError> {
        let restore_parent = match (prior.as_ref(), restore_parent) {
            (Some(prior), Some(parent)) if prior.restore_parent.as_ref() != Some(&parent) => {
                return Err(CapabilityStateError::InvalidInheritedAclDependency);
            }
            (Some(prior), _) => prior.restore_parent.clone(),
            (None, parent) => parent,
        };
        let original = prior
            .as_ref()
            .map_or_else(|| before.clone(), |object| object.original.clone());
        let next = if after == original {
            None
        } else {
            Some(ManagedAclObject {
                path: path.clone(),
                identity: identity.clone(),
                original,
                current: after.clone(),
                restore_parent,
            })
        };
        Ok(Self {
            path,
            identity,
            before,
            after,
            prior,
            next,
        })
    }

    pub(crate) fn validate(&self, objects: &ManagedAcls) -> Result<(), CapabilityStateError> {
        validate_root(&self.path)?;
        self.before.validate()?;
        self.after.validate()?;
        let key = NativePathKey::new(&self.path);
        let current = objects.paths.get(&key);
        if objects
            .identities
            .get(&self.identity)
            .is_some_and(|other| other.as_ref() != &key)
        {
            return Err(CapabilityStateError::DuplicateAclObject);
        }
        if current != self.prior.as_ref() {
            return Err(CapabilityStateError::InvalidAclMutation);
        }
        if let Some(prior) = &self.prior {
            prior.validate()?;
            if NativePathKey::new(&prior.path) != key
                || prior.identity != self.identity
                || prior.current != self.before
            {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
        }
        let original = self
            .prior
            .as_ref()
            .map_or(&self.before, |object| &object.original);
        match &self.next {
            Some(next) => {
                next.validate()?;
                if NativePathKey::new(&next.path) != key
                    || next.identity != self.identity
                    || &next.original != original
                    || next.current != self.after
                {
                    return Err(CapabilityStateError::InvalidAclMutation);
                }
            }
            None => {
                if self.prior.is_none() || &self.after != original {
                    return Err(CapabilityStateError::InvalidAclMutation);
                }
            }
        }
        Ok(())
    }
}

impl PendingInheritedAclRelease {
    pub(crate) fn validate(&self, objects: &ManagedAcls) -> Result<(), CapabilityStateError> {
        self.object.validate()?;
        if self.object.restore_parent.is_none()
            || objects.paths.get(&managed_acl_key(&self.object)) != Some(&self.object)
        {
            return Err(CapabilityStateError::InvalidInheritedAclDependency);
        }
        Ok(())
    }
}

impl ManagedAclObject {
    pub(crate) fn validate(&self) -> Result<(), CapabilityStateError> {
        validate_root(&self.path)?;
        self.original.validate()?;
        self.current.validate()?;
        if self.original == self.current {
            return Err(CapabilityStateError::RedundantAclObject);
        }
        if let Some(parent) = &self.restore_parent {
            parent.validate(&self.path, &self.identity)?;
        }
        Ok(())
    }
}

impl PendingMaterializationRemoval {
    fn validate(&self, objects: &[MaterializedObject]) -> Result<(), CapabilityStateError> {
        self.object.validate()?;
        let key = NativePathKey::new(&self.object.path);
        if objects
            .iter()
            .find(|object| NativePathKey::new(&object.path) == key)
            != Some(&self.object)
        {
            return Err(CapabilityStateError::InvalidMaterializationRemoval);
        }
        Ok(())
    }
}

impl ManagedAclParent {
    pub(crate) fn validate(
        &self,
        child_path: &Path,
        child_identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateError> {
        validate_root(&self.path)?;
        self.release_descriptor.validate()?;
        if paths_equal(child_path, &self.path)
            || !is_within(child_path, &self.path)
            || &self.identity == child_identity
        {
            return Err(CapabilityStateError::InvalidInheritedAclDependency);
        }
        Ok(())
    }
}

impl NamedPipeAclObject {
    fn validate(&self) -> Result<(), CapabilityStateError> {
        let prefix = "\\\\.\\pipe\\";
        let valid_name = self.name.len() > prefix.len()
            && self.name.is_ascii()
            && self.name[..prefix.len()].eq_ignore_ascii_case(prefix)
            && !self.name[prefix.len()..]
                .chars()
                .any(|character| matches!(character, '\\' | '/' | ':' | '\0'))
            && &self.name[prefix.len()..] != "."
            && &self.name[prefix.len()..] != ".."
            && self.name.encode_utf16().count() <= 256;
        if !valid_name || self.name != self.name.to_ascii_lowercase() {
            return Err(CapabilityStateError::InvalidNamedPipe {
                name: self.name.clone(),
            });
        }
        if canonical_sid(&self.capability_sid)? != self.capability_sid {
            return Err(CapabilityStateError::NonCanonicalSid);
        }
        self.original.validate()?;
        self.current.validate()?;
        if self.original == self.current {
            return Err(CapabilityStateError::InvalidNamedPipeAcl);
        }
        Ok(())
    }
}

impl MaterializedObject {
    pub(crate) fn validate(&self) -> Result<(), CapabilityStateError> {
        validate_materialization_paths(&self.path, &self.marker_path)?;
        self.descriptor.validate()?;
        self.marker_descriptor.validate()?;
        if self.identity == self.marker_identity || self.marker_nonce.iter().all(|byte| *byte == 0)
        {
            return Err(CapabilityStateError::InvalidMaterialization);
        }
        Ok(())
    }
}

impl PendingMaterialization {
    fn validate(&self, objects: &[MaterializedObject]) -> Result<(), CapabilityStateError> {
        validate_materialization_paths(&self.path, &self.marker_path)?;
        self.descriptor.validate()?;
        self.marker_descriptor.validate()?;
        let key = NativePathKey::new(&self.path);
        if self.marker_nonce.iter().all(|byte| *byte == 0)
            || objects
                .binary_search_by(|entry| materialized_object_key(entry).cmp(&key))
                .is_ok()
        {
            return Err(CapabilityStateError::InvalidMaterialization);
        }
        Ok(())
    }
}

impl PersistedDacl {
    #[allow(unsafe_code)]
    pub(crate) fn validate(&self) -> Result<(), CapabilityStateError> {
        if self.bytes.len() < std::mem::size_of::<ACL>() || self.bytes.len() > u16::MAX as usize {
            return Err(CapabilityStateError::InvalidDacl);
        }
        let header = unsafe { self.bytes.as_ptr().cast::<ACL>().read_unaligned() };
        if usize::from(header.AclSize) != self.bytes.len() {
            return Err(CapabilityStateError::InvalidDacl);
        }
        let mut aligned = vec![0u32; self.bytes.len().div_ceil(std::mem::size_of::<u32>())];
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.bytes.as_ptr(),
                aligned.as_mut_ptr().cast::<u8>(),
                self.bytes.len(),
            );
        }
        if unsafe { IsValidAcl(aligned.as_ptr().cast()) } == 0 {
            return Err(CapabilityStateError::InvalidDacl);
        }
        Ok(())
    }
}

// Large checkpoints are decoded straight into the indexes. Ordering and
// identity uniqueness must be checked before accepting each array element.
impl<'de> serde::de::Visitor<'de> for ManagedAclVisitor {
    type Value = ManagedAcls;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an ordered array of managed ACL objects")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut entries: A,
    ) -> Result<Self::Value, A::Error> {
        let mut result = ManagedAcls::default();
        while let Some(object) = entries.next_element::<ManagedAclObject>()? {
            let key = Arc::new(managed_acl_key(&object));
            if result
                .paths
                .last_key_value()
                .is_some_and(|(last, _)| last >= &key)
            {
                return Err(serde::de::Error::custom(
                    CapabilityStateError::NonCanonicalAclOrder,
                ));
            }
            result
                .insert_decoded(key, object)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(result)
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

// Legacy JSON snapshots do not have the ownership field. The initial
// checkpoint and new journal frames always carry an explicit value.
fn legacy_ownership() -> bool {
    true
}

pub(crate) fn validate_profile_identity(value: &str) -> Result<(), CapabilityStateError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(CapabilityStateError::InvalidProfileIdentity)
    }
}

pub(crate) fn validate_root(path: &Path) -> Result<(), CapabilityStateError> {
    if !path.is_absolute() {
        return Err(CapabilityStateError::RelativeRoot {
            path: path.to_path_buf(),
        });
    }
    if contains_parent_traversal(path) {
        return Err(CapabilityStateError::ParentTraversal {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

pub(crate) fn validate_materialization_paths(
    path: &Path,
    marker_path: &Path,
) -> Result<(), CapabilityStateError> {
    validate_root(path)?;
    validate_root(marker_path)?;
    if marker_path
        .parent()
        .is_none_or(|parent| NativePathKey::new(parent) != NativePathKey::new(path))
    {
        return Err(CapabilityStateError::InvalidMaterialization);
    }
    Ok(())
}

pub(crate) fn authority_key(
    profile_sha256: &str,
    role: &CapabilityRole,
    path: &Path,
) -> (String, u8, NativePathKey) {
    let role = match role {
        CapabilityRole::ProfileGuard => 0,
        CapabilityRole::WriteRoot => 1,
    };
    (profile_sha256.to_string(), role, NativePathKey::new(path))
}

pub(crate) fn entry_key(entry: &FilesystemCapability) -> (String, u8, NativePathKey) {
    authority_key(&entry.profile_sha256, &entry.role, &entry.path)
}

pub(crate) fn managed_acl_key(object: &ManagedAclObject) -> NativePathKey {
    NativePathKey::new(&object.path)
}

pub(crate) fn materialized_object_key(object: &MaterializedObject) -> NativePathKey {
    NativePathKey::new(&object.path)
}

pub(crate) fn validate_materialized_objects(
    objects: &[MaterializedObject],
) -> Result<(), CapabilityStateError> {
    let mut paths = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let mut previous = None;
    for object in objects {
        object.validate()?;
        let key = materialized_object_key(object);
        if previous.as_ref().is_some_and(|previous| previous >= &key) {
            return Err(CapabilityStateError::NonCanonicalMaterializedOrder);
        }
        previous = Some(key.clone());
        if !paths.insert(key)
            || !paths.insert(NativePathKey::new(&object.marker_path))
            || !identities.insert((
                object.identity.volume_serial_number,
                object.identity.file_id,
            ))
            || !identities.insert((
                object.marker_identity.volume_serial_number,
                object.marker_identity.file_id,
            ))
        {
            return Err(CapabilityStateError::DuplicateMaterializedObject);
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn canonical_sid(value: &str) -> Result<String, CapabilityStateError> {
    if value.contains('\0') {
        return Err(CapabilityStateError::InvalidSid { code: 0 });
    }
    let value = value
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut sid = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(value.as_ptr(), &mut sid) } == 0 {
        return Err(CapabilityStateError::InvalidSid {
            code: unsafe { GetLastError() },
        });
    }
    let sid = LocalSid(sid);
    if unsafe { IsValidSid(sid.0) } == 0 {
        return Err(CapabilityStateError::InvalidSid { code: 0 });
    }
    let mut canonical = std::ptr::null_mut();
    if unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid.0, &mut canonical)
    } == 0
    {
        return Err(CapabilityStateError::InvalidSid {
            code: unsafe { GetLastError() },
        });
    }
    local_sid_string(canonical).ok_or(CapabilityStateError::InvalidSid { code: 0 })
}
