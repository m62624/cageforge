// SPDX-License-Identifier: Apache-2.0

//! Runtime transitions for protected Windows capability state.

use std::path::{Path, PathBuf};

use cageforge_path::NativePathKey;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::capability::state::{
    CapabilityRole, CapabilityState, CapabilityStateError, FilesystemCapability, ManagedAclObject,
    ManagedAclParent, MaterializationRemovalPhase, MaterializedObject, NamedPipeAclObject,
    PendingAclMutation, PendingInheritedAclRelease, PendingMaterialization,
    PendingMaterializationRemoval, PersistedDacl, PersistedFileIdentity, authority_key,
    canonical_sid, entry_key, validate_materialization_paths, validate_profile_identity,
    validate_root,
};

const READ_BASE_SUBAUTHORITY: &str = "1";

pub(crate) struct MaterializationEvidence {
    identity: PersistedFileIdentity,
    descriptor: PersistedDacl,
    marker_identity: PersistedFileIdentity,
    marker_descriptor: PersistedDacl,
    marker_nonce: [u8; 32],
}

pub(crate) struct PendingMaterializationView<'state> {
    path: &'state Path,
    descriptor: &'state PersistedDacl,
    marker_path: &'state Path,
    marker_descriptor: &'state PersistedDacl,
    marker_nonce: &'state [u8; 32],
}

pub(crate) struct PendingMaterializationRemovalView<'state> {
    object: &'state MaterializedObject,
    phase: MaterializationRemovalPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AclMutationRecovery {
    Prior,
    Next,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaterializationRecovery {
    Absent,
    Present,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InheritedAclReleaseRecovery {
    Current,
    Released,
}

#[derive(Debug, Error)]
pub(crate) enum CapabilityStateTransitionError {
    #[error(transparent)]
    State(#[from] CapabilityStateError),
    #[error("capability-SID state repeats one SID across separate authority entries")]
    DuplicateSid,
    #[error("an ACL mutation journal is already pending for {path:?}")]
    PendingAclMutation { path: PathBuf },
    #[error("no ACL mutation journal is pending")]
    MissingAclMutation,
    #[error("an inherited ACL release journal is already pending for {path:?}")]
    PendingInheritedAclRelease { path: PathBuf },
    #[error("no inherited ACL release journal is pending")]
    MissingInheritedAclRelease,
    #[error("managed ACL object identity changed at {path:?}")]
    AclObjectIdentityMismatch { path: PathBuf },
    #[error(
        "managed ACL state for {path:?} does not match the handle-read descriptor: expected {expected}, observed {actual}"
    )]
    AclBeforeMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("pending ACL mutation for {path:?} matches neither its before nor after descriptor")]
    AclMutationDrift { path: PathBuf },
    #[error("a filesystem materialization journal is already pending for {path:?}")]
    PendingMaterialization { path: PathBuf },
    #[error("no filesystem materialization journal is pending")]
    MissingMaterialization,
    #[error("capability-SID state repeats one materialized filesystem object")]
    DuplicateMaterializedObject,
    #[error("capability-SID state contains an incomplete materialization record")]
    InvalidMaterialization,
    #[error("materialized filesystem object at {path:?} failed identity or marker verification")]
    MaterializationDrift { path: PathBuf },
    #[error("materialized filesystem state at {path:?} failed validation: {source}")]
    MaterializationValidation {
        path: PathBuf,
        #[source]
        source: CapabilityStateError,
    },
    #[error("a filesystem materialization removal is already pending for {path:?}")]
    PendingMaterializationRemoval { path: PathBuf },
    #[error("no filesystem materialization removal is pending")]
    MissingMaterializationRemoval,
    #[error("capability-SID state contains an incomplete materialization-removal journal")]
    InvalidMaterializationRemoval,
}

impl MaterializationEvidence {
    pub(crate) fn identities(&self) -> (PersistedFileIdentity, PersistedFileIdentity) {
        (self.identity.clone(), self.marker_identity.clone())
    }

    pub(crate) fn new(
        identity: PersistedFileIdentity,
        descriptor: PersistedDacl,
        marker_identity: PersistedFileIdentity,
        marker_descriptor: PersistedDacl,
        marker_nonce: [u8; 32],
    ) -> Self {
        Self {
            identity,
            descriptor,
            marker_identity,
            marker_descriptor,
            marker_nonce,
        }
    }
}

impl PendingMaterializationView<'_> {
    pub(crate) fn path(&self) -> &Path {
        self.path
    }

    pub(crate) const fn descriptor(&self) -> &PersistedDacl {
        self.descriptor
    }

    pub(crate) fn marker_path(&self) -> &Path {
        self.marker_path
    }

    pub(crate) const fn marker_descriptor(&self) -> &PersistedDacl {
        self.marker_descriptor
    }

    pub(crate) const fn marker_nonce(&self) -> &[u8; 32] {
        self.marker_nonce
    }
}

impl PendingMaterializationRemovalView<'_> {
    pub(crate) const fn object(&self) -> &MaterializedObject {
        self.object
    }

    pub(crate) const fn phase(&self) -> MaterializationRemovalPhase {
        self.phase
    }
}

impl CapabilityState {
    pub(crate) fn recover_leaf_prefix(
        &self,
        batch: &crate::capability::state::journal::LeafBatch,
    ) -> Result<(usize, Vec<std::fs::File>), CapabilityStateError> {
        crate::filesystem::acl::recover_leaf_prefix(batch)
    }

    pub(crate) fn forget_projects(
        &mut self,
        id: Option<&PersistedFileIdentity>,
    ) -> Result<(), CapabilityStateError> {
        if let Some(id) = id {
            if self.unassigned || !self.projects.iter().any(|p| &p.identity == id) {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            self.projects.retain(|p| &p.identity != id);
            let keep: std::collections::BTreeSet<_> =
                self.projects.iter().map(|p| &p.profile).collect();
            self.entries.retain(|e| keep.contains(&e.profile_sha256));
        } else {
            if !self.acl_objects.is_empty() || !self.materialized_objects.is_empty() {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            self.entries.clear();
            self.projects.clear();
            self.unassigned = false;
        }
        Ok(())
    }

    pub(crate) fn ensure_authority(
        &mut self,
        profile_sha256: &str,
        role: CapabilityRole,
        path: PathBuf,
    ) -> Result<&str, CapabilityStateTransitionError> {
        validate_profile_identity(profile_sha256)?;
        validate_root(&path)?;
        let key = authority_key(profile_sha256, &role, &path);
        let index = match self
            .entries
            .binary_search_by(|entry| entry_key(entry).cmp(&key))
        {
            Ok(index) => return Ok(&self.entries[index].sid),
            Err(index) => index,
        };
        let sid = random_authority_sid(&self.namespace_sid)?;
        if self
            .entries
            .iter()
            .any(|entry| entry.sid.eq_ignore_ascii_case(&sid))
        {
            return Err(CapabilityStateTransitionError::DuplicateSid);
        }
        self.entries.insert(
            index,
            FilesystemCapability {
                profile_sha256: profile_sha256.to_string(),
                role,
                path,
                sid,
            },
        );
        Ok(&self.entries[index].sid)
    }

    pub(crate) fn read_base_sid(&self) -> Result<String, CapabilityStateTransitionError> {
        Ok(canonical_sid(&format!(
            "{}-{READ_BASE_SUBAUTHORITY}",
            self.namespace_sid
        ))?)
    }

    pub(crate) fn pending_acl_path(&self) -> Option<&Path> {
        self.pending_acl_mutation
            .as_ref()
            .map(|mutation| mutation.path.as_path())
    }

    pub(crate) fn pending_inherited_acl_release(&self) -> Option<&ManagedAclObject> {
        self.pending_inherited_acl_release
            .as_ref()
            .map(|pending| &pending.object)
    }

    pub(crate) fn checked_acl_object(
        &self,
        path: &Path,
        identity: &PersistedFileIdentity,
        current: &PersistedDacl,
    ) -> Result<Option<&ManagedAclObject>, CapabilityStateTransitionError> {
        let key = NativePathKey::new(path);
        let alias = self
            .acl_objects
            .identities
            .get(identity)
            .is_some_and(|other| other.as_ref() != &key);
        Self::check_record(
            path,
            identity,
            current,
            self.acl_objects.paths.get(&key),
            alias,
        )
    }

    pub(crate) fn check_record<'a>(
        path: &Path,
        identity: &PersistedFileIdentity,
        current: &PersistedDacl,
        object: Option<&'a ManagedAclObject>,
        alias: bool,
    ) -> Result<Option<&'a ManagedAclObject>, CapabilityStateTransitionError> {
        if alias || object.is_some_and(|record| &record.identity != identity) {
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: path.to_path_buf(),
            });
        }
        if let Some(record) = object
            && &record.current != current
        {
            return Err(CapabilityStateTransitionError::AclBeforeMismatch {
                path: path.to_path_buf(),
                expected: dacl_fingerprint(&record.current),
                actual: dacl_fingerprint(current),
            });
        }
        Ok(object)
    }

    pub(crate) fn begin_acl_mutation(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
    ) -> Result<(), CapabilityStateTransitionError> {
        self.begin_acl_mutation_with_parent(path, identity, before, after, None)
    }

    pub(crate) fn begin_inherited_acl_mutation(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
        parent: ManagedAclParent,
    ) -> Result<(), CapabilityStateTransitionError> {
        self.begin_acl_mutation_with_parent(path, identity, before, after, Some(parent))
    }

    fn begin_acl_mutation_with_parent(
        &mut self,
        path: PathBuf,
        identity: PersistedFileIdentity,
        before: PersistedDacl,
        after: PersistedDacl,
        restore_parent: Option<ManagedAclParent>,
    ) -> Result<(), CapabilityStateTransitionError> {
        if let Some(pending) = &self.pending_acl_mutation {
            return Err(CapabilityStateTransitionError::PendingAclMutation {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_inherited_acl_release {
            return Err(CapabilityStateTransitionError::PendingInheritedAclRelease {
                path: pending.object.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization {
            return Err(CapabilityStateTransitionError::PendingMaterialization {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization_removal {
            return Err(
                CapabilityStateTransitionError::PendingMaterializationRemoval {
                    path: pending.object.path.clone(),
                },
            );
        }
        validate_root(&path)?;
        before.validate()?;
        after.validate()?;
        let prior = self.checked_acl_object(&path, &identity, &before)?.cloned();
        let mutation =
            PendingAclMutation::build(path, identity, before, after, prior, restore_parent)?;
        mutation.validate(&self.acl_objects)?;
        self.pending_acl_mutation = Some(mutation);
        Ok(())
    }

    pub(crate) fn resolve_acl_mutation(
        &mut self,
        identity: &PersistedFileIdentity,
        actual: &PersistedDacl,
    ) -> Result<AclMutationRecovery, CapabilityStateTransitionError> {
        actual.validate()?;
        let pending = self
            .pending_acl_mutation
            .take()
            .ok_or(CapabilityStateTransitionError::MissingAclMutation)?;
        if &pending.identity != identity {
            let path = pending.path.clone();
            self.pending_acl_mutation = Some(pending);
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch { path });
        }
        let recovery = if actual == &pending.before {
            AclMutationRecovery::Prior
        } else if actual == &pending.after {
            self.acl_objects.replace(&pending.path, pending.next)?;
            AclMutationRecovery::Next
        } else {
            let path = pending.path.clone();
            self.pending_acl_mutation = Some(pending);
            return Err(CapabilityStateTransitionError::AclMutationDrift { path });
        };
        Ok(recovery)
    }

    pub(crate) fn named_pipe_acl_objects(&self) -> &[NamedPipeAclObject] {
        &self.named_pipe_acls
    }

    pub(crate) fn materialized_objects(&self) -> &[MaterializedObject] {
        &self.materialized_objects
    }

    pub(crate) fn filesystem_cleanup_complete(&self) -> bool {
        self.acl_objects.is_empty()
            && self.named_pipe_acls.is_empty()
            && self.pending_acl_mutation.is_none()
            && self.materialized_objects.is_empty()
            && self.pending_materialization.is_none()
            && self.pending_materialization_removal.is_none()
    }

    pub(crate) fn pending_materialization(&self) -> Option<PendingMaterializationView<'_>> {
        self.pending_materialization
            .as_ref()
            .map(|pending| PendingMaterializationView {
                path: &pending.path,
                descriptor: &pending.descriptor,
                marker_path: &pending.marker_path,
                marker_descriptor: &pending.marker_descriptor,
                marker_nonce: &pending.marker_nonce,
            })
    }

    pub(crate) fn begin_materialization(
        &mut self,
        path: PathBuf,
        descriptor: PersistedDacl,
        marker_path: PathBuf,
        marker_descriptor: PersistedDacl,
        marker_nonce: [u8; 32],
    ) -> Result<(), CapabilityStateTransitionError> {
        if let Some(pending) = &self.pending_acl_mutation {
            return Err(CapabilityStateTransitionError::PendingAclMutation {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_inherited_acl_release {
            return Err(CapabilityStateTransitionError::PendingInheritedAclRelease {
                path: pending.object.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization {
            return Err(CapabilityStateTransitionError::PendingMaterialization {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization_removal {
            return Err(
                CapabilityStateTransitionError::PendingMaterializationRemoval {
                    path: pending.object.path.clone(),
                },
            );
        }
        if self.materialized_object(&path).is_some() {
            return Err(CapabilityStateTransitionError::DuplicateMaterializedObject);
        }
        validate_materialization_paths(&path, &marker_path)?;
        descriptor.validate()?;
        marker_descriptor.validate()?;
        if marker_nonce.iter().all(|byte| *byte == 0) {
            return Err(CapabilityStateTransitionError::InvalidMaterialization);
        }
        self.pending_materialization = Some(PendingMaterialization {
            path,
            descriptor,
            marker_path,
            marker_descriptor,
            marker_nonce,
        });
        Ok(())
    }

    pub(crate) fn begin_inherited_acl_release(
        &mut self,
        path: &Path,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateTransitionError> {
        if let Some(pending) = &self.pending_acl_mutation {
            return Err(CapabilityStateTransitionError::PendingAclMutation {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_inherited_acl_release {
            return Err(CapabilityStateTransitionError::PendingInheritedAclRelease {
                path: pending.object.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization {
            return Err(CapabilityStateTransitionError::PendingMaterialization {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization_removal {
            return Err(
                CapabilityStateTransitionError::PendingMaterializationRemoval {
                    path: pending.object.path.clone(),
                },
            );
        }
        let key = NativePathKey::new(path);
        let object = self.acl_objects.paths.get(&key).cloned().ok_or_else(|| {
            CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: path.to_path_buf(),
            }
        })?;
        if &object.identity != identity || object.restore_parent.is_none() {
            return Err(CapabilityStateError::InvalidInheritedAclDependency.into());
        }
        let release = PendingInheritedAclRelease { object };
        release.validate(&self.acl_objects)?;
        self.pending_inherited_acl_release = Some(release);
        Ok(())
    }

    pub(crate) fn resolve_inherited_acl_release(
        &mut self,
        identity: &PersistedFileIdentity,
        recovery: InheritedAclReleaseRecovery,
    ) -> Result<(), CapabilityStateTransitionError> {
        let pending = self
            .pending_inherited_acl_release
            .take()
            .ok_or(CapabilityStateTransitionError::MissingInheritedAclRelease)?;
        if &pending.object.identity != identity {
            let path = pending.object.path.clone();
            self.pending_inherited_acl_release = Some(pending);
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch { path });
        }
        if recovery == InheritedAclReleaseRecovery::Released {
            self.acl_objects.replace(&pending.object.path, None)?;
        }
        Ok(())
    }

    pub(crate) fn resolve_materialization(
        &mut self,
        evidence: Option<MaterializationEvidence>,
    ) -> Result<MaterializationRecovery, CapabilityStateTransitionError> {
        let pending = self
            .pending_materialization
            .as_ref()
            .ok_or(CapabilityStateTransitionError::MissingMaterialization)?;
        match evidence {
            None => {
                self.pending_materialization = None;
                Ok(MaterializationRecovery::Absent)
            }
            Some(evidence)
                if evidence.descriptor == pending.descriptor
                    && evidence.marker_descriptor == pending.marker_descriptor
                    && evidence.marker_nonce == pending.marker_nonce =>
            {
                let path = pending.path.clone();
                self.commit_created_directory(evidence.identity, evidence.marker_identity)
                    .map_err(|source| {
                        CapabilityStateTransitionError::MaterializationValidation { path, source }
                    })?;
                Ok(MaterializationRecovery::Present)
            }
            Some(_) => Err(CapabilityStateTransitionError::MaterializationDrift {
                path: pending.path.clone(),
            }),
        }
    }

    pub(crate) fn pending_materialization_removal(
        &self,
    ) -> Option<PendingMaterializationRemovalView<'_>> {
        self.pending_materialization_removal
            .as_ref()
            .map(|pending| PendingMaterializationRemovalView {
                object: &pending.object,
                phase: pending.phase,
            })
    }

    pub(crate) fn begin_materialization_removal(
        &mut self,
        path: &Path,
    ) -> Result<(), CapabilityStateTransitionError> {
        if let Some(pending) = &self.pending_acl_mutation {
            return Err(CapabilityStateTransitionError::PendingAclMutation {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_inherited_acl_release {
            return Err(CapabilityStateTransitionError::PendingInheritedAclRelease {
                path: pending.object.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization {
            return Err(CapabilityStateTransitionError::PendingMaterialization {
                path: pending.path.clone(),
            });
        }
        if let Some(pending) = &self.pending_materialization_removal {
            return Err(
                CapabilityStateTransitionError::PendingMaterializationRemoval {
                    path: pending.object.path.clone(),
                },
            );
        }
        let object = self.materialized_object(path).cloned().ok_or_else(|| {
            CapabilityStateTransitionError::MaterializationDrift {
                path: path.to_path_buf(),
            }
        })?;
        self.pending_materialization_removal = Some(PendingMaterializationRemoval {
            object,
            phase: MaterializationRemovalPhase::MarkerDeleteArmed,
        });
        Ok(())
    }

    pub(crate) fn arm_materialized_directory_removal(
        &mut self,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateTransitionError> {
        if self.pending_materialization_removal.is_none() {
            return Err(CapabilityStateTransitionError::MissingMaterializationRemoval);
        }
        self.advance_removal(identity, MaterializationRemovalPhase::MarkerDeleteArmed)
            .map_err(|_| CapabilityStateTransitionError::InvalidMaterializationRemoval)
    }

    pub(crate) fn resolve_materialization_removal(
        &mut self,
        identity: &PersistedFileIdentity,
    ) -> Result<(), CapabilityStateTransitionError> {
        if self.pending_materialization_removal.is_none() {
            return Err(CapabilityStateTransitionError::MissingMaterializationRemoval);
        }
        self.advance_removal(identity, MaterializationRemovalPhase::DirectoryDeleteArmed)
            .map_err(|_| CapabilityStateTransitionError::InvalidMaterializationRemoval)
    }
}

impl ManagedAclObject {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn identity(&self) -> &PersistedFileIdentity {
        &self.identity
    }

    pub(crate) fn original(&self) -> &PersistedDacl {
        &self.original
    }

    pub(crate) fn current(&self) -> &PersistedDacl {
        &self.current
    }

    pub(crate) fn restore_parent(&self) -> Option<&ManagedAclParent> {
        self.restore_parent.as_ref()
    }
}

impl ManagedAclParent {
    pub(crate) fn new(
        path: PathBuf,
        identity: PersistedFileIdentity,
        release_descriptor: PersistedDacl,
    ) -> Self {
        Self {
            path,
            identity,
            release_descriptor,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn identity(&self) -> &PersistedFileIdentity {
        &self.identity
    }

    pub(crate) fn release_descriptor(&self) -> &PersistedDacl {
        &self.release_descriptor
    }
}

impl MaterializedObject {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn identity(&self) -> &PersistedFileIdentity {
        &self.identity
    }

    pub(crate) fn descriptor(&self) -> &PersistedDacl {
        &self.descriptor
    }

    pub(crate) fn marker_path(&self) -> &Path {
        &self.marker_path
    }

    pub(crate) fn marker_identity(&self) -> &PersistedFileIdentity {
        &self.marker_identity
    }

    pub(crate) fn marker_descriptor(&self) -> &PersistedDacl {
        &self.marker_descriptor
    }

    pub(crate) const fn marker_nonce(&self) -> &[u8; 32] {
        &self.marker_nonce
    }
}

impl PersistedFileIdentity {
    pub(crate) const fn new(volume_serial_number: u64, file_id: [u8; 16]) -> Self {
        Self {
            volume_serial_number,
            file_id,
        }
    }
}

impl PersistedDacl {
    pub(crate) fn new(bytes: Vec<u8>, protected: bool) -> Result<Self, CapabilityStateError> {
        let snapshot = Self {
            bytes: bytes.into(),
            protected,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) const fn is_protected(&self) -> bool {
        self.protected
    }
}

pub(crate) fn dacl_fingerprint(dacl: &PersistedDacl) -> String {
    let digest = Sha256::digest(dacl.bytes());
    let sha256 = digest
        .iter()
        .flat_map(|byte| [hexadecimal_digit(byte >> 4), hexadecimal_digit(byte & 0x0f)])
        .collect::<String>();
    format!(
        "protected={} bytes={} sha256={sha256}",
        dacl.is_protected(),
        dacl.bytes().len(),
    )
}

const fn hexadecimal_digit(value: u8) -> char {
    if value < 10 {
        (b'0' + value) as char
    } else {
        (b'a' + (value - 10)) as char
    }
}

fn random_authority_sid(namespace: &str) -> Result<String, CapabilityStateError> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|source| CapabilityStateError::Random { source })?;
    let first = u32::from_le_bytes([random[0], random[1], random[2], random[3]]);
    let second = u32::from_le_bytes([random[4], random[5], random[6], random[7]]);
    Ok(format!("{namespace}-{first}-{second}"))
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;
    use std::path::PathBuf;

    use pretty_assertions::{assert_eq, assert_ne};
    use windows_sys::Win32::Security::{ACL, ACL_REVISION, ACL_REVISION_DS, InitializeAcl};

    use crate::capability::state::{CAPABILITY_STATE_VERSION, CapabilityStateError};

    use super::{
        AclMutationRecovery, CapabilityRole, CapabilityState, CapabilityStateTransitionError,
        InheritedAclReleaseRecovery, ManagedAclParent, MaterializationEvidence,
        MaterializationRecovery, MaterializationRemovalPhase, PersistedDacl, PersistedFileIdentity,
    };

    const PROFILE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PROFILE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn fresh_state() -> CapabilityState {
        let state = CapabilityState {
            version: CAPABILITY_STATE_VERSION,
            namespace_sid: "S-1-5-21-1-2-3-4".to_string(),
            entries: Vec::new(),
            acl_objects: Default::default(),
            named_pipe_acls: Vec::new(),
            pending_acl_mutation: None,
            pending_inherited_acl_release: None,
            materialized_objects: Vec::new(),
            pending_materialization: None,
            pending_materialization_removal: None,
            projects: Vec::new(),
            unassigned: false,
        };
        state.validate().expect("valid fresh capability state");
        state
    }

    #[test]
    fn equivalent_windows_roots_share_one_profile_authority() {
        let mut state = fresh_state();
        let first = state
            .ensure_authority(
                PROFILE_A,
                CapabilityRole::WriteRoot,
                PathBuf::from(r"C:\Workspace"),
            )
            .expect("first authority")
            .to_string();
        let second = state
            .ensure_authority(
                PROFILE_A,
                CapabilityRole::WriteRoot,
                PathBuf::from(r"c:/workspace"),
            )
            .expect("equivalent authority")
            .to_string();

        assert_eq!(first, second);
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn different_policy_profiles_cannot_share_path_authority() {
        let mut state = fresh_state();
        let first = state
            .ensure_authority(
                PROFILE_A,
                CapabilityRole::ProfileGuard,
                PathBuf::from(r"C:\Workspace"),
            )
            .expect("first profile authority")
            .to_string();
        let second = state
            .ensure_authority(
                PROFILE_B,
                CapabilityRole::ProfileGuard,
                PathBuf::from(r"C:\Workspace"),
            )
            .expect("second profile authority")
            .to_string();

        assert_ne!(first, second);
    }

    #[test]
    fn installation_read_base_is_stable_and_not_a_profile_authority() {
        let mut state = fresh_state();
        let read_base = state.read_base_sid().expect("read-base SID");
        let repeated = state.read_base_sid().expect("repeated read-base SID");
        let profile = state
            .ensure_authority(
                PROFILE_A,
                CapabilityRole::ProfileGuard,
                PathBuf::from(r"C:\Workspace"),
            )
            .expect("profile guard");

        assert_eq!(read_base, repeated);
        assert_ne!(read_base, profile);
        assert!(read_base.starts_with(&format!("{}-", state.namespace_sid)));
    }

    #[test]
    fn durable_state_round_trip_preserves_canonical_identity() {
        let mut expected = fresh_state();
        expected
            .ensure_authority(
                PROFILE_A,
                CapabilityRole::WriteRoot,
                PathBuf::from(r"D:\Build"),
            )
            .expect("write authority");
        let encoded = expected.encode().expect("encode capability state");
        let actual = CapabilityState::decode(&encoded).expect("decode capability state");

        assert_eq!(actual, expected);
    }

    #[test]
    fn completed_acl_journal_commits_only_the_after_descriptor() {
        let mut state = fresh_state();
        let identity = PersistedFileIdentity::new(7, [8; 16]);
        let before = empty_dacl(ACL_REVISION, false);
        let after = empty_dacl(ACL_REVISION, true);
        state
            .begin_acl_mutation(
                PathBuf::from(r"C:\Workspace"),
                identity.clone(),
                before,
                after.clone(),
            )
            .expect("begin ACL journal");

        assert_eq!(
            state
                .resolve_acl_mutation(&identity, &after)
                .expect("commit after descriptor"),
            AclMutationRecovery::Next
        );
        assert!(state.pending_acl_path().is_none());
        assert_eq!(state.acl_objects.paths.len(), 1);
        assert_eq!(
            state.acl_objects.paths.values().next().unwrap().current,
            after
        );
        CapabilityState::decode(&state.encode().expect("encode committed state"))
            .expect("decode committed state");
    }

    #[test]
    fn indexed_acl_rejects_an_alias_before_mutation_and_releases_both_keys() {
        let mut state = fresh_state();
        let path = PathBuf::from(r"C:\Workspace\one");
        let alias = PathBuf::from(r"C:\Workspace\two");
        let id = PersistedFileIdentity::new(1, [2; 16]);
        let before = empty_dacl(ACL_REVISION, false);
        let after = empty_dacl(ACL_REVISION, true);
        state
            .begin_acl_mutation(path.clone(), id.clone(), before.clone(), after.clone())
            .unwrap();
        state.resolve_acl_mutation(&id, &after).unwrap();
        assert!(
            state
                .begin_acl_mutation(alias.clone(), id.clone(), before.clone(), after.clone())
                .is_err()
        );
        let replaced = PersistedFileIdentity::new(1, [3; 16]);
        assert!(matches!(
            state.checked_acl_object(&path, &replaced, &after),
            Err(CapabilityStateTransitionError::AclObjectIdentityMismatch { .. })
        ));
        assert!(matches!(
            state.checked_acl_object(&path, &id, &before),
            Err(CapabilityStateTransitionError::AclBeforeMismatch { .. })
        ));
        assert!(state.pending_acl_path().is_none());
        state
            .begin_acl_mutation(path, id.clone(), after.clone(), before.clone())
            .unwrap();
        state.resolve_acl_mutation(&id, &before).unwrap();
        assert!(state.acl_objects.identities.is_empty());
        state.begin_acl_mutation(alias, id, before, after).unwrap();
    }

    #[test]
    fn version_one_journal_replays_each_boundary_and_rejects_corruption() {
        use crate::capability::state::journal::{Record, digest, frame};

        let mut state = fresh_state();
        let snapshot = state.encode().unwrap();
        let mut bytes = snapshot.clone();
        let mut previous = digest(&snapshot);
        let mut sizes = Vec::new();
        for i in 0..32u8 {
            let path = PathBuf::from(format!(r"C:\Workspace\{i:02}"));
            // Keep every byte at the same decimal width in both JSON batches.
            let id = PersistedFileIdentity::new(7, [100 + i; 16]);
            let before = empty_dacl(ACL_REVISION, false);
            let after = empty_dacl(ACL_REVISION, true);
            state
                .begin_acl_mutation(path, id.clone(), before.clone(), after.clone())
                .unwrap();
            let intent = Record::intent(state.pending_acl_mutation.as_ref().unwrap(), &mut None);
            let (entry, next) = frame(&previous, &intent).unwrap();
            bytes.extend_from_slice(&entry);
            assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
            let applied = i % 2 == 0;
            state
                .resolve_acl_mutation(&id, if applied { &after } else { &before })
                .unwrap();
            let (commit, next) = frame(&next, &Record::Resolved { applied }).unwrap();
            bytes.extend_from_slice(&commit);
            previous = next;
            assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
            sizes.push(bytes.len() - snapshot.len());
        }
        assert_eq!(sizes[31], sizes[15] * 2);
        let checkpoint = state.encode().unwrap();
        assert!(!checkpoint.contains(&0));
        assert_eq!(CapabilityState::decode(&checkpoint).unwrap(), state);
        for index in [snapshot.len() + 1, bytes.len() / 2, bytes.len() - 1] {
            let mut corrupt = bytes.clone();
            corrupt[index] ^= 1;
            assert!(CapabilityState::decode(&corrupt).is_err());
        }
        assert!(CapabilityState::decode(&bytes[..bytes.len() - 1]).is_err());
        bytes.extend_from_within(snapshot.len()..);
        assert!(CapabilityState::decode(&bytes).is_err());
    }

    #[test]
    fn shared_flush_keeps_both_recovery_boundaries() {
        use crate::capability::state::journal::{Record, digest, encode_batch, frame};
        let mut state = fresh_state();
        let mut bytes = state.encode().unwrap();
        let mut last = None;
        let before = empty_dacl(ACL_REVISION, false);
        let after = empty_dacl(ACL_REVISION, true);
        let id = PersistedFileIdentity::new(7, [11; 16]);
        state
            .begin_acl_mutation(
                PathBuf::from(r"C:\one"),
                id.clone(),
                before.clone(),
                after.clone(),
            )
            .unwrap();
        let first = Record::intent(state.pending_acl_mutation.as_ref().unwrap(), &mut last);
        let (entry, chain) = frame(&digest(&bytes), &first).unwrap();
        bytes.extend(entry);
        // If the process stops before the shared flush, recovery can use
        // either verified native outcome for the only outstanding intent.
        let mut recovered = CapabilityState::decode(&bytes).unwrap();
        assert_eq!(
            recovered.resolve_acl_mutation(&id, &before).unwrap(),
            AclMutationRecovery::Prior
        );
        let mut recovered = CapabilityState::decode(&bytes).unwrap();
        assert_eq!(
            recovered.resolve_acl_mutation(&id, &after).unwrap(),
            AclMutationRecovery::Next
        );
        state.resolve_acl_mutation(&id, &after).unwrap();
        assert_eq!(recovered, state);
        let id = PersistedFileIdentity::new(7, [12; 16]);
        state
            .begin_acl_mutation(PathBuf::from(r"C:\two"), id.clone(), before, after.clone())
            .unwrap();
        let second = Record::intent(state.pending_acl_mutation.as_ref().unwrap(), &mut last);
        let mut batch = Vec::new();
        let next = encode_batch(&mut batch, &chain, true, Some(&second)).unwrap();
        let (commit, post_commit) = frame(&chain, &Record::Resolved { applied: true }).unwrap();
        let (intent, post_intent) = frame(&post_commit, &second).unwrap();
        assert_eq!(next, post_intent);
        assert_eq!(&batch[..commit.len()], commit.as_slice());
        assert_eq!(&batch[commit.len()..], intent.as_slice());
        let start = bytes.len();
        bytes.extend(&batch);
        for end in start + 1..bytes.len() {
            let decoded = CapabilityState::decode(&bytes[..end]);
            if end == start + commit.len() {
                assert_eq!(decoded.unwrap(), recovered);
            } else {
                assert!(decoded.is_err());
            }
        }
        assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
        state.resolve_acl_mutation(&id, &after).unwrap();
        encode_batch(&mut batch, &next, true, None).unwrap();
        bytes.extend(batch);
        assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
    }

    #[test]
    fn compact_acl_frames_verify_references_and_replay_restoration() {
        use crate::capability::state::journal::{Record, digest, frame};
        let mut state = fresh_state();
        let mut bytes = state.encode().unwrap();
        let mut chain = digest(&bytes);
        let mut last = None;
        let mut full_size = 0;
        for i in 0..3u8 {
            let root = PathBuf::from(format!(r"C:\Workspace\{i}"));
            let id = PersistedFileIdentity::new(1, [10 + i; 16]);
            let before = empty_dacl(ACL_REVISION, false);
            let after = empty_dacl(
                if i == 2 {
                    ACL_REVISION_DS
                } else {
                    ACL_REVISION
                },
                true,
            );
            for (current, target) in [(&before, &after), (&after, &before)] {
                state
                    .begin_acl_mutation(root.clone(), id.clone(), current.clone(), target.clone())
                    .unwrap();
                let pending = state.pending_acl_mutation.as_ref().unwrap();
                let record = Record::intent(pending, &mut last);
                let (intent, next) = frame(&chain, &record).unwrap();
                if target == &before {
                    assert!(matches!(record, Record::Restore { .. }));
                } else if i == 1 {
                    assert!(matches!(record, Record::Intent { change: None, .. }));
                    assert!(intent.len() < full_size);
                    let mut orphan = fresh_state().encode().unwrap();
                    orphan.extend(frame(&digest(&orphan), &record).unwrap().0);
                    assert!(CapabilityState::decode(&orphan).is_err());
                } else {
                    assert!(matches!(
                        record,
                        Record::Intent {
                            change: Some(_),
                            ..
                        }
                    ));
                    full_size = intent.len();
                }
                bytes.extend(intent);
                assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
                state.resolve_acl_mutation(&id, target).unwrap();
                let (commit, next) = frame(&next, &Record::Resolved { applied: true }).unwrap();
                bytes.extend(commit);
                chain = next;
                assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
            }
        }
    }

    #[test]
    fn copied_read_journal_requires_verified_completion_and_never_rebinds() {
        use crate::capability::state::journal::{ReadRevocation, Record, digest, frame};

        let mut state = fresh_state();
        let path = PathBuf::from(r"C:\cache\index");
        let id = PersistedFileIdentity::new(1, [1; 16]);
        let replacement = PersistedFileIdentity::new(1, [2; 16]);
        // Four simple read ACEs, one retained after revocation.
        let dacl = |count: u8| {
            let mut bytes = vec![2, 0, 8 + 20 * count, 0, count, 0, 0, 0];
            for n in 0..count {
                bytes.extend([
                    0, 0, 20, 0, 0xa9, 0, 0x12, 0, 1, 1, 0, 0, 0, 0, 0, 5, n, 0, 0, 0,
                ]);
            }
            PersistedDacl::new(bytes, true).unwrap()
        };
        state
            .begin_acl_mutation(path.clone(), id.clone(), dacl(1), dacl(4))
            .unwrap();
        state.resolve_acl_mutation(&id, &dacl(4)).unwrap();

        let intent = |replacement| {
            Record::RevokeCopiedReads(Box::new(ReadRevocation {
                path: path.clone(),
                deleted: id.clone(),
                replacement,
                before: dacl(4),
                after: dacl(1),
            }))
        };
        let mut bytes = state.encode().unwrap();
        let chain = digest(&bytes);
        for invalid in [id.clone(), PersistedFileIdentity::new(2, [2; 16])] {
            let mut bad = bytes.clone();
            bad.extend(frame(&chain, &intent(invalid)).unwrap().0);
            assert!(CapabilityState::decode(&bad).is_err());
        }
        let (record, next) = frame(&chain, &intent(replacement)).unwrap();
        bytes.extend(record);
        assert_eq!(CapabilityState::decode(&bytes).unwrap(), state);
        let mut bad = bytes.clone();
        bad.extend(
            frame(&next, &Record::Resolved { applied: false })
                .unwrap()
                .0,
        );
        assert!(CapabilityState::decode(&bad).is_err());
        bytes.extend(frame(&next, &Record::Resolved { applied: true }).unwrap().0);
        assert_eq!(CapabilityState::decode(&bytes).unwrap(), fresh_state());
    }

    #[test]
    fn journal_recovers_authorities_pipes_and_each_directory_phase() {
        use crate::capability::state::{
            NamedPipeAclObject,
            journal::{Record, digest, frame},
        };
        let mut state = fresh_state();
        let descriptor = empty_dacl(ACL_REVISION, true);
        let marker = empty_dacl(ACL_REVISION_DS, true);
        let name = r"\\.\pipe\fixture".to_owned();
        state.named_pipe_acls.push(NamedPipeAclObject {
            name: name.clone(),
            capability_sid: "S-1-5-21-1-2-3-4".to_owned(),
            original: descriptor.clone(),
            current: marker.clone(),
        });
        let mut bytes = state.encode().unwrap();
        let mut chain = digest(&bytes);
        let mut check = |record: Record, expected: &CapabilityState| {
            let (frame, next) = frame(&chain, &record).unwrap();
            bytes.extend(frame);
            chain = next;
            assert_eq!(&CapabilityState::decode(&bytes).unwrap(), expected);
        };
        state.resolve_named_pipe_acl(&name, &descriptor).unwrap();
        check(
            Record::PipeRestored {
                name,
                original: descriptor.clone(),
            },
            &state,
        );
        let path = PathBuf::from(r"C:\Workspace\missing");
        state
            .ensure_authority(PROFILE_A, CapabilityRole::WriteRoot, path.clone())
            .unwrap();
        let entries = serde_json::from_slice(&serde_json::to_vec(&state.entries).unwrap()).unwrap();
        check(Record::Authorities(entries), &state);
        let id = PersistedFileIdentity::new(1, [2; 16]);
        let marker_id = PersistedFileIdentity::new(1, [3; 16]);
        for exists in [false, true] {
            begin_materialization(&mut state, descriptor.clone(), marker.clone(), [4; 32]);
            check(
                Record::Create(Box::new(state.pending_materialization.clone().unwrap())),
                &state,
            );
            let evidence = exists.then(|| {
                MaterializationEvidence::new(
                    id.clone(),
                    descriptor.clone(),
                    marker_id.clone(),
                    marker.clone(),
                    [4; 32],
                )
            });
            state.resolve_materialization(evidence).unwrap();
            check(
                Record::Created(exists.then(|| (id.clone(), marker_id.clone()))),
                &state,
            );
        }
        state.begin_materialization_removal(&path).unwrap();
        check(Record::Remove(path), &state);
        state.arm_materialized_directory_removal(&id).unwrap();
        check(Record::MarkerRemoved(id.clone()), &state);
        state.resolve_materialization_removal(&id).unwrap();
        check(Record::DirectoryRemoved(id), &state);
        assert!(state.materialized_objects.is_empty());
    }

    #[test]
    fn inherited_acl_release_removes_only_the_recorded_dependent_child() {
        let mut state = fresh_state();
        let parent_path = PathBuf::from(r"C:\Workspace");
        let parent_identity = PersistedFileIdentity::new(70, [71; 16]);
        let parent_original = empty_dacl(ACL_REVISION, false);
        let parent_current = empty_dacl(ACL_REVISION, true);
        state
            .begin_acl_mutation(
                parent_path.clone(),
                parent_identity.clone(),
                parent_original.clone(),
                parent_current.clone(),
            )
            .expect("begin parent ACL journal");
        state
            .resolve_acl_mutation(&parent_identity, &parent_current)
            .expect("commit parent ACL journal");

        let child_path = parent_path.join("inherited-child.txt");
        let child_identity = PersistedFileIdentity::new(70, [72; 16]);
        let child_original = empty_dacl(ACL_REVISION_DS, false);
        let child_current = empty_dacl(ACL_REVISION_DS, true);
        state
            .begin_inherited_acl_mutation(
                child_path.clone(),
                child_identity.clone(),
                child_original,
                child_current.clone(),
                ManagedAclParent::new(parent_path, parent_identity, parent_original),
            )
            .expect("begin dependent child ACL journal");
        state
            .resolve_acl_mutation(&child_identity, &child_current)
            .expect("commit dependent child ACL journal");

        state
            .begin_inherited_acl_release(&child_path, &child_identity)
            .expect("begin inherited child release");
        state
            .resolve_inherited_acl_release(&child_identity, InheritedAclReleaseRecovery::Released)
            .expect("commit inherited child release");

        assert_eq!(state.acl_objects.paths.len(), 1);
        assert_eq!(
            state.acl_objects.paths.values().next().unwrap().path,
            PathBuf::from(r"C:\Workspace")
        );
        CapabilityState::decode(&state.encode().expect("encode released state"))
            .expect("decode released state");
    }

    #[test]
    fn conflicting_acl_before_state_reports_non_secret_descriptor_fingerprints() {
        let mut state = fresh_state();
        let identity = PersistedFileIdentity::new(8, [9; 16]);
        let before = empty_dacl(ACL_REVISION, false);
        let current = empty_dacl(ACL_REVISION, true);
        state
            .begin_acl_mutation(
                PathBuf::from(r"C:\Workspace"),
                identity.clone(),
                before.clone(),
                current.clone(),
            )
            .expect("begin ACL journal");
        state
            .resolve_acl_mutation(&identity, &current)
            .expect("commit current descriptor");

        let error = state
            .begin_acl_mutation(PathBuf::from(r"C:\Workspace"), identity, before, current)
            .expect_err("reject an unexpected descriptor before mutation");
        let CapabilityStateTransitionError::AclBeforeMismatch {
            expected, actual, ..
        } = error
        else {
            panic!("unexpected capability-state transition error");
        };
        assert!(expected.starts_with("protected=true bytes="));
        assert!(actual.starts_with("protected=false bytes="));
        assert_ne!(expected, actual);
    }

    #[test]
    fn unapplied_acl_journal_keeps_the_prior_state() {
        let mut state = fresh_state();
        let identity = PersistedFileIdentity::new(9, [10; 16]);
        let before = empty_dacl(ACL_REVISION, false);
        state
            .begin_acl_mutation(
                PathBuf::from(r"C:\Workspace"),
                identity.clone(),
                before.clone(),
                empty_dacl(ACL_REVISION, true),
            )
            .expect("begin ACL journal");

        assert_eq!(
            state
                .resolve_acl_mutation(&identity, &before)
                .expect("retain prior descriptor"),
            AclMutationRecovery::Prior
        );
        assert!(state.pending_acl_path().is_none());
        assert!(state.acl_objects.is_empty());
    }

    #[test]
    fn acl_journal_rejects_descriptor_drift_without_guessing() {
        let mut state = fresh_state();
        let identity = PersistedFileIdentity::new(11, [12; 16]);
        state
            .begin_acl_mutation(
                PathBuf::from(r"C:\Workspace"),
                identity.clone(),
                empty_dacl(ACL_REVISION, false),
                empty_dacl(ACL_REVISION, true),
            )
            .expect("begin ACL journal");

        assert!(matches!(
            state.resolve_acl_mutation(&identity, &empty_dacl(ACL_REVISION_DS, false)),
            Err(CapabilityStateTransitionError::AclMutationDrift { .. })
        ));
        assert_eq!(
            state.pending_acl_path(),
            Some(PathBuf::from(r"C:\Workspace").as_path())
        );
    }

    #[test]
    fn exact_materialization_evidence_commits_and_clears_the_journal() {
        let mut state = fresh_state();
        let descriptor = empty_dacl(ACL_REVISION, true);
        let marker_descriptor = empty_dacl(ACL_REVISION_DS, true);
        let nonce = [13; 32];
        begin_materialization(
            &mut state,
            descriptor.clone(),
            marker_descriptor.clone(),
            nonce,
        );

        let recovery = state
            .resolve_materialization(Some(MaterializationEvidence::new(
                PersistedFileIdentity::new(14, [15; 16]),
                descriptor,
                PersistedFileIdentity::new(14, [16; 16]),
                marker_descriptor,
                nonce,
            )))
            .expect("commit matching materialization");

        assert_eq!(recovery, MaterializationRecovery::Present);
        assert!(state.pending_materialization().is_none());
        assert_eq!(state.materialized_objects.len(), 1);
        CapabilityState::decode(&state.encode().expect("encode committed state"))
            .expect("decode committed state");
    }

    #[test]
    fn absent_materialization_clears_the_journal_without_adopting_an_object() {
        let mut state = fresh_state();
        begin_materialization(
            &mut state,
            empty_dacl(ACL_REVISION, true),
            empty_dacl(ACL_REVISION_DS, true),
            [17; 32],
        );

        assert_eq!(
            state
                .resolve_materialization(None)
                .expect("resolve absent materialization"),
            MaterializationRecovery::Absent
        );
        assert!(state.pending_materialization().is_none());
        assert!(state.materialized_objects.is_empty());
    }

    #[test]
    fn materialization_drift_preserves_the_pending_journal() {
        let mut state = fresh_state();
        let descriptor = empty_dacl(ACL_REVISION, true);
        let marker_descriptor = empty_dacl(ACL_REVISION_DS, true);
        begin_materialization(
            &mut state,
            descriptor.clone(),
            marker_descriptor.clone(),
            [18; 32],
        );

        assert!(matches!(
            state.resolve_materialization(Some(MaterializationEvidence::new(
                PersistedFileIdentity::new(19, [20; 16]),
                descriptor,
                PersistedFileIdentity::new(19, [21; 16]),
                marker_descriptor,
                [22; 32],
            ))),
            Err(CapabilityStateTransitionError::MaterializationDrift { .. })
        ));
        assert_eq!(
            state
                .pending_materialization()
                .expect("pending journal after drift")
                .path(),
            PathBuf::from(r"C:\Workspace\missing").as_path()
        );
        assert!(state.materialized_objects.is_empty());
    }

    #[test]
    fn duplicate_materialization_identity_fails_validation_without_mutating_state() {
        let mut state = fresh_state();
        let descriptor = empty_dacl(ACL_REVISION, true);
        let marker_descriptor = empty_dacl(ACL_REVISION_DS, true);
        let nonce = [23; 32];
        begin_materialization(
            &mut state,
            descriptor.clone(),
            marker_descriptor.clone(),
            nonce,
        );
        let identity = PersistedFileIdentity::new(24, [25; 16]);

        assert!(matches!(
            state.resolve_materialization(Some(MaterializationEvidence::new(
                identity.clone(),
                descriptor,
                identity,
                marker_descriptor,
                nonce,
            ))),
                Err(CapabilityStateTransitionError::MaterializationValidation { source, .. })
                    if matches!(source, CapabilityStateError::InvalidMaterialization)
        ));
        assert!(state.pending_materialization().is_some());
        assert!(state.materialized_objects.is_empty());
    }

    #[test]
    fn zero_materialization_nonce_is_rejected_before_journaling() {
        let mut state = fresh_state();

        assert!(matches!(
            state.begin_materialization(
                PathBuf::from(r"C:\Workspace\missing"),
                empty_dacl(ACL_REVISION, true),
                PathBuf::from(r"C:\Workspace\missing\.cageforge-materialized-path"),
                empty_dacl(ACL_REVISION_DS, true),
                [0; 32],
            ),
            Err(CapabilityStateTransitionError::InvalidMaterialization)
        ));
        assert!(state.pending_materialization().is_none());
    }

    #[test]
    fn materialization_removal_advances_only_after_each_durable_phase() {
        let mut state = fresh_state();
        let identity = commit_materialization(&mut state);
        state
            .begin_materialization_removal(PathBuf::from(r"C:\Workspace\missing").as_path())
            .expect("arm marker removal");

        let pending = state
            .pending_materialization_removal()
            .expect("pending marker removal");
        assert_eq!(
            pending.phase(),
            MaterializationRemovalPhase::MarkerDeleteArmed
        );
        assert_eq!(pending.object().identity(), &identity);
        let encoded = state.encode().expect("encode armed marker removal");
        state = CapabilityState::decode(&encoded).expect("decode armed marker removal");

        state
            .arm_materialized_directory_removal(&identity)
            .expect("arm directory removal");
        assert_eq!(
            state
                .pending_materialization_removal()
                .expect("pending directory removal")
                .phase(),
            MaterializationRemovalPhase::DirectoryDeleteArmed
        );
        state
            .resolve_materialization_removal(&identity)
            .expect("commit directory removal");
        assert!(state.pending_materialization_removal().is_none());
        assert!(state.materialized_objects().is_empty());
    }

    #[test]
    fn materialization_removal_rejects_replaced_identity_without_clearing_state() {
        let mut state = fresh_state();
        let identity = commit_materialization(&mut state);
        state
            .begin_materialization_removal(PathBuf::from(r"C:\Workspace\missing").as_path())
            .expect("arm marker removal");

        assert!(matches!(
            state.arm_materialized_directory_removal(&PersistedFileIdentity::new(31, [32; 16])),
            Err(CapabilityStateTransitionError::InvalidMaterializationRemoval)
        ));
        assert_eq!(
            state
                .pending_materialization_removal()
                .expect("journal retained after drift")
                .phase(),
            MaterializationRemovalPhase::MarkerDeleteArmed
        );
        assert_eq!(state.materialized_objects()[0].identity(), &identity);
    }

    fn begin_materialization(
        state: &mut CapabilityState,
        descriptor: PersistedDacl,
        marker_descriptor: PersistedDacl,
        nonce: [u8; 32],
    ) {
        state
            .begin_materialization(
                PathBuf::from(r"C:\Workspace\missing"),
                descriptor,
                PathBuf::from(r"C:\Workspace\missing\.cageforge-materialized-path"),
                marker_descriptor,
                nonce,
            )
            .expect("begin materialization journal");
    }

    fn commit_materialization(state: &mut CapabilityState) -> PersistedFileIdentity {
        let descriptor = empty_dacl(ACL_REVISION, true);
        let marker_descriptor = empty_dacl(ACL_REVISION_DS, true);
        let identity = PersistedFileIdentity::new(27, [28; 16]);
        begin_materialization(
            state,
            descriptor.clone(),
            marker_descriptor.clone(),
            [29; 32],
        );
        state
            .resolve_materialization(Some(MaterializationEvidence::new(
                identity.clone(),
                descriptor,
                PersistedFileIdentity::new(27, [30; 16]),
                marker_descriptor,
                [29; 32],
            )))
            .expect("commit materialization");
        identity
    }

    #[allow(unsafe_code)]
    fn empty_dacl(revision: u32, protected: bool) -> PersistedDacl {
        let byte_length = size_of::<ACL>();
        let mut aligned = vec![0u32; byte_length.div_ceil(size_of::<u32>())];
        assert_ne!(
            unsafe { InitializeAcl(aligned.as_mut_ptr().cast(), byte_length as u32, revision) },
            0
        );
        let bytes = unsafe {
            std::slice::from_raw_parts(aligned.as_ptr().cast::<u8>(), byte_length).to_vec()
        };
        PersistedDacl::new(bytes, protected).expect("valid empty DACL")
    }
}
