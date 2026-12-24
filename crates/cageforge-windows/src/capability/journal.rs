// SPDX-License-Identifier: Apache-2.0

//! Compact binary write-ahead records and compatibility with legacy JSON snapshots.

use std::path::PathBuf;

use cageforge_path::NativePathKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    CapabilityState, CapabilityStateError, FilesystemCapability, ManagedAclParent,
    MaterializationRemovalPhase, PendingAclMutation, PendingInheritedAclRelease,
    PendingMaterialization, PendingMaterializationRemoval, PersistedDacl, PersistedFileIdentity,
    entry_key,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Authorities(Vec<FilesystemCapability>),
    Intent {
        path: PathBuf,
        identity: PersistedFileIdentity,
        change: Option<Box<DescriptorChange>>,
    },
    Restore {
        path: PathBuf,
        identity: PersistedFileIdentity,
    },
    RevokeCopiedReads(Box<ReadRevocation>),
    PipeRestored {
        name: String,
        original: PersistedDacl,
    },
    Create(Box<PendingMaterialization>),
    Created(Option<(PersistedFileIdentity, PersistedFileIdentity)>),
    Remove(PathBuf),
    MarkerRemoved(PersistedFileIdentity),
    DirectoryRemoved(PersistedFileIdentity),
    Release(Box<PendingInheritedAclRelease>),
    Resolved {
        applied: bool,
    },
    Project(super::ProjectUse),
}

/// A one-way cleanup under the uninstall lock. Never install a replacement
/// as a managed object or use this record to authorize a descriptor write.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadRevocation {
    pub(crate) path: PathBuf,
    pub(crate) deleted: PersistedFileIdentity,
    pub(crate) replacement: PersistedFileIdentity,
    pub(crate) before: PersistedDacl,
    pub(crate) after: PersistedDacl,
}

/// The last explicit pair is scoped to a single hash chain. A reference
/// never crosses a checkpoint. It affects encoding only, never ACL decisions.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DescriptorChange {
    before: PersistedDacl,
    after: PersistedDacl,
    parent: Option<ManagedAclParent>,
}

impl Record {
    // The setup executable only consumes records.
    #[allow(dead_code)]
    pub(crate) fn intent(
        pending: &PendingAclMutation,
        last: &mut Option<DescriptorChange>,
    ) -> Self {
        let path = pending.path.clone();
        let identity = pending.identity.clone();
        if pending.next.is_none() {
            return Self::Restore { path, identity };
        }
        let parent = pending
            .next
            .as_ref()
            .and_then(|next| next.restore_parent.as_ref());
        let change = if last.as_ref().is_some_and(|pair| {
            pair.before == pending.before
                && pair.after == pending.after
                && pair.parent.as_ref() == parent
        }) {
            None
        } else {
            let pair = DescriptorChange {
                before: pending.before.clone(),
                after: pending.after.clone(),
                parent: parent.cloned(),
            };
            *last = Some(pair.clone());
            Some(Box::new(pair))
        };
        Self::Intent {
            path,
            identity,
            change,
        }
    }
}

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn chained(previous: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(previous)
        .chain_update(payload)
        .finalize()
        .into()
}

impl CapabilityState {
    pub(super) fn replay(bytes: &[u8]) -> Result<Self, CapabilityStateError> {
        let mut chunks = bytes.split(|b| *b == 0);
        let snapshot = chunks
            .next()
            .ok_or(CapabilityStateError::InvalidAclMutation)?;
        let mut state: Self = serde_json::from_slice(snapshot)
            .map_err(|source| CapabilityStateError::Decode { source })?;
        state.validate()?;
        if snapshot.len() == bytes.len() {
            return Ok(state);
        }
        let mut previous = digest(snapshot);
        let mut last = None;
        let mut revoking: Option<PathBuf> = None;
        for chunk in chunks {
            let (tag, payload) = chunk
                .split_at_checked(64)
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            previous = chained(&previous, payload);
            if tag != hex(&previous).as_bytes() {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            let record = serde_json::from_slice(payload)
                .map_err(|source| CapabilityStateError::Decode { source })?;
            state.apply_record(record, &mut last, &mut revoking)?;
        }
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn replay_log(
        &mut self,
        seed: [u8; 32],
        bytes: &[u8],
    ) -> Result<(), CapabilityStateError> {
        let mut remaining = bytes
            .strip_prefix(&seed)
            .ok_or(CapabilityStateError::InvalidAclMutation)?;
        let mut previous = seed;
        let mut last = None;
        let mut revoking = None;
        while !remaining.is_empty() {
            let (size, rest) = remaining
                .split_first_chunk::<8>()
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            let len = usize::try_from(u64::from_le_bytes(*size))
                .map_err(|_| CapabilityStateError::InvalidAclMutation)?;
            let (tag, rest) = rest
                .split_first_chunk::<32>()
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            let (payload, rest) = rest
                .split_at_checked(len)
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            previous = chained(&previous, payload);
            if &previous != tag {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            let (record, extra) = postcard::take_from_bytes(payload)
                .map_err(|_| CapabilityStateError::InvalidAclMutation)?;
            if !extra.is_empty() {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            self.apply_record(record, &mut last, &mut revoking)?;
            remaining = rest;
        }
        self.validate()
    }

    fn apply_record(
        &mut self,
        record: Record,
        last: &mut Option<DescriptorChange>,
        revoking: &mut Option<PathBuf>,
    ) -> Result<(), CapabilityStateError> {
        // An incomplete revocation retains the original record. Only
        // uninstall can retry, including a fresh deletion proof.
        if let Some(path) = revoking.take() {
            if !matches!(record, Record::Resolved { applied: true }) {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            self.acl_objects.replace(&path, None)?;
        } else {
            self.replay_record(record, last, revoking)?;
        }

        Ok(())
    }

    fn replay_record(
        &mut self,
        record: Record,
        last: &mut Option<DescriptorChange>,
        revoking: &mut Option<PathBuf>,
    ) -> Result<(), CapabilityStateError> {
        let acl_pending =
            self.pending_acl_mutation.is_some() || self.pending_inherited_acl_release.is_some();
        let idle = !acl_pending
            && self.pending_materialization.is_none()
            && self.pending_materialization_removal.is_none();
        match record {
            Record::Project(project) if idle => self.projects.push(project),
            Record::Authorities(entries) if idle && !entries.is_empty() => {
                for entry in entries {
                    let key = entry_key(&entry);
                    match self
                        .entries
                        .binary_search_by(|current| entry_key(current).cmp(&key))
                    {
                        Ok(_) => return Err(CapabilityStateError::DuplicateAuthority),
                        Err(index) => self.entries.insert(index, entry),
                    }
                }
                // The full namespace and SID checks run before replay returns.
            }
            Record::PipeRestored { name, original } => {
                self.resolve_named_pipe_acl(&name, &original)?
            }
            Record::Intent {
                path,
                identity,
                change,
            } if idle => {
                if let Some(change) = change {
                    *last = Some(*change);
                }
                let pair = last
                    .as_ref()
                    .ok_or(CapabilityStateError::InvalidAclMutation)?;
                let prior = self
                    .acl_objects
                    .paths
                    .get(&NativePathKey::new(&path))
                    .cloned();
                let pending = PendingAclMutation::build(
                    path,
                    identity,
                    pair.before.clone(),
                    pair.after.clone(),
                    prior,
                    pair.parent.clone(),
                )?;
                if pending.next.is_none() {
                    return Err(CapabilityStateError::InvalidAclMutation);
                }
                pending.validate(&self.acl_objects)?;
                self.pending_acl_mutation = Some(pending);
            }
            Record::RevokeCopiedReads(change) if idle => {
                let prior = self
                    .acl_objects
                    .paths
                    .get(&NativePathKey::new(&change.path))
                    .ok_or(CapabilityStateError::InvalidAclMutation)?;
                change.after.validate()?;
                if prior.path != change.path
                    || prior.identity != change.deleted
                    || prior.restore_parent.is_some()
                    || prior.current != change.before
                    || !change.before.protected
                    || !change.after.protected
                    || change.after.bytes.len() >= change.before.bytes.len()
                    || change.deleted.volume_serial_number
                        != change.replacement.volume_serial_number
                    || self
                        .acl_objects
                        .identities
                        .contains_key(&change.replacement)
                {
                    return Err(CapabilityStateError::InvalidAclMutation);
                }
                *revoking = Some(change.path);
            }
            Record::Restore { path, identity } if idle => {
                let prior = self
                    .acl_objects
                    .paths
                    .get(&NativePathKey::new(&path))
                    .ok_or(CapabilityStateError::InvalidAclMutation)?;
                let pending = PendingAclMutation::build(
                    path,
                    identity,
                    prior.current.clone(),
                    prior.original.clone(),
                    Some(prior.clone()),
                    None,
                )?;
                pending.validate(&self.acl_objects)?;
                self.pending_acl_mutation = Some(pending);
            }
            Record::Create(pending) if idle => {
                pending.validate(&self.materialized_objects)?;
                self.pending_materialization = Some(*pending);
            }
            Record::Created(result) if self.pending_materialization.is_some() => {
                if let Some((directory, marker)) = result {
                    self.commit_created_directory(directory, marker)?;
                } else {
                    self.pending_materialization = None;
                }
            }
            Record::Remove(path) if idle => {
                let object = self
                    .materialized_object(&path)
                    .ok_or(CapabilityStateError::InvalidMaterializationRemoval)?
                    .clone();
                self.pending_materialization_removal = Some(PendingMaterializationRemoval {
                    object,
                    phase: MaterializationRemovalPhase::MarkerDeleteArmed,
                });
            }
            Record::MarkerRemoved(identity) => {
                self.advance_removal(&identity, MaterializationRemovalPhase::MarkerDeleteArmed)?
            }
            Record::DirectoryRemoved(identity) => {
                self.advance_removal(&identity, MaterializationRemovalPhase::DirectoryDeleteArmed)?
            }
            Record::Release(pending) if idle => {
                pending.validate(&self.acl_objects)?;
                self.pending_inherited_acl_release = Some(*pending);
            }
            Record::Resolved { applied } if acl_pending => {
                if let Some(pending) = self.pending_acl_mutation.take() {
                    if applied {
                        self.acl_objects.replace(&pending.path, pending.next)?;
                    }
                } else if let Some(pending) = self.pending_inherited_acl_release.take()
                    && applied
                {
                    self.acl_objects.replace(&pending.object.path, None)?;
                }
            }
            _ => return Err(CapabilityStateError::InvalidAclMutation),
        }
        Ok(())
    }
}

fn hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut tag = String::with_capacity(64);
    for byte in digest {
        let _ = write!(tag, "{byte:02x}");
    }
    tag
}

// Keep a verified completion and the next intent independently replayable.
#[allow(dead_code)] // Elevated setup only reads the log.
pub(crate) fn encode_log(
    bytes: &mut Vec<u8>,
    previous: &[u8; 32],
    commit_verified: bool,
    record: Option<&Record>,
) -> Result<[u8; 32], CapabilityStateError> {
    bytes.clear();
    let mut next = *previous;
    let commit = Record::Resolved { applied: true };
    for entry in commit_verified.then_some(&commit).into_iter().chain(record) {
        let start = bytes.len();
        bytes.resize(start + 40, 0);
        postcard::to_io(entry, &mut *bytes)
            .map_err(|_| CapabilityStateError::InvalidAclMutation)?;
        let payload = &bytes[start + 40..];
        let len = payload.len() as u64;
        next = chained(&next, payload);
        bytes[start..start + 8].copy_from_slice(&len.to_le_bytes());
        bytes[start + 8..start + 40].copy_from_slice(&next);
    }
    if bytes.is_empty() {
        return Err(CapabilityStateError::InvalidAclMutation);
    }
    Ok(next)
}

// Only migration fixtures still produce version one JSON frames.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn encode_batch(
    bytes: &mut Vec<u8>,
    previous: &[u8; 32],
    commit_verified: bool,
    record: Option<&Record>,
) -> Result<[u8; 32], CapabilityStateError> {
    bytes.clear();
    let mut next = *previous;
    let commit = Record::Resolved { applied: true };
    for entry in commit_verified.then_some(&commit).into_iter().chain(record) {
        let start = bytes.len();
        bytes.resize(start + 65, 0);
        serde_json::to_writer(&mut *bytes, entry)
            .map_err(|source| CapabilityStateError::Encode { source })?;
        next = chained(&next, &bytes[start + 65..]);
        bytes[start + 1..start + 65].copy_from_slice(hex(&next).as_bytes());
    }
    if bytes.is_empty() {
        return Err(CapabilityStateError::InvalidAclMutation);
    }
    Ok(next)
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn frame(
    previous: &[u8; 32],
    record: &Record,
) -> Result<(Vec<u8>, [u8; 32]), CapabilityStateError> {
    let mut bytes = Vec::new();
    let next = encode_batch(&mut bytes, previous, false, Some(record))?;
    Ok((bytes, next))
}
