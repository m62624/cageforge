// SPDX-License-Identifier: Apache-2.0

//! Compact binary write-ahead records and compatibility with legacy JSON snapshots.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use cageforge_path::NativePathKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    CapabilityState, CapabilityStateError, FilesystemCapability, ManagedAclParent,
    MaterializationRemovalPhase, PendingAclMutation, PendingInheritedAclRelease,
    PendingMaterialization, PendingMaterializationRemoval, PersistedDacl, PersistedFileIdentity,
    entry_key,
};

pub(crate) const LEAF_BATCH_LIMIT: usize = 128;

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
    LeafBatch(Box<LeafBatch>),
    LeafCommit {
        applied: u8,
    },
    LeafVerified {
        applied: u8,
    },
}

/// Ordered intents for new sibling files with the same descriptor change.
/// Neither frame changes the descriptor reference of a single-file intent.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeafBatch {
    pub(crate) members: Vec<(PathBuf, PersistedFileIdentity)>,
    pub(crate) before: PersistedDacl,
    pub(crate) after: PersistedDacl,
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

/// Valid only under the same exclusive state lock as the initial check.
pub(crate) struct ValidatedLeaves(Vec<PendingAclMutation>);

impl ValidatedLeaves {
    pub(crate) fn apply_prefix(
        self,
        state: &mut CapabilityState,
        count: usize,
    ) -> Result<(), CapabilityStateError> {
        if count > self.0.len() {
            return Err(CapabilityStateError::InvalidAclMutation);
        }
        for pending in self.0.into_iter().take(count) {
            state.acl_objects.replace(&pending.path, pending.next)?;
        }
        Ok(())
    }
}

impl LeafBatch {
    // Validate even the untouched suffix before publishing any transition.
    pub(crate) fn validate(
        &self,
        state: &CapabilityState,
    ) -> Result<ValidatedLeaves, CapabilityStateError> {
        if !(2..=LEAF_BATCH_LIMIT).contains(&self.members.len())
            || !self.after.protected
            || self.before == self.after
            || state.pending_acl_mutation.is_some()
            || state.pending_inherited_acl_release.is_some()
            || state.pending_materialization.is_some()
            || state.pending_materialization_removal.is_some()
        {
            return Err(CapabilityStateError::InvalidAclMutation);
        }
        let (first, id) = &self.members[0];
        let parent = first
            .parent()
            .ok_or(CapabilityStateError::InvalidAclMutation)?;
        // All paths below must have this exact parent. None can depend on
        // an existing managed ancestor or on another member of the batch.
        if NativePathKey::new(first)
            .ancestor_in(&state.acl_objects.paths)
            .is_some()
        {
            return Err(CapabilityStateError::InvalidAclMutation);
        }
        let mut paths = HashSet::with_capacity(self.members.len());
        let mut identities = HashSet::with_capacity(self.members.len());
        let mut intents = Vec::with_capacity(self.members.len());
        for (path, identity) in &self.members {
            if path.as_os_str().as_encoded_bytes().contains(&0)
                || path.parent().map(Path::as_os_str) != Some(parent.as_os_str())
                || path.file_name().is_none_or(|name| {
                    name.as_encoded_bytes().contains(&b':')
                        || parent.join(name).as_os_str() != path.as_os_str()
                })
                || identity.volume_serial_number != id.volume_serial_number
                || !paths.insert(NativePathKey::new(path))
                || !identities.insert(identity)
            {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            let pending = PendingAclMutation::build(
                path.clone(),
                identity.clone(),
                self.before.clone(),
                self.after.clone(),
                None,
                None,
            )?;
            pending.validate(&state.acl_objects)?;
            intents.push(pending);
        }
        Ok(ValidatedLeaves(intents))
    }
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

    // Keep the outstanding group pinned through the database checkpoint.
    pub(crate) fn replay_log(
        &mut self,
        seed: [u8; 32],
        bytes: &[u8],
    ) -> Result<Vec<std::fs::File>, CapabilityStateError> {
        let mut remaining = bytes
            .strip_prefix(&seed)
            .ok_or(CapabilityStateError::InvalidAclMutation)?;
        let mut previous = seed;
        let mut last = None;
        let mut revoking = None;
        let mut leaves: Option<(Box<LeafBatch>, usize)> = None;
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
            // An interrupted group may claim only its consecutive readbacks.
            // A matching ACL on the next file cannot establish who wrote it.
            match (leaves.take(), record) {
                (Some((batch, verified)), Record::LeafVerified { applied })
                    if usize::from(applied) == verified + 1 && verified < batch.members.len() =>
                {
                    leaves = Some((batch, verified + 1));
                }
                (Some((batch, verified)), Record::LeafCommit { applied })
                    if usize::from(applied) == verified =>
                {
                    batch.validate(self)?.apply_prefix(self, verified)?;
                }
                (None, Record::LeafBatch(batch)) if revoking.is_none() => {
                    leaves = Some((batch, 0));
                }
                (None, record) => self.apply_record(record, &mut last, &mut revoking)?,
                _ => return Err(CapabilityStateError::InvalidAclMutation),
            }
            remaining = rest;
        }
        self.validate()?;
        // Never consult live objects on a torn chain or an invalid snapshot.
        if let Some((batch, verified)) = leaves {
            let validated = batch.validate(self)?;
            let (observed, pins) = self.recover_leaf_prefix(&batch)?;
            if observed != verified {
                return Err(CapabilityStateError::InvalidAclMutation);
            }
            validated.apply_prefix(self, verified)?;
            self.validate()?;
            return Ok(pins);
        }
        Ok(Vec::new())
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

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [39; 32];

    fn state() -> CapabilityState {
        CapabilityState::decode(
            br#"{"version":1,"namespace_sid":"S-1-5-21-1-2-3-4","entries":[],"acl_objects":[],"materialized_objects":[]}"#,
        )
        .unwrap()
    }

    fn descriptor(protected: bool) -> PersistedDacl {
        PersistedDacl {
            bytes: [2, 0, 8, 0, 0, 0, 0, 0].into(),
            protected,
        }
    }

    fn member(index: u8) -> (PathBuf, PersistedFileIdentity) {
        (
            PathBuf::from(format!(r"C:\work\file{index}")),
            PersistedFileIdentity {
                volume_serial_number: 7,
                file_id: [index; 16],
            },
        )
    }

    fn batch(count: usize) -> LeafBatch {
        LeafBatch {
            members: (0..count)
                .map(|i| member(u8::try_from(i).unwrap()))
                .collect(),
            before: descriptor(false),
            after: descriptor(true),
        }
    }

    fn group() -> Record {
        Record::LeafBatch(Box::new(batch(2)))
    }

    fn single(index: u8, explicit: bool) -> Record {
        let (path, identity) = member(index);
        Record::Intent {
            path,
            identity,
            change: explicit.then(|| {
                Box::new(DescriptorChange {
                    before: descriptor(true),
                    after: descriptor(false),
                    parent: None,
                })
            }),
        }
    }

    fn log(records: &[Record]) -> Vec<u8> {
        let mut bytes = SEED.to_vec();
        let mut tag = SEED;
        let mut frame = Vec::new();
        for record in records {
            tag = encode_log(&mut frame, &tag, false, Some(record)).unwrap();
            bytes.extend_from_slice(&frame);
        }
        bytes
    }

    #[test]
    fn committed_leaves_publish_only_the_verified_prefix_in_both_indexes() {
        for count in [0, 1, LEAF_BATCH_LIMIT] {
            let mut state = state();
            state.acl_objects.changed = Some(Default::default());
            let mut records = vec![Record::LeafBatch(Box::new(batch(LEAF_BATCH_LIMIT)))];
            let applied = u8::try_from(count).unwrap();
            records.extend((1..=applied).map(|applied| Record::LeafVerified { applied }));
            records.push(Record::LeafCommit { applied });
            let bytes = log(&records);
            state.replay_log(SEED, &bytes).unwrap();
            let objects = &state.acl_objects;
            assert_eq!(objects.paths.len(), count);
            assert_eq!(objects.identities.len(), count);
            let changed = objects.changed.as_ref().unwrap();
            assert_eq!(changed.len(), count);
            for (index, (path, id)) in batch(LEAF_BATCH_LIMIT).members.iter().enumerate() {
                assert_eq!(changed.contains(id), index < count);
                assert_eq!(objects.identities.contains_key(id), index < count);
                if index < count {
                    let object = &objects.paths[&NativePathKey::new(path)];
                    assert_eq!(&object.identity, id);
                    assert_eq!(object.original, descriptor(false));
                    assert_eq!(object.current, descriptor(true));
                    assert!(object.restore_parent.is_none());
                }
            }
        }
    }

    #[test]
    fn batches_do_not_change_the_last_explicit_single_file_descriptor() {
        let bytes = log(&[
            single(3, true),
            Record::Resolved { applied: true },
            group(),
            Record::LeafVerified { applied: 1 },
            Record::LeafVerified { applied: 2 },
            Record::LeafCommit { applied: 2 },
            single(4, false),
            Record::Resolved { applied: true },
        ]);
        let mut state = state();
        state.replay_log(SEED, &bytes).unwrap();
        assert_eq!(state.acl_objects.paths.len(), 4);
        let last = &state.acl_objects.paths[&NativePathKey::new(&member(4).0)];
        assert_eq!(last.current, descriptor(false));
    }

    #[test]
    fn invalid_leaf_or_unverified_suffix_rejects_the_whole_group() {
        let reject = |batch: LeafBatch| {
            let mut state = state();
            assert!(batch.validate(&state).is_err());
            let bytes = log(&[
                Record::LeafBatch(Box::new(batch)),
                Record::LeafVerified { applied: 1 },
                Record::LeafCommit { applied: 1 },
            ]);
            assert!(state.replay_log(SEED, &bytes).is_err());
            assert!(state.acl_objects.is_empty());
        };
        for count in [0, 1, LEAF_BATCH_LIMIT + 1] {
            reject(batch(count));
        }
        for path in [
            r"C:\work\FILE0",
            r"C:\WORK\file1",
            r"C:\work\sub\file1",
            r"C:\work\file1:stream",
            r"C:\work\..",
        ] {
            let mut leaves = batch(2);
            leaves.members[1].0 = path.into();
            reject(leaves);
        }
        let mut duplicate = batch(2);
        duplicate.members[1].1 = member(0).1;
        reject(duplicate);
        let mut other_volume = batch(2);
        other_volume.members[1].1.volume_serial_number += 1;
        reject(other_volume);
        let mut same = batch(2);
        same.before = same.after.clone();
        reject(same);
        let mut reversed = batch(2);
        std::mem::swap(&mut reversed.before, &mut reversed.after);
        reject(reversed);
        let mut corrupt = batch(2);
        corrupt.before.bytes = [0; 8].into();
        reject(corrupt);
    }

    #[test]
    fn leaves_require_new_paths_and_identities_without_managed_ancestors() {
        for (path, identity) in [
            member(1),
            (member(1).0, member(3).1),
            (member(3).0, member(1).1),
            (PathBuf::from(r"C:\work"), member(3).1),
        ] {
            let mut state = state();
            let pending = PendingAclMutation::build(
                path,
                identity,
                descriptor(false),
                descriptor(true),
                None,
                None,
            )
            .unwrap();
            state
                .acl_objects
                .replace(&pending.path, pending.next)
                .unwrap();
            assert!(batch(2).validate(&state).is_err());
            assert_eq!(state.acl_objects.paths.len(), 1);
        }
    }

    #[test]
    fn binary_log_rejects_interleaving_missing_or_invalid_leaf_confirmations() {
        let commit = || Record::LeafCommit { applied: 2 };
        let receipt = |applied| Record::LeafVerified { applied };
        for records in [
            vec![commit()],
            vec![receipt(1)],
            vec![group(), commit()],
            vec![group(), receipt(0)],
            vec![group(), receipt(2)],
            vec![group(), receipt(1), receipt(1)],
            vec![group(), receipt(1), commit()],
            vec![group(), receipt(1), receipt(2), receipt(3)],
            vec![group(), receipt(1), Record::LeafCommit { applied: 0 }],
            vec![group(), group()],
            vec![group(), Record::Resolved { applied: true }],
            vec![group(), Record::LeafCommit { applied: 3 }],
            vec![group(), single(2, true)],
            vec![single(2, true), group(), commit()],
            vec![group(), receipt(1), receipt(2), commit(), commit()],
            vec![group(), receipt(1), receipt(2), commit(), single(2, false)],
        ] {
            assert!(state().replay_log(SEED, &log(&records)).is_err());
        }
        let bytes = log(&[group(), receipt(1), receipt(2), commit()]);
        state().replay_log(SEED, &bytes).unwrap();
        for index in [0, 40, bytes.len() - 1] {
            let mut corrupt = bytes.clone();
            corrupt[index] ^= 1;
            assert!(state().replay_log(SEED, &corrupt).is_err());
        }
        assert!(state().replay_log(SEED, &bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn json_migration_never_accepts_batch_records() {
        let mut bytes = state().encode().unwrap();
        let mut tag = digest(&bytes);
        for record in [
            group(),
            Record::LeafVerified { applied: 1 },
            Record::LeafCommit { applied: 2 },
        ] {
            let (entry, next) = frame(&tag, &record).unwrap();
            tag = next;
            bytes.extend(entry);
        }
        assert!(CapabilityState::decode(&bytes).is_err());
    }
}
