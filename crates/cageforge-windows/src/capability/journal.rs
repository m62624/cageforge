// SPDX-License-Identifier: Apache-2.0

//! Temporary suffix of the protected snapshot. Runtime and setup share replay.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    CapabilityState, CapabilityStateError, PendingAclMutation, PendingInheritedAclRelease,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Intent(Box<PendingAclMutation>),
    Release(Box<PendingInheritedAclRelease>),
    Resolved { applied: bool },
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
            state.replay_record(record)?;
        }
        state.validate()?;
        Ok(state)
    }

    fn replay_record(&mut self, record: Record) -> Result<(), CapabilityStateError> {
        if self.pending_materialization.is_some() || self.pending_materialization_removal.is_some()
        {
            return Err(CapabilityStateError::InvalidAclMutation);
        }
        let idle =
            self.pending_acl_mutation.is_none() && self.pending_inherited_acl_release.is_none();
        match record {
            Record::Intent(pending) if idle => {
                pending.validate(&self.acl_objects)?;
                self.pending_acl_mutation = Some(*pending);
            }
            Record::Release(pending) if idle => {
                pending.validate(&self.acl_objects)?;
                self.pending_inherited_acl_release = Some(*pending);
            }
            Record::Resolved { applied } if !idle => {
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

// Only the runtime appends records. Elevated setup shares the decoder.
#[allow(dead_code)]
pub(crate) fn frame(
    previous: &[u8; 32],
    record: &Record,
) -> Result<(Vec<u8>, [u8; 32]), CapabilityStateError> {
    let mut bytes = vec![0; 65];
    serde_json::to_writer(&mut bytes, record)
        .map_err(|source| CapabilityStateError::Encode { source })?;
    let next = chained(previous, &bytes[65..]);
    bytes[1..65].copy_from_slice(hex(&next).as_bytes());
    Ok((bytes, next))
}
