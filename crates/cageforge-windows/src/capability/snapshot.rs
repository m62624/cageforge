// SPDX-License-Identifier: Apache-2.0

//! Single-use backend snapshot. No file handle or lock survives the handoff.
//! A changed installation must go through normal recovery before any use.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use cageforge_path::NativePathKey;
use sha2::{Digest, Sha256};

use super::state::{
    CapabilityState, ManagedAclObject, ManagedAcls, PersistedFileIdentity,
    database::{self, DatabaseError, Descriptors},
    managed_acl_key,
    storage::ProtectedDatabase,
};

pub(crate) struct LaunchSnapshot {
    file: (u32, u32, u32),
    digest: [u8; 32],
    header: CapabilityState,
    index: AclIndex,
}

/// Objects are ordered by the database's serialized volume and file ID.
/// Only touched rows acquire an owned path and descriptor pair.
#[derive(Default)]
pub(crate) struct AclIndex {
    rows: Vec<IndexedObject>,
    paths: String,
    descriptors: Vec<Descriptors>,
    by_path: Vec<(u64, usize)>,
    salt: RandomState,
}

struct IndexedObject {
    identity: PersistedFileIdentity,
    descriptor: usize,
    path: Range<usize>,
    value: OnceLock<Box<ManagedAclObject>>,
}

type Result<T> = std::result::Result<T, DatabaseError>;

impl LaunchSnapshot {
    pub(crate) fn read(db: &ProtectedDatabase) -> Result<Option<Self>> {
        let mut connection = db.connect()?;
        let tx = connection.transaction()?;
        let mut proof = Sha256::new();
        let (image, count) = database::read_header(&tx, Some(&mut proof))?;
        let header = image.state;
        // Pending transitions need both mutable indexes for validation.
        if image.active.is_some()
            || image.migration.is_some()
            || header.pending_acl_mutation.is_some()
            || header.pending_inherited_acl_release.is_some()
            || header.pending_materialization.is_some()
            || header.pending_materialization_removal.is_some()
            || !header.named_pipe_acls.is_empty()
        {
            return Ok(None);
        }
        header.validate_metadata()?;
        let mut index = AclIndex::default();
        // Grow from validated rows only. The header count is untrusted.
        index.descriptors = database::visit_objects(
            &tx,
            count,
            Some(&mut proof),
            |identity, text, descriptor, _| {
                let key = NativePathKey::new(Path::new(text));
                index
                    .by_path
                    .push((index.salt.hash_one(key), index.rows.len()));
                let start = index.paths.len();
                index.paths.push_str(text);
                index.rows.push(IndexedObject {
                    identity,
                    descriptor,
                    path: start..index.paths.len(),
                    value: OnceLock::new(),
                });
                Ok(())
            },
        )?;
        index.by_path.sort_unstable();
        // Equal native paths and accidental hash collisions both require the
        // full loader, which compares keys and rejects duplicate paths.
        if index.by_path.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Ok(None);
        }
        Ok(Some(Self {
            file: db.identity()?,
            digest: proof.finalize().into(),
            header,
            index,
        }))
    }

    pub(crate) fn recheck(
        self,
        db: &ProtectedDatabase,
    ) -> Result<Option<(CapabilityState, AclIndex)>> {
        if db.identity()? != self.file {
            return Ok(None);
        }
        let mut connection = db.connect()?;
        let tx = connection.transaction()?;
        let mut proof = Sha256::new();
        let (image, count) = database::read_header(&tx, Some(&mut proof))?;
        if image.active.is_some()
            || image.migration.is_some()
            || image.state != self.header
            || count != self.index.rows.len() as u64
        {
            return Ok(None);
        }
        database::scan_rows(&tx, Some(&mut proof), |_| Ok(()))?;
        if <[u8; 32]>::from(proof.finalize()) != self.digest {
            return Ok(None);
        }
        Ok(Some((self.header, self.index)))
    }
}

impl AclIndex {
    fn object(&self, pos: usize) -> &ManagedAclObject {
        let row = &self.rows[pos];
        row.value
            .get_or_init(|| Box::new(row.decode(&self.paths, &self.descriptors)))
    }

    pub(crate) fn identity(&self, id: &PersistedFileIdentity) -> Option<&ManagedAclObject> {
        self.rows
            .binary_search_by_key(&id.key(), |row| row.identity.key())
            .ok()
            .map(|pos| self.object(pos))
    }

    pub(crate) fn find(&self, key: &NativePathKey) -> Option<&ManagedAclObject> {
        let hash = self.salt.hash_one(key);
        let pos = self
            .by_path
            .binary_search_by_key(&hash, |&(candidate, _)| candidate)
            .ok()?;
        let object = self.object(self.by_path[pos].1);
        (&managed_acl_key(object) == key).then_some(object)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &ManagedAclObject> {
        (0..self.rows.len()).map(|pos| self.object(pos))
    }

    pub(crate) fn expand(self) -> Result<ManagedAcls> {
        let mut full = ManagedAcls::default();
        full.identities.reserve(self.rows.len());
        for mut row in self.rows {
            let object = match row.value.take() {
                Some(object) => *object,
                None => row.decode(&self.paths, &self.descriptors),
            };
            full.insert_decoded(Arc::new(managed_acl_key(&object)), object)?;
        }
        Ok(full)
    }
}

impl IndexedObject {
    fn decode(&self, paths: &str, descriptors: &[Descriptors]) -> ManagedAclObject {
        let (original, current, restore_parent) = &descriptors[self.descriptor];
        ManagedAclObject {
            identity: self.identity.clone(),
            path: paths[self.path.clone()].into(),
            original: original.clone(),
            current: current.clone(),
            restore_parent: restore_parent.clone(),
        }
    }
}
