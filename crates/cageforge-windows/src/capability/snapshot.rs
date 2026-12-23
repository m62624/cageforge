// SPDX-License-Identifier: Apache-2.0

//! Validated, single-owner backend snapshot. No file handle or lock survives the handoff.
//! A changed installation must go through normal recovery before any use.

use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use cageforge_path::NativePathKey;
use sha2::{Digest, Sha256};

use super::state::{
    CapabilityState, ManagedAclObject, ManagedAcls, PersistedFileIdentity,
    database::{self, DatabaseError, Descriptors},
    managed_acl_key,
    storage::ProtectedDatabase,
};

/// Only sessions pin a cache key. The last session closes its slot.
#[derive(Default)]
pub(crate) struct SessionCache(Mutex<Weak<CacheKey>>);
pub(crate) struct CacheKey;

struct Cached {
    owner: Weak<CacheKey>,
    last: Instant,
    bytes: usize,
    snapshot: LaunchSnapshot,
}

static CACHE: Mutex<VecDeque<Cached>> = Mutex::new(VecDeque::new());
const CACHE_LIMIT: usize = 192 * 1024 * 1024;
const MAX_IDLE: Duration = Duration::from_secs(60);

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
    decoded: AtomicUsize,
    paths: String,
    descriptors: Vec<Descriptors>,
    by_path: Vec<(u64, usize)>,
    salt: RandomState,
    proof: Option<((u32, u32, u32), [u8; 32])>,
}

struct IndexedObject {
    identity: PersistedFileIdentity,
    descriptor: usize,
    path: Range<usize>,
    value: OnceLock<Box<ManagedAclObject>>,
}

type Result<T> = std::result::Result<T, DatabaseError>;

fn cache_budget(total: u64, available: u64) -> usize {
    (total / 16).min(available / 8).min(CACHE_LIMIT as u64) as usize
}

#[allow(unsafe_code)]
fn available_budget() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: Windows receives a writable structure with its exact byte length.
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return 0;
    }
    cache_budget(memory.ullTotalPhys, memory.ullAvailPhys)
}

impl SessionCache {
    pub(crate) fn enter(&self) -> Arc<CacheKey> {
        let mut key = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pin) = key.upgrade() {
            return pin;
        }
        let pin = Arc::new(CacheKey);
        *key = Arc::downgrade(&pin);
        pin
    }

    pub(crate) fn pin(&self) -> Option<Arc<CacheKey>> {
        self.0.lock().ok()?.upgrade()
    }
}

impl CacheKey {
    pub(crate) fn take(self: &Arc<Self>) -> Option<LaunchSnapshot> {
        let mut entries = CACHE.lock().ok()?;
        let i = entries
            .iter()
            .position(|entry| std::ptr::eq(entry.owner.as_ptr(), self.as_ref()))?;
        let hit = entries.remove(i)?;
        drop(entries);
        (hit.last.elapsed() <= MAX_IDLE).then_some(hit.snapshot)
    }

    pub(crate) fn put(self: &Arc<Self>, snapshot: LaunchSnapshot) {
        let limit = available_budget();
        let bytes = snapshot.retained_bytes().filter(|size| *size <= limit);
        let mut retired = Vec::new();
        let Ok(mut entries) = CACHE.lock() else {
            return;
        };
        if let Some(i) = entries
            .iter()
            .position(|entry| std::ptr::eq(entry.owner.as_ptr(), self.as_ref()))
        {
            retired.extend(entries.remove(i));
        }
        let mut total = entries.iter().map(|e| e.bytes).sum::<usize>() + bytes.unwrap_or(0);
        while total > limit || entries.front().is_some_and(|e| e.last.elapsed() > MAX_IDLE) {
            let Some(entry) = entries.pop_front() else {
                break;
            };
            total -= entry.bytes;
            retired.push(entry);
        }
        let Some(bytes) = bytes else {
            drop(entries);
            return;
        };
        entries.push_back(Cached {
            owner: Arc::downgrade(self),
            last: Instant::now(),
            bytes,
            snapshot,
        });
        drop(entries);
        drop(retired);
    }
}

impl Drop for CacheKey {
    fn drop(&mut self) {
        if let Ok(mut entries) = CACHE.lock()
            && let Some(i) = entries
                .iter()
                .position(|entry| std::ptr::eq(entry.owner.as_ptr(), self))
        {
            let retired = entries.remove(i);
            drop(entries);
            drop(retired);
        }
    }
}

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
        Ok(Some(self.into_parts()))
    }

    pub(crate) fn into_parts(mut self) -> (CapabilityState, AclIndex) {
        self.index.proof = Some((self.file, self.digest));
        (self.header, self.index)
    }

    pub(crate) fn recycle(header: CapabilityState, mut index: AclIndex) -> Option<Self> {
        let (file, digest) = index.proof.take()?;
        Some(Self {
            file,
            digest,
            header,
            index,
        })
    }

    // Charge allocated buffers and only the rows actually decoded. Never
    // retain an unexpectedly large header or descriptor tree.
    fn retained_bytes(&self) -> Option<usize> {
        let index = &self.index;
        let mut bytes = index
            .paths
            .capacity()
            .checked_add(index.decoded.load(Ordering::Relaxed))?
            .checked_add(
                index
                    .rows
                    .capacity()
                    .checked_mul(size_of::<IndexedObject>())?,
            )?
            .checked_add(
                index
                    .by_path
                    .capacity()
                    .checked_mul(size_of::<(u64, usize)>())?,
            )?
            .checked_add(
                index
                    .descriptors
                    .capacity()
                    .checked_mul(size_of::<Descriptors>())?,
            )?;
        for (a, b, parent) in &index.descriptors {
            if parent.is_some() {
                return None;
            }
            bytes = bytes.checked_add(a.bytes.len() + b.bytes.len() + 64)?;
        }
        let meta = postcard::to_allocvec(&self.header).ok()?;
        bytes.checked_add(meta.len().checked_mul(4)?)
    }
}

impl AclIndex {
    fn object(&self, pos: usize) -> &ManagedAclObject {
        let row = &self.rows[pos];
        row.value.get_or_init(|| {
            let value = Box::new(row.decode(&self.paths, &self.descriptors));
            let bytes = size_of::<ManagedAclObject>() + value.path.capacity() + 32;
            self.decoded.fetch_add(bytes, Ordering::Relaxed);
            value
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_cache_is_bounded_by_both_physical_and_free_memory() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(cache_budget(4096 * MIB, 0), 0);
        assert_eq!(cache_budget(1024 * MIB, 1024 * MIB), 64 * MIB as usize);
        assert_eq!(cache_budget(4096 * MIB, 256 * MIB), 32 * MIB as usize);
        assert_eq!(cache_budget(u64::MAX, u64::MAX), CACHE_LIMIT);
    }
}
