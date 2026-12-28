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
    CapabilityState, ManagedAclObject, ManagedAcls, PersistedDacl, PersistedFileIdentity,
    database::{self, DatabaseError, Descriptors},
    managed_acl_key,
    storage::ProtectedDatabase,
};

static CACHE: Mutex<VecDeque<Cached>> = Mutex::new(VecDeque::new());

const CACHE_LIMIT: usize = 192 * 1024 * 1024;

const MAX_IDLE: Duration = Duration::from_secs(60);

struct Cached {
    owner: Weak<CacheKey>,
    last: Instant,
    bytes: usize,
    snapshot: LaunchSnapshot,
}

pub(crate) struct LaunchSnapshot {
    file: (u32, u32, u32),
    digest: [u8; 32],
    header: CapabilityState,
    index: AclIndex,
}

/// Only sessions pin a cache key. The last session closes its slot.
#[derive(Default)]
pub(crate) struct SessionCache(Mutex<Weak<CacheKey>>);

/// Objects are ordered by the database's serialized volume and file ID.
/// Only touched rows acquire an owned path and descriptor pair.
#[derive(Default)]
pub(crate) struct AclIndex {
    rows: Vec<IndexedObject>,
    promoted: usize,
    decoded: AtomicUsize,
    paths: String,
    descriptors: Vec<Descriptors>,
    by_path: Vec<(u64, usize)>,
    salt: RandomState,
    image: Option<DatabaseImage>,
    pub(super) maintenance: Option<database::Maintenance>,
    proof: Option<((u32, u32, u32), [u8; 32])>,
}

pub(crate) struct CacheKey;

enum DatabaseImage {
    Bytes(Vec<u8>),
    Digest([u8; 32]),
}

struct IndexedObject {
    promoted: bool,
    identity: PersistedFileIdentity,
    descriptor: usize,
    path: Range<usize>,
    value: OnceLock<Box<ManagedAclObject>>,
}

type Result<T> = std::result::Result<T, DatabaseError>;

impl LaunchSnapshot {
    pub(crate) fn read(db: &ProtectedDatabase) -> Result<Option<Self>> {
        Self::load(db, false)
    }

    pub(super) fn load(db: &ProtectedDatabase, session: bool) -> Result<Option<Self>> {
        let mut connection = db.connect()?;
        let tx = connection.transaction()?;
        let mut proof = Sha256::new();
        let (image, count) = database::read_header(&tx, Some(&mut proof))?;
        let header = image.state;
        let maintenance = image.maintenance;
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
        let image = session.then(|| DatabaseImage::capture(db)).flatten();
        let mut index = AclIndex {
            maintenance,
            ..AclIndex::default()
        };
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
                    promoted: false,
                    identity,
                    descriptor,
                    path: start..index.paths.len(),
                    value: OnceLock::new(),
                });
                Ok(())
            },
        )?;
        index.image = image.filter(|image| image.matches(db));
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
        mut self,
        db: &ProtectedDatabase,
        session: bool,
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
        // Never reuse usage timestamps from a prior launch. The maintenance
        // row is checked by read_header independently of the ACL digest.
        self.index.maintenance = image.maintenance;
        // Only a session can recycle this index. Bind a byte-for-byte image
        // to a successful logical recheck, including the header and all rows.
        if session
            && self
                .index
                .image
                .as_ref()
                .is_some_and(|image| image.matches(db))
        {
            return Ok(Some(self.into_parts()));
        }
        let image = session.then(|| DatabaseImage::capture(db)).flatten();
        database::scan_rows(&tx, Some(&mut proof), |_| Ok(()))?;
        if <[u8; 32]>::from(proof.finalize()) != self.digest {
            return Ok(None);
        }
        self.index.image = image.filter(|image| image.matches(db));
        Ok(Some(self.into_parts()))
    }

    pub(crate) fn into_parts(mut self) -> (CapabilityState, AclIndex) {
        self.index.proof = Some((self.file, self.digest));
        (self.header, self.index)
    }

    pub(crate) fn recycle(header: CapabilityState, mut index: AclIndex) -> Option<Self> {
        let (file, digest) = index.proof.take()?;
        index.maintenance = None;
        Some(Self {
            file,
            digest,
            header,
            index,
        })
    }

    // Only owned, inactive snapshots can shed their lazy values. Do this
    // outside the cache mutex and after releasing the cross-process lock.
    fn fit(&mut self, limit: usize) -> Option<usize> {
        let mut bytes = self.retained_bytes()?;
        if bytes > limit
            && let Some(DatabaseImage::Bytes(buffer)) = &self.index.image
        {
            let digest = Sha256::digest(buffer).into();
            self.index.image = Some(DatabaseImage::Digest(digest));
            bytes = self.retained_bytes()?;
        }
        if bytes > limit {
            let decoded = *self.index.decoded.get_mut();
            if decoded == 0 || bytes.checked_sub(decoded)? > limit {
                return None;
            }
            for row in &mut self.index.rows {
                row.value.take();
            }
            *self.index.decoded.get_mut() = 0;
            bytes = self.retained_bytes()?;
        }
        (bytes <= limit).then_some(bytes)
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
        if let Some(DatabaseImage::Bytes(buffer)) = &index.image {
            bytes = bytes.checked_add(buffer.capacity())?;
        }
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

impl AclIndex {
    pub(super) fn verification(&self) -> Option<((u32, u32, u32), [u8; 32])> {
        self.proof
    }

    fn decoded_bytes(value: &ManagedAclObject) -> usize {
        size_of::<ManagedAclObject>() + value.path.capacity() + 32
    }

    fn object(&self, pos: usize) -> &ManagedAclObject {
        let row = &self.rows[pos];
        row.value.get_or_init(|| {
            let value = Box::new(row.decode(&self.paths, &self.descriptors));
            self.decoded
                .fetch_add(Self::decoded_bytes(&value), Ordering::Relaxed);
            value
        })
    }

    fn position(&self, id: &PersistedFileIdentity) -> Option<usize> {
        self.rows
            .binary_search_by_key(&id.key(), |row| row.identity.key())
            .ok()
            .filter(|&pos| !self.rows[pos].promoted)
    }

    // Uniqueness was checked for both identities and native paths at load.
    // Keep the common exact match allocation-free. The caller still checks
    // live ACEs and uses normal native path and alias checks for any miss.
    pub(super) fn matches_current(
        &self,
        path: &Path,
        id: &PersistedFileIdentity,
        current: &PersistedDacl,
    ) -> bool {
        self.position(id).is_some_and(|pos| {
            let row = &self.rows[pos];
            Path::new(&self.paths[row.path.clone()]).as_os_str() == path.as_os_str()
                && &self.descriptors[row.descriptor].1 == current
        })
    }

    pub(crate) fn identity(&self, id: &PersistedFileIdentity) -> Option<&ManagedAclObject> {
        self.position(id).map(|pos| self.object(pos))
    }

    pub(crate) fn find(&self, key: &NativePathKey) -> Option<&ManagedAclObject> {
        let hash = self.salt.hash_one(key);
        let pos = self
            .by_path
            .binary_search_by_key(&hash, |&(candidate, _)| candidate)
            .ok()?;
        let pos = self.by_path[pos].1;
        if self.rows[pos].promoted {
            return None;
        }
        let object = self.object(pos);
        (&managed_acl_key(object) == key).then_some(object)
    }

    pub(super) fn records(
        &self,
    ) -> impl Iterator<Item = (&PersistedFileIdentity, &Path, usize, &Descriptors)> {
        self.rows.iter().filter(|row| !row.promoted).map(|row| {
            (
                &row.identity,
                Path::new(&self.paths[row.path.clone()]),
                row.descriptor,
                &self.descriptors[row.descriptor],
            )
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len() - self.promoted
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.len() == self.promoted
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &ManagedAclObject> {
        (0..self.rows.len())
            .filter(|&pos| !self.rows[pos].promoted)
            .map(|pos| self.object(pos))
    }

    // Transfer a row only if both keys agree. A stale path or alias must
    // fail before the intent or any native write, just like a full load.
    pub(super) fn promote(
        &mut self,
        full: &mut ManagedAcls,
        path: &Path,
        id: &PersistedFileIdentity,
    ) -> Result<()> {
        let key = NativePathKey::new(path);
        if let Some(pos) = self.position(id) {
            // Reuse the decoded allocation if a previous lookup needed it.
            // The compact bytes stay authoritative until both keys agree.
            let row = &mut self.rows[pos];
            let object = if let Some(value) = row.value.take() {
                *self.decoded.get_mut() -= Self::decoded_bytes(&value);
                *value
            } else {
                row.decode(&self.paths, &self.descriptors)
            };
            if managed_acl_key(&object) != key {
                return Err(super::state::CapabilityStateError::DuplicateAclObject.into());
            }
            full.insert_decoded(Arc::new(key), object)?;
            row.promoted = true;
            self.promoted += 1;
        } else if self.find(&key).is_some() {
            return Err(super::state::CapabilityStateError::DuplicateAclObject.into());
        }
        Ok(())
    }

    pub(super) fn checkpoint(
        &self,
        db: &ProtectedDatabase,
        state: &mut CapabilityState,
    ) -> Result<[u8; 32]> {
        let mut rows = self.rows.iter().filter(|row| !row.promoted).map(|row| {
            (
                &row.identity,
                Path::new(&self.paths[row.path.clone()]),
                &self.descriptors[row.descriptor],
            )
        });
        db.checkpoint_overlay(
            state,
            None,
            Some(database::UntouchedRows {
                count: (self.rows.len() - self.promoted) as u64,
                rows: &mut rows,
            }),
        )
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

    pub(crate) fn put(self: &Arc<Self>, mut snapshot: LaunchSnapshot) {
        let limit = available_budget();
        let bytes = snapshot.fit(limit);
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

impl DatabaseImage {
    fn capture(db: &ProtectedDatabase) -> Option<Self> {
        // Bound the temporary copy too. Large or fragmented journals keep
        // only a digest. Never load a workspace file into this cache.
        let limit = (available_budget() / 8).min(16 * 1024 * 1024);
        let mut bytes = Vec::new();
        let mut digest = Sha256::new();
        let len = db.image_len()?;
        let copying = len <= limit && bytes.try_reserve_exact(len).is_ok();
        db.visit_image(|chunk| {
            if copying {
                if chunk.len() > len - bytes.len() {
                    return false;
                }
                bytes.extend_from_slice(chunk);
            } else {
                digest.update(chunk);
            }
            true
        })?;
        Some(if copying {
            Self::Bytes(bytes)
        } else {
            Self::Digest(digest.finalize().into())
        })
    }

    fn matches(&self, db: &ProtectedDatabase) -> bool {
        match self {
            Self::Bytes(bytes) => {
                let mut rest = bytes.as_slice();
                let read = db.visit_image(|chunk| {
                    let Some(tail) = rest.strip_prefix(chunk) else {
                        return false;
                    };
                    rest = tail;
                    true
                });
                read.is_some() && rest.is_empty()
            }
            Self::Digest(expected) => {
                let mut digest = Sha256::new();
                let read = db.visit_image(|chunk| {
                    digest.update(chunk);
                    true
                });
                read.is_some() && <[u8; 32]>::from(digest.finalize()) == *expected
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tight_budget_discards_copies_before_the_checked_index() {
        let id = PersistedFileIdentity::new(17, [9; 16]);
        let empty = PersistedDacl::new(vec![2, 0, 8, 0, 0, 0, 0, 0], false).unwrap();
        let mut snapshot = LaunchSnapshot {
            file: (1,2,3),
            digest: [0;32],
            header: CapabilityState::decode(br#"{"version":1,"namespace_sid":"S-1-5-21-1-2-3-4","entries":[],"acl_objects":[],"materialized_objects":[]}"#).unwrap(),
            index: AclIndex::default(),
        };
        let index = &mut snapshot.index;
        index.paths.push_str(r"C:\data");
        index.descriptors.push((empty.clone(), empty, None));
        index.rows.push(IndexedObject {
            promoted: false,
            identity: id.clone(),
            descriptor: 0,
            path: 0..index.paths.len(),
            value: OnceLock::new(),
        });
        let limit = snapshot.retained_bytes().unwrap();
        let exact = Path::new(r"C:\data");
        let current = snapshot.index.descriptors[0].1.clone();
        assert!(snapshot.index.matches_current(exact, &id, &current));
        assert!(
            !snapshot
                .index
                .matches_current(Path::new(r"C:\DATA"), &id, &current)
        );
        assert!(!snapshot.index.matches_current(
            exact,
            &PersistedFileIdentity::new(17, [8; 16]),
            &current
        ));
        let mut changed = current;
        changed.protected = !changed.protected;
        assert!(!snapshot.index.matches_current(exact, &id, &changed));
        assert!(snapshot.index.rows[0].value.get().is_none());
        let checked = snapshot.index.identity(&id).unwrap().clone();
        let image = vec![13; 4096];
        let hash: [u8; 32] = Sha256::digest(&image).into();
        snapshot.index.image = Some(DatabaseImage::Bytes(image));
        assert_eq!(snapshot.fit(limit), Some(limit));
        assert!(matches!(snapshot.index.image, Some(DatabaseImage::Digest(value)) if value==hash));
        assert!(snapshot.index.rows[0].value.get().is_none());
        assert_eq!(snapshot.index.identity(&id), Some(&checked));
        assert_eq!(snapshot.fit(limit - 1), None);

        let mut full = ManagedAcls::default();
        let index = &mut snapshot.index;
        // A rejected alias cannot consume the record. A successful handoff
        // must not retain a second decoded path in the compact index.
        assert!(
            index
                .promote(&mut full, Path::new(r"C:\other"), &id)
                .is_err()
        );
        assert!(full.is_empty());
        assert_eq!(index.identity(&id), Some(&checked));
        index.promote(&mut full, exact, &id).unwrap();
        assert_eq!(full.paths.values().next(), Some(&checked));
        assert!(index.is_empty());
        assert!(index.rows[0].value.get().is_none());
        assert_eq!(index.decoded.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn idle_cache_is_bounded_by_both_physical_and_free_memory() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(cache_budget(4096 * MIB, 0), 0);
        assert_eq!(cache_budget(1024 * MIB, 1024 * MIB), 64 * MIB as usize);
        assert_eq!(cache_budget(4096 * MIB, 256 * MIB), 32 * MIB as usize);
        assert_eq!(cache_budget(u64::MAX, u64::MAX), CACHE_LIMIT);
    }
}
