// SPDX-License-Identifier: Apache-2.0

//! Keep bounded, independently verified NTFS read trees within one session.
//! A notification is a one-way invalidation. Never clear it, and never
//! infer an unchanged tree from a quiet journal alone.

use std::collections::VecDeque;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_SECURITY, FILE_STANDARD_INFO, FileStandardInfo, FindCloseChangeNotification,
    FindFirstChangeNotificationW, GetFileInformationByHandleEx, GetVolumeInformationByHandleW,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, USN_REASON_FILE_CREATE,
    USN_REASON_FILE_DELETE, USN_REASON_HARD_LINK_CHANGE, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME, USN_REASON_REPARSE_POINT_CHANGE, USN_REASON_SECURITY_CHANGE,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::{PersistedFileIdentity, ValidatedPath, ntfs, persisted_identity};
use crate::capability::store::DatabaseProof;

const MAX_OBSERVATIONS: usize = 32;
const MAX_RETAINED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct TreeCache(Mutex<VecDeque<Tree>>);

#[derive(Default)]
pub(super) struct Watch {
    trees: Vec<Tree>,
    invalid: AtomicBool,
}

struct Tree {
    key: Key,
    event: Notification,
    volume: File,
    cursor: Cursor,
    directories: Vec<u64>,
    sorted: bool,
    last: Instant,
    eligible: AtomicBool,
}

#[derive(PartialEq)]
struct Key {
    root: PathBuf,
    identity: PersistedFileIdentity,
    package: String,
    database: DatabaseProof,
}

struct Cursor {
    id: u64,
    next: i64,
    floor: i64,
}

// This wait handle requires FindCloseChangeNotification, not CloseHandle.
struct Notification(usize);

impl TreeCache {
    fn take(&self, key: &Key) -> Option<Tree> {
        let mut entries = self.0.lock().ok()?;
        let pos = entries.iter().position(|entry| entry.key == *key)?;
        entries.remove(pos)
    }

    pub(super) fn publish(&self, watch: Watch, proof: DatabaseProof) {
        if watch.invalid.load(Ordering::Relaxed) {
            return;
        }
        for mut tree in watch.trees {
            if !tree.sorted {
                tree.directories.sort_unstable();
                if tree.directories.windows(2).any(|ids| ids[0] == ids[1]) {
                    continue;
                }
                tree.sorted = true;
            }
            // Carry a quiet root through our own checked transaction only.
            // An unrelated writer cannot refresh this proof. A changed tree
            // needs a new full observation even if the root ACL is unchanged.
            if !tree.current() {
                continue;
            }
            tree.key.database = proof;
            let mut retired = Vec::new();
            if let Ok(mut entries) = self.0.lock() {
                if let Some(i) = entries.iter().position(|old| old.key.root == tree.key.root) {
                    retired.extend(entries.remove(i));
                }
                entries.push_back(tree);
                while entries.len() > MAX_OBSERVATIONS
                    || entries.iter().map(Tree::bytes).sum::<usize>() > MAX_RETAINED_BYTES
                {
                    retired.extend(entries.pop_front());
                }
            }
            // Close native handles outside the cache lock.
            drop(retired);
        }
    }
}

impl Watch {
    pub(super) fn check(
        &mut self,
        cache: &TreeCache,
        path: &ValidatedPath,
        package: &str,
        database: DatabaseProof,
    ) -> bool {
        let key = Key {
            root: path.final_path().to_owned(),
            identity: persisted_identity(path),
            package: package.to_owned(),
            database,
        };
        if let Some(mut prior) = cache.take(&key)
            && prior.last.elapsed() <= Duration::from_secs(60)
            && prior.current()
        {
            self.trees.push(prior);
            return true;
        }
        if let Some(tree) = Tree::start(key, path) {
            self.trees.push(tree);
        }
        false
    }

    pub(super) fn observed(self) -> Option<Self> {
        (!self.trees.is_empty()).then_some(self)
    }

    pub(super) fn observe(&mut self, path: &ValidatedPath) {
        if !path.is_directory() {
            self.observe_file(path);
        } else if let Some(tree) = self
            .trees
            .iter_mut()
            .find(|tree| cageforge_path::is_within(path.final_path(), &tree.key.root))
        {
            tree.observe_directory(path);
        }
    }

    pub(super) fn observe_file(&self, file: &ValidatedPath) {
        if !self.invalid.load(Ordering::Relaxed) && (file.is_directory() || !single_link(file)) {
            self.invalid.store(true, Ordering::Relaxed);
        }
    }
}

impl Tree {
    fn bytes(&self) -> usize {
        size_of::<Self>()
            + self.key.root.capacity()
            + self.key.package.capacity()
            + self.directories.capacity() * size_of::<u64>()
    }

    fn start(key: Key, path: &ValidatedPath) -> Option<Self> {
        if !path.is_fixed_directory() || !single_link(path) {
            return None;
        }
        let event = Notification::start(path)?;
        let volume = journal_volume(path)?;
        let cursor = Cursor::read(&volume)?;
        let root = u64::try_from(u128::from_le_bytes(key.identity.file_id)).ok()?;
        Some(Self {
            key,
            event,
            volume,
            cursor,
            directories: vec![root],
            sorted: true,
            last: Instant::now(),
            eligible: AtomicBool::new(true),
        })
    }

    fn observe_directory(&mut self, path: &ValidatedPath) {
        const MAX_DIRECTORIES: usize = 65_536;
        if self.directories.len() < MAX_DIRECTORIES
            && path.identity().volume_serial_number() == self.key.identity.volume_serial_number
            && let Ok(id) = u64::try_from(u128::from_le_bytes(*path.identity().file_id()))
            && self.directories.try_reserve(1).is_ok()
            && single_link(path)
        {
            self.directories.push(id);
            self.sorted = false;
        } else {
            self.eligible.store(false, Ordering::Relaxed);
        }
    }

    fn current(&mut self) -> bool {
        if !self.eligible.load(Ordering::Relaxed) || !self.event.quiet() {
            return false;
        }
        if !self.cursor.advance(&self.volume, &self.directories) || !self.event.quiet() {
            return false;
        }
        self.last = Instant::now();
        true
    }
}

impl Cursor {
    fn read(volume: &File) -> Option<Self> {
        // USN_JOURNAL_DATA_V0 is the common prefix of all supported replies.
        let mut buffer = [0; 128];
        let bytes = ntfs::query(volume, FSCTL_QUERY_USN_JOURNAL, &[], &mut buffer)?;
        if bytes.len() < 56 {
            return None;
        }
        let read = |i| i64::from_le_bytes(std::array::from_fn(|k| bytes[i + k]));
        Some(Self {
            id: read(0) as u64,
            next: read(16),
            floor: read(8).max(read(24)),
        })
    }

    fn advance(&mut self, volume: &File, directories: &[u64]) -> bool {
        let Some(end) = Self::read(volume) else {
            return false;
        };
        if end.id != self.id || self.next < end.floor || self.next > end.next {
            return false;
        }
        if self.next == end.next {
            return true;
        }
        let mask = USN_REASON_SECURITY_CHANGE
            | USN_REASON_REPARSE_POINT_CHANGE
            | USN_REASON_HARD_LINK_CHANGE
            | USN_REASON_FILE_CREATE
            | USN_REASON_FILE_DELETE
            | USN_REASON_RENAME_NEW_NAME
            | USN_REASON_RENAME_OLD_NAME;
        // READ_USN_JOURNAL_DATA_V1, version 2 only. Do not request file names,
        // enable a journal, elevate, or hold a raw volume read capability.
        let mut request = [0u8; 48];
        request[8..12].copy_from_slice(&mask.to_le_bytes());
        request[32..40].copy_from_slice(&self.id.to_le_bytes());
        request[40..44].copy_from_slice(&[2, 0, 2, 0]);
        let mut buffer = vec![0; 64 * 1024];
        // A long scan can span several buffers of unrelated activity.
        // Require forward progress and validate the complete interval.
        let mut position = self.next;
        for _ in 0..16 {
            request[..8].copy_from_slice(&position.to_le_bytes());
            let Some(bytes) = ntfs::query(
                volume,
                FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                &request,
                &mut buffer,
            ) else {
                return false;
            };
            let Some((next, events)) = bytes.split_first_chunk::<8>() else {
                return false;
            };
            let next = i64::from_le_bytes(*next);
            if next <= position || !unrelated(events, directories) {
                return false;
            }
            if next >= end.next {
                *self = end;
                return true;
            }
            position = next;
        }
        false
    }
}

#[allow(unsafe_code)]
impl Notification {
    fn start(path: &ValidatedPath) -> Option<Self> {
        let name = path
            .final_path()
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let mask = FILE_NOTIFY_CHANGE_ATTRIBUTES
            | FILE_NOTIFY_CHANGE_SECURITY
            | FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME;
        // SAFETY: a pinned, verified, NUL-terminated local directory path.
        let raw = unsafe { FindFirstChangeNotificationW(name.as_ptr(), 1, mask) };
        (!raw.is_null() && raw != INVALID_HANDLE_VALUE).then(|| Self(raw as usize))
    }

    fn quiet(&self) -> bool {
        // SAFETY: this unique owner keeps the wait handle live until drop.
        unsafe { WaitForSingleObject(self.0 as _, 0) == WAIT_TIMEOUT }
    }
}

#[allow(unsafe_code)]
impl Drop for Notification {
    fn drop(&mut self) {
        // SAFETY: one successful FindFirstChangeNotificationW, one close.
        unsafe {
            FindCloseChangeNotification(self.0 as _);
        }
    }
}

fn unrelated(mut events: &[u8], directories: &[u64]) -> bool {
    while !events.is_empty() {
        let Some((size, _)) = events.split_first_chunk::<4>() else {
            return false;
        };
        let size = u32::from_le_bytes(*size) as usize;
        if size < 60
            || !size.is_multiple_of(8)
            || size > events.len()
            || events[4..8] != [2, 0, 0, 0]
        {
            return false;
        }
        let tracked = |offset: usize| {
            let id = u64::from_le_bytes(std::array::from_fn(|i| events[offset + i]));
            directories.binary_search(&id).is_ok()
        };
        let reason = u32::from_le_bytes(std::array::from_fn(|i| events[40 + i]));
        if tracked(8) || tracked(16) || reason & USN_REASON_HARD_LINK_CHANGE != 0 {
            return false;
        }
        events = &events[size..];
    }
    true
}

#[allow(unsafe_code)]
pub(super) fn single_link(file: &ValidatedPath) -> bool {
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: the ACL verification owns this handle and the output buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.raw_handle(),
            FileStandardInfo,
            (&raw mut info).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    ok != 0 && info.NumberOfLinks == 1 && !info.DeletePending
}

#[allow(unsafe_code)]
fn journal_volume(path: &ValidatedPath) -> Option<File> {
    let mut name = [0u16; 16];
    // SAFETY: the input is a pinned directory. Only request the filesystem name.
    if unsafe {
        GetVolumeInformationByHandleW(
            path.raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } == 0
        || !name.starts_with(&[78, 84, 70, 83, 0])
    {
        return None;
    }
    path.journal_reader()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_to_the_root_its_children_and_link_counts_invalidate() {
        let mut record = [0u8; 64];
        record[..4].copy_from_slice(&64u32.to_le_bytes());
        record[4] = 2;
        record[8..16].copy_from_slice(&7u64.to_le_bytes());
        record[16..24].copy_from_slice(&11u64.to_le_bytes());
        record[40..44].copy_from_slice(&USN_REASON_SECURITY_CHANGE.to_le_bytes());
        assert!(unrelated(&record, &[3, 12]));
        assert!(!unrelated(&record, &[3, 7]));
        assert!(!unrelated(&record, &[3, 11]));
        assert!(!unrelated(&record[..63], &[12]));
        assert!(!unrelated(&[0; 64], &[12]));
        record[4] = 3;
        assert!(!unrelated(&record, &[3, 12]));
        record[4] = 2;
        record[40..44].copy_from_slice(&USN_REASON_HARD_LINK_CHANGE.to_le_bytes());
        assert!(!unrelated(&record, &[3, 12]));
    }

    #[test]
    fn notification_stays_dirty_after_rename_and_restore() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("work").join("subdir");
        std::fs::create_dir_all(&nested).unwrap();
        let file = nested.join("data");
        let moved = nested.join("moved");
        std::fs::write(&file, b"a").unwrap();
        let pinned = ValidatedPath::open_for_acl(root.path()).unwrap();
        let event = Notification::start(&pinned).unwrap();
        assert!(event.quiet());
        std::fs::rename(&file, &moved).unwrap();
        std::fs::rename(&moved, &file).unwrap();
        assert!(!event.quiet());
        assert!(!event.quiet());
        let linked = root.path().join("alias");
        std::fs::hard_link(&file, linked).unwrap();
        let event = Notification::start(&pinned).unwrap();
        let original = std::fs::metadata(&file).unwrap().permissions();
        let mut permissions = original.clone();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).unwrap();
        std::fs::set_permissions(&file, original).unwrap();
        assert!(!event.quiet());
    }
}
