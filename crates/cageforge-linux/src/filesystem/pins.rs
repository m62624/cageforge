// SPDX-License-Identifier: Apache-2.0

//! Mount points prevent in-namespace renames. Separate host pins detect changes
//! to an existing file mask while Bubblewrap constructs the private view.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::Mount;
use crate::error::{FilesystemLoweringError, FilesystemMetadataOperation, LinuxBackendError};

#[derive(Debug, Default)]
pub(super) struct MaskPins(BTreeMap<PathBuf, File>);

impl MaskPins {
    pub(super) fn capture(mounts: &BTreeMap<PathBuf, Mount>) -> Result<Self, LinuxBackendError> {
        let mut pins = Self::default();
        for (path, mount) in mounts {
            if !mount.is_mask() {
                continue;
            }
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                // Missing paths are covered by the synthetic target lifecycle.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(mask_error(path, e)),
            };
            if metadata.is_file() {
                if let Some(parent) = path.parent() {
                    pins.pin(parent, libc::O_DIRECTORY)?;
                }
                pins.pin(path, libc::O_NOFOLLOW)?;
                let pinned = pins.0[path].metadata().map_err(|e| mask_error(path, e))?;
                Self::check(path, &pinned, &metadata)?;
            }
        }
        Ok(pins)
    }

    fn pin(&mut self, path: &Path, flags: i32) -> Result<(), LinuxBackendError> {
        if !self.0.contains_key(path) {
            // O_PATH holds identity without requiring file read access or
            // opening a device. These handles never enter the child's FD map.
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | flags)
                .open(path)
                .map_err(|e| mask_error(path, e))?;
            self.0.insert(path.to_owned(), file);
        }
        Ok(())
    }

    fn check(
        path: &Path,
        pinned: &fs::Metadata,
        current: &fs::Metadata,
    ) -> Result<(), LinuxBackendError> {
        if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
            return Err(mask_error(path, io::Error::from_raw_os_error(libc::ESTALE)));
        }
        Ok(())
    }

    pub(super) fn verify(&self) -> Result<(), LinuxBackendError> {
        for (path, file) in &self.0 {
            let pinned = file.metadata().map_err(|e| mask_error(path, e))?;
            // Compare the resolved directory for stable read-only system
            // aliases. The file name itself must never become a symlink.
            let current = if pinned.is_dir() {
                fs::metadata(path)
            } else {
                fs::symlink_metadata(path)
            }
            .map_err(|e| mask_error(path, e))?;
            Self::check(path, &pinned, &current)?;
        }
        Ok(())
    }
}

fn mask_error(path: &Path, source: io::Error) -> LinuxBackendError {
    LinuxBackendError::FilesystemLoweringFailed {
        path: path.to_owned(),
        source: FilesystemLoweringError::Metadata {
            operation: FilesystemMetadataOperation::Mask,
            source,
        },
    }
}

/// A regular file cannot contain protected children. Keep the exact source
/// for its bind so a replacement directory cannot inherit that exception.
pub(super) fn pin_writable_file(path: &Path) -> Result<Option<File>, LinuxBackendError> {
    let expected = fs::symlink_metadata(path).map_err(|e| mask_error(path, e))?;
    if !expected.is_file() {
        return Ok(None);
    }
    let file = super::open_mount_source(path)?;
    let actual = file.metadata().map_err(|e| mask_error(path, e))?;
    MaskPins::check(path, &actual, &expected)?;
    Ok(Some(file))
}

pub(super) fn anchor_nested_writes(
    mounts: &mut BTreeMap<PathBuf, Mount>,
    roots: &[PathBuf],
) -> Result<(), LinuxBackendError> {
    // Evaluate only the original grants. Intermediate binds must never create
    // new policy roots or reopen a path beneath a read-only or denied mount.
    let mut anchors = BTreeSet::new();
    for root in roots {
        let mut pending = Vec::new();
        for directory in root.ancestors().skip(1) {
            if directory == Path::new("/dev") {
                break;
            }
            match mounts.get(directory) {
                Some(Mount::Write) => {
                    anchors.extend(pending);
                    break;
                }
                Some(_) => pending.clear(),
                None => pending.push(directory),
            }
        }
    }
    for directory in anchors {
        let metadata = fs::symlink_metadata(directory).map_err(|source| {
            LinuxBackendError::FilesystemLoweringFailed {
                path: directory.to_owned(),
                source: FilesystemLoweringError::Metadata {
                    operation: FilesystemMetadataOperation::WritableSymlinkAncestor,
                    source,
                },
            }
        })?;
        if !metadata.is_dir() {
            return Err(LinuxBackendError::FilesystemLoweringFailed {
                path: directory.to_owned(),
                source: FilesystemLoweringError::WritableSymlinkMount {
                    symlink: directory.to_owned(),
                },
            });
        }
        mounts.insert(directory.to_owned(), Mount::Write);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_grant_cannot_turn_into_a_directory_bind() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("output");
        fs::write(&target, b"original").unwrap();
        let source = pin_writable_file(&target).unwrap().unwrap();
        fs::rename(&target, root.path().join("old")).unwrap();
        fs::create_dir(&target).unwrap();
        assert!(pin_writable_file(&target).unwrap().is_none());
        let pinned = source.metadata().unwrap();
        assert!(pinned.is_file());
        let original = fs::metadata(root.path().join("old")).unwrap();
        assert_eq!(
            (pinned.dev(), pinned.ino()),
            (original.dev(), original.ino())
        );
    }

    #[test]
    fn mask_tracks_the_directory_even_when_both_names_refer_to_the_same_file() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("active");
        let replacement = root.path().join("replacement");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&replacement).unwrap();
        let file = parent.join("hidden");
        fs::write(&file, b"data").unwrap();
        fs::hard_link(&file, replacement.join("hidden")).unwrap();
        let pins = MaskPins::capture(&BTreeMap::from([(file, Mount::Deny)])).unwrap();
        fs::write(parent.join("sibling"), b"ok").unwrap();
        pins.verify().unwrap();
        fs::rename(&parent, root.path().join("previous")).unwrap();
        fs::rename(&replacement, &parent).unwrap();
        assert!(
            matches!(pins.verify(), Err(LinuxBackendError::FilesystemLoweringFailed {
            path, source: FilesystemLoweringError::Metadata { operation: FilesystemMetadataOperation::Mask, source },
        }) if path == parent && source.raw_os_error() == Some(libc::ESTALE))
        );
    }

    #[test]
    fn a_replaced_file_invalidates_its_mask_in_the_same_directory() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("masked");
        fs::write(&path, b"original").unwrap();
        let pins = MaskPins::capture(&BTreeMap::from([(path.clone(), Mount::Deny)])).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        assert!(
            matches!(pins.verify(), Err(LinuxBackendError::FilesystemLoweringFailed {
            path: changed, ..
        }) if changed == path)
        );
    }

    #[test]
    fn anchors_stop_at_replaced_trees_and_never_import_host_devices() {
        let root = tempfile::tempdir().unwrap();
        for boundary in [Mount::Deny, Mount::Read, Mount::ReadOnly] {
            let guard = root.path().join("outer/guard");
            let deeper = guard.join("inner/write");
            fs::create_dir_all(&deeper).unwrap();
            let roots = [root.path().to_owned(), deeper.clone()];
            let mut mounts = BTreeMap::from([
                (roots[0].clone(), Mount::Write),
                (guard.clone(), boundary),
                (deeper, Mount::Write),
            ]);
            anchor_nested_writes(&mut mounts, &roots).unwrap();
            assert_eq!(mounts[&root.path().join("outer")], Mount::Write);
            assert_eq!(mounts[&guard], boundary);
            assert!(!mounts.contains_key(&guard.join("inner")));
        }
        let roots = [PathBuf::from("/"), PathBuf::from("/dev/shm/private/child")];
        let mut mounts = BTreeMap::from([
            (roots[0].clone(), Mount::Write),
            (roots[1].clone(), Mount::Write),
        ]);
        anchor_nested_writes(&mut mounts, &roots).unwrap();
        assert_eq!(mounts.len(), 2);
    }
}
