// SPDX-License-Identifier: Apache-2.0

//! Private staging and non-recursive cleanup for one launchd registration.

use std::{
    ffi::{CString, OsStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

use cageforge_permissions::{
    OwnerDirectoryError, OwnerDirectoryPolicy, verify_owner_directory, verify_owner_file,
};

use super::HELPER_NAME;
use crate::error::StorageError;

pub(super) const PLIST_NAME: &str = "helper.plist";
pub(super) const LOG_NAME: &str = "helper.log";

pub(super) struct Directory {
    parent: File,
    root: File,
    path: PathBuf,
    name: CString,
    files: Vec<(CString, File)>,
}

impl Directory {
    pub(super) fn create(managed: bool) -> Result<Self, StorageError> {
        // A managed executable and the plist naming it must share the same
        // trusted parent, independent of the package path and inherited TMPDIR.
        let parent = if managed {
            user_temp_directory()?
        } else {
            std::env::temp_dir()
        };
        let temporary = tempfile::Builder::new()
            .prefix("cageforge-macos-launch-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent)
            .map_err(|source| fail(&parent, source))?;
        let directory = Self::pin(temporary.path())?;
        // All further cleanup is handle-relative and limited to known entries.
        let _ = temporary.keep();
        Ok(directory)
    }

    pub(super) fn capture(path: &Path) -> Result<Self, StorageError> {
        let mut directory = Self::pin(path)?;
        directory.track(PLIST_NAME, None)?;
        directory.track(LOG_NAME, None)?;
        // The helper takes over recovery if the host dies during authentication.
        // An unrelated file bearing the same name is never ours to remove.
        if std::env::current_exe().is_ok_and(|exe| exe == path.join(HELPER_NAME)) {
            directory.track(HELPER_NAME, None)?;
        }
        Ok(directory)
    }

    fn pin(path: &Path) -> Result<Self, StorageError> {
        let error = || StorageError::InvalidPath {
            path: path.to_owned(),
        };
        let parent_path = path
            .parent()
            .filter(|_| path.is_absolute())
            .ok_or_else(error)?;
        let name =
            CString::new(path.file_name().ok_or_else(error)?.as_bytes()).map_err(|_| error())?;
        let parent = open_directory(parent_path)?;
        let root = open_entry(&parent, &name, libc::O_DIRECTORY, path)?;
        verify_owner_directory(&root, OwnerDirectoryPolicy::ExclusiveAccess)
            .map_err(|source| private_error(path, source))?;
        Ok(Self {
            parent,
            root,
            path: path.to_owned(),
            name,
            files: Vec::new(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    fn track(&mut self, name: &str, created: Option<&File>) -> Result<(), StorageError> {
        let path = self.path.join(name);
        let name =
            CString::new(name).map_err(|_| StorageError::InvalidPath { path: path.clone() })?;
        let file = open_entry(&self.root, &name, 0, &path)?;
        let metadata = file.metadata().map_err(|source| fail(&path, source))?;
        #[allow(unsafe_code)]
        let owner = unsafe { libc::geteuid() };
        if !metadata.is_file() || metadata.uid() != owner || metadata.nlink() != 1 {
            return Err(StorageError::Replaced { path });
        }
        if let Some(created) = created {
            let original = created.metadata().map_err(|source| fail(&path, source))?;
            if metadata.dev() != original.dev() || metadata.ino() != original.ino() {
                return Err(StorageError::Replaced { path });
            }
        }
        self.files.push((name, file));
        Ok(())
    }

    pub(super) fn write(&mut self, name: &str, bytes: &[u8]) -> Result<PathBuf, StorageError> {
        let path = self.path.join(name);
        let entry =
            CString::new(name).map_err(|_| StorageError::InvalidPath { path: path.clone() })?;
        let mut writer = open_entry(
            &self.root,
            &entry,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            &path,
        )?;
        self.track(name, Some(&writer))?;
        writer
            .write_all(bytes)
            .map_err(|source| fail(&path, source))?;
        if name == HELPER_NAME {
            writer
                .set_permissions(fs::Permissions::from_mode(0o500))
                .map_err(|source| fail(&path, source))?;
        }
        Ok(path)
    }

    pub(super) fn verify_registration(
        &self,
        image: &[u8],
        plist: &[u8],
    ) -> Result<(), StorageError> {
        self.verify_file(HELPER_NAME, image, 0o500)?;
        self.verify_file(PLIST_NAME, plist, 0o600)?;
        self.verify_file(LOG_NAME, &[], 0o600)?;
        verify_owner_directory(&self.root, OwnerDirectoryPolicy::ExclusiveAccess)
            .map_err(|source| private_error(&self.path, source))?;
        if !same_entry(&self.parent, &self.name, &self.root, &self.path)? {
            return Err(StorageError::Replaced {
                path: self.path.clone(),
            });
        }
        Ok(())
    }

    fn entry(&self, name: &str) -> Option<&(CString, File)> {
        self.files
            .iter()
            .find(|(entry, _)| entry.as_bytes() == name.as_bytes())
    }

    fn verify_file(&self, name: &str, bytes: &[u8], mode: u32) -> Result<(), StorageError> {
        let path = self.path.join(name);
        let replaced = || StorageError::Replaced { path: path.clone() };
        let (name, file) = self.entry(name).ok_or_else(replaced)?;
        let metadata = file.metadata().map_err(|source| fail(&path, source))?;
        verify_owner_file(file, OwnerDirectoryPolicy::ExclusiveAccess)
            .map_err(|source| private_error(&path, source))?;
        if metadata.mode() & 0o7777 != mode
            || metadata.nlink() != 1
            || metadata.len() != bytes.len() as u64
        {
            return Err(replaced());
        }
        // Match the pinned executable and plist to the verified image and
        // exact launch arguments without allocating a second full image.
        let mut buffer = [0; 16 * 1024];
        let mut offset = 0;
        for expected in bytes.chunks(buffer.len()) {
            let actual = &mut buffer[..expected.len()];
            file.read_exact_at(actual, offset)
                .map_err(|source| fail(&path, source))?;
            if actual != expected {
                return Err(replaced());
            }
            offset += expected.len() as u64;
        }
        if !same_entry(&self.root, name, file, &path)? {
            return Err(replaced());
        }
        Ok(())
    }

    pub(super) fn retire_helper(&self) -> Result<(), StorageError> {
        if let Some((name, file)) = self.entry(HELPER_NAME) {
            let path = self.path.join(HELPER_NAME);
            if same_entry(&self.root, name, file, &path)? {
                unlink(&self.root, name, 0, &path)?;
            }
        }
        Ok(())
    }

    pub(super) fn cleanup(&self) -> Result<(), StorageError> {
        // The pinned directory is checked before any removal. Never follow a
        // replacement path, recursively remove unknown contents, or infer
        // ownership from a name prefix alone.
        if !same_entry(&self.parent, &self.name, &self.root, &self.path)? {
            return Ok(());
        }
        for (name, file) in &self.files {
            let path = self.path.join(OsStr::from_bytes(name.as_bytes()));
            if same_entry(&self.root, name, file, &path)? {
                unlink(&self.root, name, 0, &path)?;
            }
        }
        if same_entry(&self.parent, &self.name, &self.root, &self.path)? {
            // AT_REMOVEDIR can remove only an empty directory. An unexpected
            // entry therefore stays intact even when cleanup cannot finish.
            unlink(&self.parent, &self.name, libc::AT_REMOVEDIR, &self.path)?;
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
fn user_temp_directory() -> Result<PathBuf, StorageError> {
    let mut bytes = [0u8; libc::PATH_MAX as usize];
    // SAFETY: confstr writes at most the supplied buffer length including NUL.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if len <= 1 || len > bytes.len() {
        return Err(StorageError::InvalidPath {
            path: "_CS_DARWIN_USER_TEMP_DIR".into(),
        });
    }
    let path = Path::new(OsStr::from_bytes(&bytes[..len - 1]));
    let path = path.canonicalize().map_err(|source| fail(path, source))?;
    let parent = open_directory(&path)?;
    verify_owner_directory(&parent, OwnerDirectoryPolicy::ExclusiveWrite)
        .map_err(|source| private_error(&path, source))?;
    Ok(path)
}

fn open_directory(path: &Path) -> Result<File, StorageError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|source| fail(path, source))
}

#[allow(unsafe_code)]
fn open_entry(
    parent: &File,
    name: &CString,
    flags: libc::c_int,
    path: &Path,
) -> Result<File, StorageError> {
    // SAFETY: the parent and name remain live, and O_CREAT always has a
    // mode argument. The caller uses exclusive creation for each new file.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | flags,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(fail(path, io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn same_entry(
    parent: &File,
    name: &CString,
    file: &File,
    path: &Path,
) -> Result<bool, StorageError> {
    let mut actual = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            actual.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        let source = io::Error::last_os_error();
        return if source.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(fail(path, source))
        };
    }
    let actual = unsafe { actual.assume_init() };
    let expected = file.metadata().map_err(|source| fail(path, source))?;
    if actual.st_dev as u64 != expected.dev() || actual.st_ino != expected.ino() {
        return Err(StorageError::Replaced {
            path: path.to_owned(),
        });
    }
    Ok(true)
}

#[allow(unsafe_code)]
fn unlink(
    parent: &File,
    name: &CString,
    flags: libc::c_int,
    path: &Path,
) -> Result<(), StorageError> {
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    let source = io::Error::last_os_error();
    if source.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(fail(path, source))
    }
}

fn private_error(path: &Path, source: OwnerDirectoryError) -> StorageError {
    match source {
        OwnerDirectoryError::OwnerMismatch | OwnerDirectoryError::ExcessAccess => {
            StorageError::NotPrivate {
                path: path.to_owned(),
            }
        }
        source => fail(path, io::Error::other(source)),
    }
}

fn fail(path: &Path, source: io::Error) -> StorageError {
    StorageError::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn fixture() -> (tempfile::TempDir, Directory) {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private fixture directory");
        for name in [PLIST_NAME, LOG_NAME] {
            fs::write(root.path().join(name), b"owned").expect("owned fixture file");
        }
        let directory = Directory::capture(root.path()).expect("capture owned files");
        (root, directory)
    }

    #[test]
    fn staged_image_is_private_exact_and_removed_before_command_start() {
        let mut directory = Directory::create(true).unwrap();
        let system = Path::new("/usr/bin/true");
        assert_eq!(fs::metadata(system).unwrap().uid(), 0);
        let bytes = fs::read(system).unwrap();
        let path = directory.write(HELPER_NAME, &bytes).unwrap();
        assert_eq!(
            directory.path().parent().unwrap(),
            user_temp_directory().unwrap()
        );
        assert_eq!(directory.root.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o500);
        let plist = directory.write(PLIST_NAME, b"job").unwrap();
        directory.write(LOG_NAME, b"").unwrap();
        directory.verify_registration(&bytes, b"job").unwrap();
        fs::write(&plist, b"bad").unwrap();
        assert!(directory.verify_registration(&bytes, b"job").is_err());
        directory.retire_helper().unwrap();
        assert!(!path.exists());
        directory.cleanup().unwrap();
        assert!(!directory.path().exists());
    }

    #[test]
    fn changed_or_replaced_snapshot_cannot_be_launched_or_mistaken_for_our_file() {
        let (root, mut directory) = fixture();
        let bytes = b"original";
        let path = directory.write(HELPER_NAME, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(directory.verify_file(HELPER_NAME, bytes, 0o500).is_err());
        fs::write(&path, b"modified").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(directory.verify_file(HELPER_NAME, bytes, 0o500).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        directory.verify_file(HELPER_NAME, bytes, 0o500).unwrap();
        fs::rename(&path, root.path().join("saved")).unwrap();
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(directory.verify_file(HELPER_NAME, bytes, 0o500).is_err());
        assert!(directory.retire_helper().is_err());
        assert!(directory.cleanup().is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn staged_image_rejects_additional_links_and_extended_access() {
        let (root, mut directory) = fixture();
        let bytes = b"image";
        let path = directory.write(HELPER_NAME, bytes).unwrap();
        let alias = root.path().join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(directory.verify_file(HELPER_NAME, bytes, 0o500).is_err());
        fs::remove_file(alias).unwrap();
        directory.verify_file(HELPER_NAME, bytes, 0o500).unwrap();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow read"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(matches!(
            directory.verify_file(HELPER_NAME, bytes, 0o500),
            Err(StorageError::NotPrivate { .. })
        ));
    }

    #[test]
    fn owned_files_are_removed_idempotently_without_recursive_cleanup() {
        let (root, directory) = fixture();
        let unknown = root.path().join("unrelated");
        fs::write(&unknown, b"keep").expect("unrelated entry");
        assert!(matches!(directory.cleanup(), Err(StorageError::Io { .. })));
        assert_eq!(fs::read(&unknown).expect("unknown file retained"), b"keep");
        fs::remove_file(unknown).expect("fixture removes its own extra file");
        directory.cleanup().expect("finish empty-directory cleanup");
        directory.cleanup().expect("repeated cleanup");
        assert!(!root.path().exists());
    }

    #[test]
    fn replacement_files_are_not_removed() {
        let (root, directory) = fixture();
        let path = root.path().join(PLIST_NAME);
        fs::rename(&path, root.path().join("old.plist")).expect("preserve original inode");
        fs::write(&path, b"replacement").expect("replacement entry");
        assert!(matches!(
            directory.cleanup(),
            Err(StorageError::Replaced { .. })
        ));
        assert_eq!(
            fs::read(path).expect("replacement retained"),
            b"replacement"
        );
    }
}
