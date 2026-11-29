// SPDX-License-Identifier: Apache-2.0

//! Inspect native directory permissions using an open handle.

use std::{fs::File, io, path::Path};
use thiserror::Error;

#[cfg(target_os = "macos")]
mod darwin_acl;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as native;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

/// Access an embedding requires for a host-owned directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerDirectoryPolicy {
    /// Other accounts may read or traverse the directory. They must not modify it.
    ExclusiveWrite,
    /// Other accounts must have no directory access.
    ExclusiveAccess,
}

/// Failure to verify a host-owned directory.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OwnerDirectoryError {
    /// Opening by path requires an absolute native path.
    #[error("an absolute directory path is required")]
    RelativePath,
    /// A path passed to the native opener contains a parent traversal.
    #[error("directory path contains parent traversal")]
    ParentTraversal,
    /// The open handle refers to a file or another kind of object.
    #[error("the handle does not refer to a directory")]
    NotDirectory,
    /// A Windows handle refers to a reparse point.
    #[error("the directory handle refers to a reparse point")]
    ReparsePoint,
    /// The directory belongs to another account.
    #[error("the directory owner differs from the effective user")]
    OwnerMismatch,
    /// Permissions allow another principal more access than the policy permits.
    #[error("directory permissions exceed the owner policy")]
    ExcessAccess,
    /// The platform cannot verify this permission representation.
    #[error("the directory permission model is unsupported")]
    Unsupported,
    /// Opening the directory or inspecting its native security metadata failed.
    #[error("cannot inspect directory: {0}")]
    Io(#[from] io::Error),
}

/// Opens an absolute native path, verifies its directory policy, and returns the same handle.
///
/// The caller selects a trusted parent path. The final component is opened without
/// following a link. Keep the returned handle for subsequent handle-relative operations.
/// A successful check describes the directory at inspection time.
pub fn open_owner_directory(
    path: &Path,
    policy: OwnerDirectoryPolicy,
) -> Result<File, OwnerDirectoryError> {
    if !path.is_absolute() {
        return Err(OwnerDirectoryError::RelativePath);
    }
    if cageforge_path::contains_parent_traversal(path) {
        return Err(OwnerDirectoryError::ParentTraversal);
    }
    // A trailing slash or '/.' can cause POSIX lookup to follow a final symlink
    // before O_NOFOLLOW applies. Rebuild the path from its components first.
    let path: std::path::PathBuf = path.components().collect();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let file = native::open(&path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotADirectory {
                OwnerDirectoryError::NotDirectory
            } else {
                OwnerDirectoryError::Io(err)
            }
        })?;
        verify_owner_directory(&file, policy)?;
        Ok(file)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(OwnerDirectoryError::Unsupported)
}

/// Verifies ownership and access rules on the object identified by the open handle.
///
/// This check neither changes permissions nor inspects ancestors or children. The
/// Windows policy trusts LocalSystem and built-in Administrators. Other unsupported
/// access grants fail closed. Use this operation before trusting directory contents.
pub fn verify_owner_directory(
    file: &File,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(OwnerDirectoryError::NotDirectory);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        native::verify(file, &metadata, policy)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(OwnerDirectoryError::Unsupported)
}
