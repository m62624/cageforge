// SPDX-License-Identifier: Apache-2.0

//! Inspect native directory permissions using an open handle.

#[cfg(target_os = "macos")]
mod darwin_acl;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;

use crate::OwnerDirectoryError;
use std::{fs::File, io, path::Path};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as native;
#[cfg(windows)]
use windows as native;
#[cfg(windows)]
pub use windows::{create_owner_directory, create_owner_file};

// Only immutable package inspection can accept a system installer as owner.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ownership {
    CurrentUser,
    InstalledPackage,
}

/// Access an embedding requires for a host-owned directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerDirectoryPolicy {
    /// Other accounts may read or traverse the directory. They must not modify it.
    ExclusiveWrite,
    /// Other accounts must have no directory access.
    ExclusiveAccess,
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
    open_directory(path, policy, Ownership::CurrentUser)
}

/// Inspect an installed package for read-only, independently authenticated copies.
/// Unix group write is allowed. Never execute files directly from this directory.
#[doc(hidden)]
pub fn open_package_directory(path: &Path) -> Result<File, OwnerDirectoryError> {
    open_directory(
        path,
        OwnerDirectoryPolicy::ExclusiveWrite,
        Ownership::InstalledPackage,
    )
}

fn open_directory(
    path: &Path,
    policy: OwnerDirectoryPolicy,
    ownership: Ownership,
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
        verify_directory(&file, policy, ownership)?;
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
    verify_directory(file, policy, Ownership::CurrentUser)
}

fn verify_directory(
    file: &File,
    policy: OwnerDirectoryPolicy,
    ownership: Ownership,
) -> Result<(), OwnerDirectoryError> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(OwnerDirectoryError::NotDirectory);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        native::verify(file, &metadata, policy, ownership)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(OwnerDirectoryError::Unsupported)
}

/// Verify ownership and access on a regular file by its open handle.
pub fn verify_owner_file(
    file: &File,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    verify_file(file, policy, Ownership::CurrentUser)
}

/// Inspect a regular package file before authenticating a private copy.
/// The handle alone does not authorize execution.
#[doc(hidden)]
pub fn verify_package_file(file: &File) -> Result<(), OwnerDirectoryError> {
    verify_file(
        file,
        OwnerDirectoryPolicy::ExclusiveWrite,
        Ownership::InstalledPackage,
    )
}

fn verify_file(
    file: &File,
    policy: OwnerDirectoryPolicy,
    ownership: Ownership,
) -> Result<(), OwnerDirectoryError> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(OwnerDirectoryError::Unsupported);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        native::verify(file, &metadata, policy, ownership)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(OwnerDirectoryError::Unsupported)
}
