// SPDX-License-Identifier: Apache-2.0

use super::{OwnerDirectoryError, OwnerDirectoryPolicy};
use std::{
    fs::{File, Metadata},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) fn open(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

pub(super) fn verify(
    _file: &File,
    metadata: &Metadata,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    // SAFETY: geteuid takes no arguments and returns the effective process identity.
    #[allow(unsafe_code)]
    let owner = unsafe { libc::geteuid() };
    if metadata.uid() != owner {
        return Err(OwnerDirectoryError::OwnerMismatch);
    }
    let forbidden = match policy {
        OwnerDirectoryPolicy::ExclusiveWrite => 0o022,
        OwnerDirectoryPolicy::ExclusiveAccess => 0o077,
    };
    // On Linux with a POSIX access ACL, the group bits include its effective class mask.
    if metadata.mode() & forbidden != 0 {
        return Err(OwnerDirectoryError::ExcessAccess);
    }
    #[cfg(target_os = "macos")]
    super::darwin_acl::verify(_file, owner, policy)?;
    Ok(())
}
