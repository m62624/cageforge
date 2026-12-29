// SPDX-License-Identifier: Apache-2.0

use super::{OwnerDirectoryError, OwnerDirectoryPolicy, Ownership};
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
    ownership: Ownership,
) -> Result<(), OwnerDirectoryError> {
    // SAFETY: geteuid takes no arguments and returns the effective process identity.
    #[allow(unsafe_code)]
    let user = unsafe { libc::geteuid() };
    check_mode(metadata.uid(), metadata.mode(), user, policy, ownership)?;
    #[cfg(target_os = "macos")]
    super::darwin_acl::verify(_file, metadata.uid(), policy)?;
    Ok(())
}

fn check_mode(
    owner: u32,
    mode: u32,
    user: u32,
    policy: OwnerDirectoryPolicy,
    ownership: Ownership,
) -> Result<(), OwnerDirectoryError> {
    if owner != user && !(ownership == Ownership::InstalledPackage && owner == 0) {
        return Err(OwnerDirectoryError::OwnerMismatch);
    }
    let forbidden = match policy {
        OwnerDirectoryPolicy::ExclusiveWrite => 0o022,
        OwnerDirectoryPolicy::ExclusiveAccess => 0o077,
    };
    // On Linux with a POSIX access ACL, the group bits include its effective class mask.
    if mode & forbidden != 0 {
        return Err(OwnerDirectoryError::ExcessAccess);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_install_does_not_grant_cache_ownership_or_group_write() {
        let check = |owner, mode, ownership| {
            check_mode(
                owner,
                mode,
                501,
                OwnerDirectoryPolicy::ExclusiveWrite,
                ownership,
            )
        };
        for owner in [0, 501] {
            check(owner, 0o755, Ownership::InstalledPackage).unwrap();
            for mode in [0o775, 0o757] {
                assert!(matches!(
                    check(owner, mode, Ownership::InstalledPackage),
                    Err(OwnerDirectoryError::ExcessAccess)
                ));
            }
        }
        assert!(matches!(
            check(502, 0o755, Ownership::InstalledPackage),
            Err(OwnerDirectoryError::OwnerMismatch)
        ));
        assert!(matches!(
            check(0, 0o755, Ownership::CurrentUser),
            Err(OwnerDirectoryError::OwnerMismatch)
        ));
    }
}
