// SPDX-License-Identifier: Apache-2.0

//! Linux POSIX access ACLs and effective owner identity on a retained descriptor.
#![cfg(target_os = "linux")]

use cageforge_permissions::{OwnerDirectoryError, OwnerDirectoryPolicy, verify_owner_directory};
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};
use tempfile::tempdir;

#[test]
fn named_user_permissions_are_bounded_by_the_kernel_acl_mask() {
    let root = tempdir().unwrap();
    let file = File::open(root.path()).unwrap();
    // Linux POSIX ACL xattr ABI: version 2, followed by little-endian tag, mask and ID.
    // An entry grants a foreign UID read/write/search. Vary only its effective class mask.
    let foreign_uid = file.metadata().unwrap().uid() ^ 1;
    for (mask, write_ok, private_ok) in [(0, true, true), (5, true, false), (7, false, false)] {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, bits, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 7, foreign_uid),
            (4, 0, u32::MAX),
            (16, mask, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(bits.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        // SAFETY: fsetxattr borrows the open descriptor and the initialized byte slice for this call.
        #[allow(unsafe_code)]
        let result = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        for (policy, ok) in [
            (OwnerDirectoryPolicy::ExclusiveWrite, write_ok),
            (OwnerDirectoryPolicy::ExclusiveAccess, private_ok),
        ] {
            let result = verify_owner_directory(&file, policy);
            if ok {
                result.unwrap()
            } else {
                assert!(matches!(result, Err(OwnerDirectoryError::ExcessAccess)));
            }
        }
    }
}

#[test]
fn rejects_a_directory_owned_by_a_different_uid() {
    let root = tempdir().unwrap();
    let own = File::open(root.path()).unwrap();
    let foreign = if own.metadata().unwrap().uid() == 0 {
        // SAFETY: only this test's directory is changed. GID -1 preserves its existing group.
        #[allow(unsafe_code)]
        let status = unsafe { libc::fchown(own.as_raw_fd(), 1, libc::gid_t::MAX) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        own
    } else {
        File::open("/").unwrap()
    };
    assert!(matches!(
        verify_owner_directory(&foreign, OwnerDirectoryPolicy::ExclusiveWrite),
        Err(OwnerDirectoryError::OwnerMismatch)
    ));
}
