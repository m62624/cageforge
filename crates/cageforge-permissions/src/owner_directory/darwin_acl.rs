// SPDX-License-Identifier: Apache-2.0

//! Darwin extended allow entries can grant access independently of the mode bits.
#![allow(unsafe_code)]
use super::{OwnerDirectoryError, OwnerDirectoryPolicy};
use std::{
    ffi::{c_int, c_void},
    fs::File,
    io,
    os::fd::AsRawFd,
    ptr::{self, NonNull},
};

const FIRST: c_int = 0;
const NEXT: c_int = -1;
const ALLOW: c_int = 1;
const DENY: c_int = 2;
// List directory, search, read attributes, read extended attributes, read ACL, synchronize.
const READ_ONLY: u64 = (1 << 1) | (1 << 3) | (1 << 7) | (1 << 9) | (1 << 11) | (1 << 20);

// sys/acl.h and membership.h in the macOS SDK. All returned allocations use acl_free.
type AclPtr = *mut c_void;

struct Allocation(NonNull<c_void>);

unsafe extern "C" {
    fn acl_get_fd(fd: c_int) -> AclPtr;
    fn acl_get_entry(acl: AclPtr, index: c_int, entry: *mut AclPtr) -> c_int;
    fn acl_get_tag_type(entry: AclPtr, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: AclPtr, mask: *mut u64) -> c_int;
    fn acl_get_qualifier(entry: AclPtr) -> AclPtr;
    fn acl_free(value: AclPtr) -> c_int;
    fn mbr_uid_to_uuid(uid: libc::uid_t, uuid: *mut [u8; 16]) -> c_int;
}

impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: the allocation came from acl_get_fd or acl_get_qualifier.
        unsafe {
            acl_free(self.0.as_ptr());
        }
    }
}

pub(super) fn verify(
    file: &File,
    owner: libc::uid_t,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    let mut volume = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the output on success. An ownership-ignoring mount
    // can synthesize an owner UID and cannot establish this directory contract.
    if unsafe { libc::fstatfs(file.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { volume.assume_init() }.f_flags & libc::MNT_IGNORE_OWNERSHIP as u32 != 0 {
        return Err(OwnerDirectoryError::Unsupported);
    }
    // SAFETY: the caller holds the descriptor for this entire check.
    let Some(acl) = NonNull::new(unsafe { acl_get_fd(file.as_raw_fd()) }).map(Allocation) else {
        let error = io::Error::last_os_error();
        // Darwin reports an absent extended ACL as ENOENT on an open object.
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error.into())
        };
    };
    let mut index = FIRST;
    loop {
        let mut entry = ptr::null_mut();
        // SAFETY: entry is an output borrowed from the live ACL.
        if unsafe { acl_get_entry(acl.0.as_ptr(), index, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            // Darwin returns EINVAL at the end of a valid ACL for FIRST/NEXT.
            return if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(error.into())
            };
        }
        index = NEXT;
        let mut tag = 0;
        let mut mask = 0;
        // SAFETY: entry remains valid while the ACL lives, and both outputs are initialized.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
            || unsafe { acl_get_permset_mask_np(entry, &mut mask) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        match tag {
            DENY => continue,
            ALLOW => {}
            _ => return Err(OwnerDirectoryError::Unsupported),
        }
        if mask == 0 || (policy == OwnerDirectoryPolicy::ExclusiveWrite && mask & !READ_ONLY == 0) {
            continue;
        }
        // SAFETY: an allow entry has a UUID qualifier, copied into an owned allocation.
        let qualifier = Allocation(
            NonNull::new(unsafe { acl_get_qualifier(entry) })
                .ok_or_else(io::Error::last_os_error)?,
        );
        let mut owner_uuid = [0; 16];
        // SAFETY: the membership API fills a 16-byte UUID and returns an errno value on failure.
        let status = unsafe { mbr_uid_to_uuid(owner, &mut owner_uuid) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status).into());
        }
        if unsafe { *qualifier.0.as_ptr().cast::<[u8; 16]>() } != owner_uuid {
            return Err(OwnerDirectoryError::ExcessAccess);
        }
    }
}
