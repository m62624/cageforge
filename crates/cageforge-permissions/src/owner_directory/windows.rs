// SPDX-License-Identifier: Apache-2.0

//! Read the owner and DACL from the retained directory handle.
#![allow(unsafe_code)]

use super::{OwnerDirectoryError, OwnerDirectoryPolicy};
use std::{
    ffi::c_void,
    fs::{File, Metadata},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_EXECUTE, GENERIC_READ, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, INHERIT_ONLY_ACE,
        IsValidAcl, IsValidSid, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
        SECURITY_MAX_SID_SIZE, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        WinCreatorOwnerRightsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, GetVolumeInformationByHandleW,
    },
    System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
    },
};

// GetCurrentThreadEffectiveToken() is a Windows SDK macro returning a pseudo-handle.
const EFFECTIVE_TOKEN: HANDLE = -6isize as HANDLE;
const READ_ONLY: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;

struct LocalDescriptor(*mut c_void);

#[repr(C)]
struct TokenUserBuffer {
    user: TOKEN_USER,
    sid: [u8; SECURITY_MAX_SID_SIZE as usize],
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocates a single descriptor with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn open(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn verify(
    file: &File,
    metadata: &Metadata,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OwnerDirectoryError::ReparsePoint);
    }
    let handle = file.as_raw_handle();
    let mut volume_flags = 0;
    // SAFETY: only the filesystem flags output is requested. The handle stays live.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut volume_flags,
            ptr::null_mut(),
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if volume_flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(OwnerDirectoryError::Unsupported);
    }
    let mut descriptor = ptr::null_mut();
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    // SAFETY: both returned views borrow the single descriptor retained below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    let _descriptor = LocalDescriptor(descriptor);
    if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
        return Err(OwnerDirectoryError::Unsupported);
    }
    let mut token = TokenUserBuffer {
        user: TOKEN_USER::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut length = 0;
    // SAFETY: TokenUserBuffer has TOKEN_USER alignment and room for the largest native SID.
    if unsafe {
        GetTokenInformation(
            EFFECTIVE_TOKEN,
            TokenUser,
            ptr::from_mut(&mut token).cast(),
            size_of::<TokenUserBuffer>() as u32,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { EqualSid(owner, token.user.User.Sid) } == 0 {
        return Err(OwnerDirectoryError::OwnerMismatch);
    }
    if acl.is_null() {
        return Err(OwnerDirectoryError::ExcessAccess);
    }
    if unsafe { IsValidAcl(acl) } == 0 {
        return Err(OwnerDirectoryError::Unsupported);
    }
    // SAFETY: acl and owner are valid views inside the live GetSecurityInfo result.
    unsafe { check_entries(acl, owner, policy) }
}

unsafe fn check_entries(
    acl: *mut ACL,
    owner: PSID,
    policy: OwnerDirectoryPolicy,
) -> Result<(), OwnerDirectoryError> {
    // SAFETY: caller validated the ACL. GetAce bounds each index against this ACL.
    for index in 0..u32::from(unsafe { (*acl).AceCount }) {
        let mut raw = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut raw) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {}
            _ => return Err(OwnerDirectoryError::Unsupported),
        }
        // A SID has an eight-byte prefix followed by SubAuthorityCount 32-bit words.
        // Verify the variable tail fits inside this ACE before passing the SID to Win32.
        const SID_OFFSET: usize = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        const SID_PREFIX: usize = 8;
        let size = usize::from(header.AceSize);
        if size < SID_OFFSET + SID_PREFIX {
            return Err(OwnerDirectoryError::Unsupported);
        }
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        let sid = unsafe { raw.cast::<u8>().add(SID_OFFSET) };
        let count = usize::from(unsafe { *sid.add(1) });
        if size < SID_OFFSET + SID_PREFIX + count * size_of::<u32>()
            || unsafe { IsValidSid(sid.cast()) } == 0
        {
            return Err(OwnerDirectoryError::Unsupported);
        }
        let mask = unsafe { (*ace).Mask };
        if mask == 0 || (policy == OwnerDirectoryPolicy::ExclusiveWrite && mask & !READ_ONLY == 0) {
            continue;
        }
        // SAFETY: the trustee and verified owner SIDs remain in the retained descriptor.
        let trusted = unsafe {
            EqualSid(sid.cast(), owner) != 0
                || IsWellKnownSid(sid.cast(), WinCreatorOwnerRightsSid) != 0
                || IsWellKnownSid(sid.cast(), WinLocalSystemSid) != 0
                || IsWellKnownSid(sid.cast(), WinBuiltinAdministratorsSid) != 0
        };
        if !trusted {
            return Err(OwnerDirectoryError::ExcessAccess);
        }
    }
    Ok(())
}
