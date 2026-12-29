// SPDX-License-Identifier: Apache-2.0

//! Create and verify owner-controlled files and directories using the effective token.
#![allow(unsafe_code)]

use super::{OwnerDirectoryError, OwnerDirectoryPolicy, Ownership};
use std::{
    ffi::{CStr, c_void},
    fs::{File, Metadata},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidA, ConvertStringSecurityDescriptorToSecurityDescriptorA,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, INHERIT_ONLY_ACE,
        IsValidAcl, IsValidSid, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
        SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetVolumeInformationByHandleW,
    },
    System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
    },
};

// GetCurrentThreadEffectiveToken() is a Windows SDK macro returning a pseudo-handle.
const EFFECTIVE_TOKEN: HANDLE = -6isize as HANDLE;
const READ_ONLY: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;

struct LocalAllocation(*mut c_void);

#[repr(C)]
struct TokenUserBuffer {
    user: TOKEN_USER,
    sid: [u8; SECURITY_MAX_SID_SIZE as usize],
}

impl LocalAllocation {
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: All wrapped Win32 results are allocated with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn with_effective_user<T>(inspect: impl FnOnce(PSID) -> T) -> io::Result<T> {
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
        return Err(io::Error::last_os_error());
    }
    // The returned SID points inside token. Consume it before the buffer moves.
    Ok(inspect(token.user.User.Sid))
}

fn creation_descriptor(directory: bool) -> io::Result<LocalAllocation> {
    // Elevated tokens may default to a group owner. Use the same user SID as verify().
    let mut text = ptr::null_mut();
    // SAFETY: the SID is live during conversion. The result is an allocated ASCII SID.
    if with_effective_user(|sid| unsafe { ConvertSidToStringSidA(sid, &mut text) })? == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = LocalAllocation(text.cast());
    // SAFETY: ConvertSidToStringSidA returned a terminated string held by _text.
    let sid = unsafe { CStr::from_ptr(text.cast()) }
        .to_str()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let flags = if directory { "OICI" } else { "" };
    let sddl = format!("O:{sid}D:P(A;{flags};FA;;;OW)(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)\0");
    let mut descriptor = ptr::null_mut();
    // SAFETY: the descriptor text is terminated and the result is owned by LocalAllocation.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

fn creation_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if !path.is_absolute() || cageforge_path::contains_parent_traversal(path) || wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    Ok(wide)
}

/// Create a single directory under a trusted parent with the effective user as owner.
/// The protected DACL grants access to the owner, SYSTEM and built-in Administrators.
/// Existing paths are left unchanged and return an error.
pub fn create_owner_directory(path: &Path) -> io::Result<()> {
    let path = creation_path(path)?;
    let descriptor = creation_descriptor(true)?;
    // SAFETY: path and the descriptor backing the attributes outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &descriptor.attributes()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Exclusively create a read/write file under a trusted parent with the same
/// owner and access rules as [`create_owner_directory`]. Never replace an existing entry.
pub fn create_owner_file(path: &Path) -> io::Result<File> {
    let path = creation_path(path)?;
    let descriptor = creation_descriptor(false)?;
    // SAFETY: the path and descriptor are live, and CREATE_NEW rejects existing entries.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &descriptor.attributes(),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the new handle is owned and transferred to this File exactly once.
    Ok(unsafe { File::from_raw_handle(handle) })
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
    ownership: Ownership,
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
    let _descriptor = LocalAllocation(descriptor);
    if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
        return Err(OwnerDirectoryError::Unsupported);
    }
    // SAFETY: the descriptor owns the validated owner and ACL. The effective
    // user SID is valid only during this callback, including the ACE checks.
    with_effective_user(|user| unsafe {
        if EqualSid(owner, user) == 0
            && !(ownership == Ownership::InstalledPackage
                && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)
        {
            return Err(OwnerDirectoryError::OwnerMismatch);
        }
        if acl.is_null() {
            return Err(OwnerDirectoryError::ExcessAccess);
        }
        if IsValidAcl(acl) == 0 {
            return Err(OwnerDirectoryError::Unsupported);
        }
        check_entries(acl, user, policy)
    })?
}

unsafe fn check_entries(
    acl: *mut ACL,
    user: PSID,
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
        // SAFETY: the descriptor and effective token buffer are both live.
        let trusted = unsafe {
            EqualSid(sid.cast(), user) != 0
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
