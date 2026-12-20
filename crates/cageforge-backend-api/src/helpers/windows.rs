// SPDX-License-Identifier: Apache-2.0

//! Windows cache attributes and the effective build token.
#![allow(unsafe_code)]

use super::HelperError;
use std::{
    fs::{File, Metadata},
    io,
    os::windows::{ffi::OsStrExt, fs::MetadataExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TokenElevation,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    },
};

// A cache under a shared temporary directory must not inherit write grants.
// Protect new directories at creation. Never change an existing directory's ACL.
pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    wide.push(0);
    let mut descriptor = std::ptr::null_mut();
    // Owner Rights, SYSTEM and Administrators only. The protected DACL is
    // inherited by staged executables and records, including the lock file.
    let sddl = windows_sys::w!("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    // SAFETY: the string is terminated and descriptor receives a LocalAlloc buffer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: the terminated path and descriptor stay live until creation returns.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let error = (created == 0).then(io::Error::last_os_error);
    // SAFETY: the descriptor came from the successful conversion above.
    unsafe { LocalFree(descriptor) };
    error.map_or(Ok(()), Err)
}

pub(super) fn check(path: &Path, m: &Metadata) -> Result<(), HelperError> {
    if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(HelperError::Unsafe(path.into()));
    }
    Ok(())
}

pub(super) fn verify_file(path: &Path, file: &File) -> Result<(), HelperError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the open file outlives the call and info has the required layout.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if info.nNumberOfLinks != 1 {
        return Err(HelperError::Unsafe(path.into()));
    }
    cageforge_permissions::verify_owner_file(
        file,
        cageforge_permissions::OwnerDirectoryPolicy::ExclusiveWrite,
    )
    .map_err(|source| HelperError::Permissions(path.into(), source))
}

pub(super) fn elevated() -> io::Result<bool> {
    let mut info = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: GetCurrentProcessToken is the -4 pseudo handle. The output
    // points to a writable TOKEN_ELEVATION and a DWORD length.
    if unsafe {
        GetTokenInformation(
            -4isize as HANDLE,
            TokenElevation,
            (&raw mut info).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.TokenIsElevated != 0)
}
