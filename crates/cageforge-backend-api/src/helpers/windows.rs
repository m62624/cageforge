// SPDX-License-Identifier: Apache-2.0

//! Windows cache attributes and the effective build token.
#![allow(unsafe_code)]

use super::HelperError;
use std::{
    fs::{File, Metadata},
    io,
    os::windows::{fs::MetadataExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    },
};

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
