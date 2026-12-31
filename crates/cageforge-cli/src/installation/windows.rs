// SPDX-License-Identifier: Apache-2.0

//! Windows Installer registration, PE version resources and the user's
//! next process environment. None of these calls activates a component.

use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
    Security::{TOKEN_DUPLICATE, TOKEN_QUERY},
    Storage::FileSystem::{
        FILE_VER_GET_NEUTRAL, GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VS_FFI_SIGNATURE,
        VS_FIXEDFILEINFO, VerQueryValueW,
    },
    System::{
        ApplicationInstallationAndServicing::{
            INSTALLPROPERTY_VERSIONSTRING, INSTALLSTATE_ABSENT, INSTALLSTATE_BROKEN,
            INSTALLSTATE_LOCAL, MSIINSTALLCONTEXT_MACHINE, MsiEnumRelatedProductsW,
            MsiGetComponentPathExW, MsiGetProductInfoExW,
        },
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct Environment(*mut c_void);

#[allow(unsafe_code)]
impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: We own the result of a successful CreateEnvironmentBlock.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

#[allow(unsafe_code)]
pub(super) fn msi_installations() -> io::Result<Vec<(PathBuf, String)>> {
    let family: Vec<_> = env!("CAGEFORGE_MSI_UPGRADE")
        .encode_utf16()
        .chain([0])
        .collect();
    let component: Vec<_> = env!("CAGEFORGE_MSI_CLI")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut entries = Vec::new();
    for index in 0.. {
        // SAFETY: The family is NUL terminated. MSI requires 39 UTF-16 units
        // for the product ID, including braces and the terminator.
        let mut product = [0; 39];
        match unsafe { MsiEnumRelatedProductsW(family.as_ptr(), 0, index, product.as_mut_ptr()) } {
            ERROR_NO_MORE_ITEMS => break,
            ERROR_SUCCESS => {}
            status => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        // Cageforge MSIs install per machine. Never accept a per-user
        // registration as evidence for changing the machine installation.
        let mut version = [0; 64];
        let mut length = version.len() as u32;
        // SAFETY: Each output buffer is paired with its actual size. A null
        // SID is required for the machine context.
        let status = unsafe {
            MsiGetProductInfoExW(
                product.as_ptr(),
                null(),
                MSIINSTALLCONTEXT_MACHINE,
                INSTALLPROPERTY_VERSIONSTRING,
                version.as_mut_ptr(),
                &mut length,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let version = String::from_utf16(&version[..length as usize])
            .map_err(|_| io::Error::other("Invalid MSI version"))?;
        let mut path = vec![0; 32_768];
        let mut length = path.len() as u32;
        // SAFETY: The two GUIDs are terminated. The buffer covers a full
        // Win32 path. This API reads the key path without installing it.
        let state = unsafe {
            MsiGetComponentPathExW(
                product.as_ptr(),
                component.as_ptr(),
                null(),
                MSIINSTALLCONTEXT_MACHINE,
                path.as_mut_ptr(),
                &mut length,
            )
        };
        if !matches!(
            state,
            INSTALLSTATE_LOCAL | INSTALLSTATE_ABSENT | INSTALLSTATE_BROKEN
        ) || length == 0
            || length as usize >= path.len()
        {
            return Err(io::Error::other(
                "Could not read the registered MSI component path",
            ));
        }
        let path = PathBuf::from(OsString::from_wide(&path[..length as usize]));
        if !path.is_absolute()
            || !path
                .file_name()
                .is_some_and(|f| f.eq_ignore_ascii_case("cageforge-cli.exe"))
        {
            return Err(io::Error::other("Unexpected MSI component path"));
        }
        entries.push((path, version));
    }
    Ok(entries)
}

#[allow(unsafe_code)]
pub(super) fn file_version(path: &Path) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // Read only the embedded fixed resource. Do not search for localized
    // companion files or execute a binary to learn its version.
    // SAFETY: path is absolute and terminated. The reserved parameter is optional.
    let size =
        unsafe { GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path.as_ptr(), null_mut()) };
    // PE version resources use 16-bit lengths. Reject implausible allocation
    // requests from an unrelated file, allowing space for API conversions.
    if !(1..=1024 * 1024).contains(&size) {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    let mut value = null_mut();
    let mut length = 0;
    // SAFETY: The version buffer is exactly size bytes. VerQueryValueW
    // borrows a field inside it only after successfully reading the resource.
    unsafe {
        if GetFileVersionInfoExW(
            FILE_VER_GET_NEUTRAL,
            path.as_ptr(),
            0,
            size,
            block.as_mut_ptr().cast(),
        ) == 0
            || VerQueryValueW(
                block.as_ptr().cast(),
                windows_sys::core::w!("\\"),
                &mut value,
                &mut length,
            ) == 0
            || value.is_null()
            || length as usize != size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let info = value.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        if info.dwSignature != VS_FFI_SIGNATURE as u32 {
            return None;
        }
        let high = info.dwFileVersionMS;
        let low = info.dwFileVersionLS;
        let mut version = format!("{}.{}.{}", high >> 16, high & 0xffff, low >> 16);
        if low & 0xffff != 0 {
            version.push_str(&format!(".{}", low & 0xffff));
        }
        Some(version)
    }
}

#[allow(unsafe_code)]
pub(super) fn fresh_path() -> io::Result<OsString> {
    let mut token = null_mut();
    // SAFETY: OpenProcessToken returns an owned handle on success. Windows
    // requires QUERY and DUPLICATE for a primary token with CreateEnvironmentBlock.
    let token = unsafe {
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(token)
    };
    let mut block = null_mut();
    // SAFETY: The token stays valid. Passing FALSE prevents a stale PATH
    // from the invoking terminal from being inherited.
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let env = Environment(block);
    let mut cursor = env.0.cast::<u16>();
    // SAFETY: Windows returns a sequence of NUL-terminated UTF-16 strings
    // followed by a second NUL. The guard owns it until the PATH is copied.
    unsafe {
        while *cursor != 0 {
            let start = cursor;
            while *cursor != 0 {
                cursor = cursor.add(1);
            }
            let pair = std::slice::from_raw_parts(start, cursor.offset_from(start) as usize);
            if let Some(path) = path_entry(pair) {
                return Ok(path);
            }
            cursor = cursor.add(1);
        }
    }
    Err(io::Error::other(
        "PATH is missing from the new user environment",
    ))
}

fn path_entry(pair: &[u16]) -> Option<OsString> {
    let name = pair.get(..5)?;
    if !OsString::from_wide(name).eq_ignore_ascii_case("PATH=") {
        return None;
    }
    Some(OsString::from_wide(&pair[5..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_uses_only_the_exact_path_name_and_preserves_native_units() {
        for other in ["=C:=C:\\", "PATHEXT=.EXE", "OtherPath=C:\\", "PA"] {
            assert!(path_entry(&other.encode_utf16().collect::<Vec<_>>()).is_none());
        }
        let input: Vec<_> = r"Path=C:\工具;C:\Bin="
            .encode_utf16()
            .chain([0xd800])
            .collect();
        assert_eq!(path_entry(&input), Some(OsString::from_wide(&input[5..])));
        assert!(fresh_path().is_ok());
    }

    #[test]
    fn absent_version_metadata_is_not_an_invitation_to_run_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("cageforge-cli.exe");
        std::fs::write(&file, b"no executable or version resource").unwrap();
        assert_eq!(file_version(&file), None);
        assert_eq!(file_version(Path::new("cageforge-cli.exe")), None);
    }
}
