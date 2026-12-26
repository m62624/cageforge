// SPDX-License-Identifier: Apache-2.0

//! Remove only the two local profiles proved by the elevated owner binding.
//! Windows owns the profile tree and its registry state. Never recursively
//! delete a directory by account name, even after incomplete removal.

use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, RRF_RT_REG_SZ,
    RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::UI::Shell::{DeleteProfileW, FOLDERID_UserProfiles};

use super::{NativeSetupFailure, NativeSetupResult, accounts, registry::OwnerSetupLease};
use crate::account_identity::ManagedAccountNames;
use crate::native_strings::wide;
use crate::setup_protocol::{SetupFailureCode, SetupStage};

struct Profile<'a> {
    name: &'a str,
    sid: String,
    path: PathBuf,
}

impl Profile<'_> {
    #[allow(unsafe_code)]
    fn remove(&self) -> NativeSetupResult<()> {
        let sid = wide(&self.sid);
        // Profile Service can finish unloading just after the runner exits.
        // Do not force an unload or delete a profile still in use.
        let deadline = Instant::now() + Duration::from_secs(5);
        while hive_loaded(&sid)? {
            if Instant::now() >= deadline {
                return Err(failure("sandbox profile is still loaded", None));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if accounts::local_user_sid(self.name)?.as_ref() != Some(&self.sid)
            || registered_path(&self.sid)?.as_ref() != Some(&self.path)
        {
            return Err(failure("sandbox profile changed during cleanup", None));
        }
        let _directory = crate::setup_pinned_file::open_with_options(
            &self.path,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            true,
            true,
        )
        .map_err(|_| failure("cannot verify sandbox profile directory", None))?;
        // Pass no path override. Only the local Windows registration for this SID is eligible.
        if unsafe { DeleteProfileW(sid.as_ptr(), null(), null()) } == 0 {
            return Err(failure(
                "Windows could not remove the sandbox profile",
                Some(unsafe { GetLastError() }),
            ));
        }
        drop(_directory);
        if registered_path(&self.sid)?.is_some() {
            return Err(failure(
                "Windows retained the sandbox profile registration",
                None,
            ));
        }
        Ok(())
    }
}

pub(super) fn remove(lease: &OwnerSetupLease, owner: &str) -> NativeSetupResult<()> {
    let names = ManagedAccountNames::for_owner(owner);
    let mut profiles = Vec::new();
    // Validate both identities before deleting either profile. A setup may
    // have stopped before creating a user or before its first logon.
    for (name, record) in [
        (names.offline.as_str(), "OfflineAccountView"),
        (names.online.as_str(), "OnlineAccountView"),
    ] {
        let saved = lease.read_grant(record)?;
        let current = accounts::local_user_sid(name)?;
        let Some(sid) = current else {
            if let Some(sid) = saved
                && registered_path(&sid)?.is_some()
            {
                return Err(failure("profile has no matching local account", None));
            }
            continue;
        };
        if sid == owner || saved.as_ref().is_some_and(|id| id != &sid) {
            return Err(failure("sandbox account identity changed", None));
        }
        let Some(path) = registered_path(&sid)? else {
            continue;
        };
        if saved.is_none() {
            return Err(failure("missing sandbox profile identity", None));
        }
        let root =
            crate::setup_state_path::known_directory(&FOLDERID_UserProfiles).map_err(|code| {
                failure(
                    "cannot locate the Windows profiles directory",
                    Some(code as u32),
                )
            })?;
        if !matches_account(&root, &path, name) {
            return Err(failure("unexpected sandbox profile location", None));
        }
        profiles.push(Profile { name, sid, path });
    }
    for profile in profiles {
        profile.remove()?;
    }
    Ok(())
}

fn matches_account(root: &Path, path: &Path, name: &str) -> bool {
    // Windows can append a computer name and a number on reinstall.
    path.parent()
        .is_some_and(|p| cageforge_path::paths_equal(p, root))
        && path
            .file_name()
            .and_then(|p| p.to_str())
            .and_then(|leaf| leaf.strip_prefix(name))
            .is_some_and(|suffix| {
                suffix.is_empty() || suffix.starts_with('.') && !suffix.ends_with('.')
            })
}

#[allow(unsafe_code)]
fn registered_path(sid: &str) -> NativeSetupResult<Option<PathBuf>> {
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let mut data = vec![0u16; 32768];
    let mut bytes = (data.len() * size_of::<u16>()) as u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            wide("ProfileImagePath").as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != ERROR_SUCCESS {
        return Err(failure(
            "cannot read sandbox profile registration",
            Some(code),
        ));
    }
    data.truncate(bytes as usize / size_of::<u16>());
    if data.pop() != Some(0) || data.is_empty() || data.contains(&0) {
        return Err(failure("invalid sandbox profile location", None));
    }
    Ok(Some(std::ffi::OsString::from_wide(&data).into()))
}

#[allow(unsafe_code)]
fn hive_loaded(sid: &[u16]) -> NativeSetupResult<bool> {
    let mut key = null_mut();
    match unsafe {
        RegOpenKeyExW(
            HKEY_USERS,
            sid.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    } {
        ERROR_FILE_NOT_FOUND => Ok(false),
        ERROR_SUCCESS => {
            unsafe { RegCloseKey(key) };
            Ok(true)
        }
        code => Err(failure("cannot check sandbox profile use", Some(code))),
    }
}

fn failure(detail: &'static str, code: Option<u32>) -> NativeSetupFailure {
    NativeSetupFailure::new(
        SetupStage::Uninstall,
        SetupFailureCode::Cleanup,
        code,
        detail,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::matches_account;

    #[test]
    fn registered_profile_must_be_for_the_exact_account_under_the_profiles_root() {
        let root = Path::new(r"C:\Users");
        let name = "CgfOff_0123456789ab";
        for suffix in ["", ".HOST", ".HOST.003", ".001"] {
            assert!(matches_account(
                root,
                &root.join(format!("{name}{suffix}")),
                name
            ));
        }
        for path in [
            root.to_owned(),
            root.join("Default"),
            root.join("CgfOn_0123456789ab"),
            root.join("CgfOff_0123456789abc"),
            root.join("CgfOff_0123456789ab."),
            root.join("other").join(name),
            root.join(name).join("AppData"),
            Path::new(r"D:\Users").join(name),
        ] {
            assert!(!matches_account(root, &path, name));
        }
    }
}
