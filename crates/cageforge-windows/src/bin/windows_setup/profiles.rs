// SPDX-License-Identifier: Apache-2.0

//! Remove only the two local profiles proved by the elevated owner binding.
//! Windows owns the profile tree and its registry state. Never recursively
//! delete a directory by account name, even after incomplete removal.

use std::io::Read;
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

use super::{NativeSetupFailure, NativeSetupResult, accounts, registry::OwnerSetupLease, security};
use crate::account_identity::ManagedAccountNames;
use crate::native_strings::wide;
use crate::setup_protocol::{
    MAX_SETUP_MESSAGE_BYTES, SETUP_MARKER_FILE, SetupFailureCode, SetupRequest, SetupStage,
};
use crate::setup_state::{SETUP_STATE_VERSION, SetupMarker};

struct Identities {
    removal: accounts::Removal,
    grants: [Option<String>; 2],
    legacy: bool,
}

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

pub(super) fn check_group_before_install(
    lease: &OwnerSetupLease,
    request: &SetupRequest,
) -> NativeSetupResult<()> {
    let names = ManagedAccountNames::for_owner(&request.owner_sid);
    let identities = verify_identities(lease, request, &names).map_err(|mut error| {
        if error.stage == SetupStage::Uninstall {
            error.stage = SetupStage::ManagedGroup;
            error.code = SetupFailureCode::GroupMembership;
        }
        error
    })?;
    if identities.removal.group.is_none() && lease.group_sid()?.is_some() {
        return Err(NativeSetupFailure::new(
            SetupStage::ManagedGroup,
            SetupFailureCode::GroupMembership,
            None,
            "managed sandbox group is missing",
        ));
    }
    Ok(())
}

fn group_needs_membership(
    removal: &accounts::Removal,
    saved: Option<&str>,
) -> NativeSetupResult<bool> {
    let Some(group) = removal.group.as_deref() else {
        return Ok(false);
    };
    match saved {
        Some(current) if current == group => Ok(false),
        Some(_) => Err(failure("managed sandbox group identity changed", None)),
        None if removal.users.iter().any(Option::is_some) => Ok(true),
        None => Err(failure("missing proof of sandbox group membership", None)),
    }
}

fn verify_identities(
    lease: &OwnerSetupLease,
    request: &SetupRequest,
    names: &ManagedAccountNames,
) -> NativeSetupResult<Identities> {
    if !lease.has_binding()? {
        return Err(failure(
            "missing machine binding for sandbox accounts",
            None,
        ));
    }
    let owner = request.owner_sid.as_str();
    let removal = accounts::Removal::inspect(names)?;
    let grants = [
        lease.read_grant("OfflineAccountView")?,
        lease.read_grant("OnlineAccountView")?,
    ];
    let legacy = grants.iter().all(Option::is_none)
        && lease.read_grant(super::INSTALLED_BACKENDS)?.is_none();
    let check_membership = group_needs_membership(&removal, lease.group_sid()?.as_deref())?;
    let group = removal.group.as_deref();
    if group.is_some() || removal.users.iter().any(Option::is_some) {
        check_marker(request, names, &removal, legacy)?;
    }
    for ((name, saved), current) in [&names.offline, &names.online]
        .into_iter()
        .zip(&grants)
        .zip(&removal.users)
    {
        let Some(sid) = current else {
            continue;
        };
        if sid == owner || saved.as_ref().is_some_and(|id| id != sid) {
            return Err(failure("sandbox account identity changed", None));
        }
        if saved.is_none() {
            accounts::verify_unrecorded(name, sid, group)?;
        } else if check_membership && let Some(group) = group {
            accounts::verify_account(name, group, SetupStage::Uninstall)?;
        }
    }
    if let Some(group) = group
        && check_membership
    {
        // Earlier releases had no group SID in HKLM. A matching group name
        // and comment alone cannot establish ownership. Confirm live account
        // membership before pinning the SID for a retry without those users.
        lease.record_group_sid(group)?;
    }
    Ok(Identities {
        removal,
        grants,
        legacy,
    })
}

pub(super) fn remove(
    lease: &OwnerSetupLease,
    request: &SetupRequest,
) -> NativeSetupResult<accounts::Removal> {
    let names = ManagedAccountNames::for_owner(&request.owner_sid);
    let Identities {
        removal,
        grants,
        legacy,
    } = verify_identities(lease, request, &names)?;
    let mut profiles = Vec::new();
    // Validate both identities before deleting either profile. A setup may
    // have stopped before creating a user or before its first logon.
    for ((name, saved), current) in [&names.offline, &names.online]
        .into_iter()
        .zip(grants)
        .zip(&removal.users)
    {
        let Some(sid) = current else {
            if let Some(sid) = saved
                && registered_path(&sid)?.is_some()
            {
                return Err(failure("profile has no matching local account", None));
            }
            continue;
        };
        let Some(path) = registered_path(sid)? else {
            continue;
        };
        if saved.is_none() && !legacy {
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
        profiles.push(Profile {
            name,
            sid: sid.clone(),
            path,
        });
    }
    for profile in profiles {
        profile.remove()?;
    }
    Ok(removal)
}

// The owner can write setup.json. Use it only to reject a mismatch with the
// machine's identities. It cannot authorize deletion of a name, SID or path.
fn check_marker(
    request: &SetupRequest,
    names: &ManagedAccountNames,
    removal: &accounts::Removal,
    legacy: bool,
) -> NativeSetupResult<()> {
    let path = request.state_directory.join(SETUP_MARKER_FILE);
    let invalid = || {
        failure(
            "cannot verify sandbox identities against setup marker",
            None,
        )
    };
    if !super::setup_path_exists(&path)? && !legacy {
        return Ok(());
    }
    let file = crate::setup_pinned_file::open_for_readback(&path, true).map_err(|_| invalid())?;
    security::verify_open_owner_file(&path, &file, &request.owner_sid)?;
    let mut bytes = Vec::new();
    file.take(MAX_SETUP_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > MAX_SETUP_MESSAGE_BYTES {
        return Err(invalid());
    }
    let marker: SetupMarker = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if !matches_marker(&marker, &request.owner_sid, names, removal, legacy) {
        return Err(invalid());
    }
    Ok(())
}

fn matches_marker(
    marker: &SetupMarker,
    owner: &str,
    names: &ManagedAccountNames,
    removal: &accounts::Removal,
    legacy: bool,
) -> bool {
    let Some(accounts) = &marker.accounts else {
        return false;
    };
    marker.version == SETUP_STATE_VERSION
        && marker.owner_sid == owner
        && marker
            .backends
            .is_none_or(|target| !legacy && target.includes_acl())
        && accounts.offline_name == names.offline
        && accounts.online_name == names.online
        && accounts.group_name == names.group
        && removal
            .group
            .as_ref()
            .is_none_or(|sid| sid == &accounts.group_sid)
        && removal.users[0]
            .as_ref()
            .is_none_or(|sid| sid == &accounts.offline_sid)
        && removal.users[1]
            .as_ref()
            .is_none_or(|sid| sid == &accounts.online_sid)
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

    use super::{
        ManagedAccountNames, SetupMarker, accounts, group_needs_membership, matches_account,
        matches_marker,
    };
    use crate::setup_state::WindowsSetupTarget;

    #[test]
    fn group_only_retry_requires_the_machine_sid_recorded_before_users_were_removed() {
        let mut removal = accounts::Removal {
            users: [None, None],
            group: Some("S-1-5-21-1-2-3-1003".into()),
        };
        let saved = Some("S-1-5-21-1-2-3-1003");
        assert!(matches!(group_needs_membership(&removal, saved), Ok(false)));
        assert!(group_needs_membership(&removal, None).is_err());
        removal.group = Some("S-1-5-21-1-2-3-1004".into());
        assert!(group_needs_membership(&removal, saved).is_err());
        removal.users[0] = Some("S-1-5-21-1-2-3-1001".into());
        assert!(group_needs_membership(&removal, saved).is_err());
        assert!(matches!(group_needs_membership(&removal, None), Ok(true)));
    }

    #[test]
    fn pre_grant_marker_must_match_live_identities_and_the_bound_owner() {
        let owner = "S-1-5-21-1-2-3-1000";
        let names = ManagedAccountNames::for_owner(owner);
        let offline = "S-1-5-21-1-2-3-1001";
        let online = "S-1-5-21-1-2-3-1002";
        let group = "S-1-5-21-1-2-3-1003";
        let mut removal = accounts::Removal {
            users: [Some(offline.into()), Some(online.into())],
            group: Some(group.into()),
        };
        // The first marker format predates both the runner manifest and backend selection.
        let mut marker: SetupMarker = serde_json::from_value(serde_json::json!({
            "version": 1,
            "owner_sid": owner,
            "accounts": {
                "offline_name": names.offline, "offline_sid": offline,
                "online_name": names.online, "online_sid": online,
                "group_name": names.group, "group_sid": group,
            },
            "proxy_ports": [],
            "firewall_policy_id": "",
            "wfp_provider_id": "",
            "setup_helper_sha256": "",
            "command_runner_sha256": "",
            "credential_sha256": "",
        }))
        .expect("original setup marker");
        assert!(matches_marker(&marker, owner, &names, &removal, true));
        assert!(!matches_marker(&marker, "other", &names, &removal, true));
        let other = ManagedAccountNames::for_owner("other");
        assert!(!matches_marker(&marker, owner, &other, &removal, true));

        // A retry may find a user already removed. A replacement user with the
        // same name, or a replacement group, cannot inherit that user's proof.
        removal.users[0] = None;
        assert!(matches_marker(&marker, owner, &names, &removal, true));
        removal.users[0] = Some("S-1-5-21-1-2-3-1004".into());
        assert!(!matches_marker(&marker, owner, &names, &removal, true));
        removal.users[0] = Some(offline.into());
        removal.group = Some("S-1-5-21-1-2-3-1005".into());
        assert!(!matches_marker(&marker, owner, &names, &removal, true));
        removal.group = Some(group.into());
        marker.backends = Some(WindowsSetupTarget::Acl);
        assert!(!matches_marker(&marker, owner, &names, &removal, true));
        for target in [WindowsSetupTarget::Acl, WindowsSetupTarget::Both] {
            marker.backends = Some(target);
            assert!(matches_marker(&marker, owner, &names, &removal, false));
            removal.group = Some("S-1-5-21-1-2-3-1005".into());
            assert!(!matches_marker(&marker, owner, &names, &removal, false));
            removal.group = Some(group.into());
        }
        marker.backends = Some(WindowsSetupTarget::Mxc);
        assert!(!matches_marker(&marker, owner, &names, &removal, false));
        marker.backends = None;
        marker.accounts = None;
        assert!(!matches_marker(&marker, owner, &names, &removal, true));
    }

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
