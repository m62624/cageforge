// SPDX-License-Identifier: Apache-2.0

//! Parse and verify exact ACEs and build canonical ACLs from validated entries.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, REVOKE_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, EqualSid,
    GetAce, GetAclInformation, INHERIT_ONLY_ACE, INHERITED_ACE, IsValidSid,
};

use super::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, AclAccessMode, AclEntry, AclInheritance,
    FILE_POLICY_WRITE_DENY_MASK, FilesystemAclError, LocalAcl, LocalSid, OwnedAclBuffer,
    PreparedAclEntry, READ_ALLOW_MASK, contains_bytes,
};
use crate::filesystem::path::ValidatedPath;

#[allow(unsafe_code)]
pub(super) fn filter_acl(
    path: &ValidatedPath,
    source: *mut ACL,
    remove_sids: &[LocalSid],
) -> Result<OwnedAclBuffer, FilesystemAclError> {
    let information = acl_information(path, source)?;
    let mut retained = Vec::new();
    let mut retained_keys = BTreeSet::new();
    let mut bytes = size_of::<ACL>();
    for index in 0..information.AceCount {
        let raw = ace(path, source, index)?;
        let ace_size = checked_ace_size(path, source, &information, raw, index)?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        let raw_bytes = unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), ace_size) };
        let standard_sid = if matches!(
            header.AceType,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
        ) {
            if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
                return Err(FilesystemAclError::MalformedAce {
                    path: path.final_path().to_path_buf(),
                    index,
                });
            }
            let sid = unsafe {
                raw.cast::<u8>()
                    .add(offset_of!(ACCESS_ALLOWED_ACE, SidStart))
            }
            .cast();
            if !crate::acl_contract::sid_fits_ace(
                raw,
                ace_size,
                offset_of!(ACCESS_ALLOWED_ACE, SidStart),
            ) {
                return Err(FilesystemAclError::MalformedAce {
                    path: path.final_path().to_path_buf(),
                    index,
                });
            }
            Some(sid)
        } else {
            None
        };
        let remove = standard_sid.is_some_and(|sid| {
            remove_sids
                .iter()
                .any(|candidate| unsafe { EqualSid(sid, candidate.0) } != 0)
        });
        if remove {
            continue;
        }
        for sid in remove_sids {
            if contains_bytes(raw_bytes, sid.bytes()) {
                return Err(FilesystemAclError::UnsupportedGuardAce {
                    path: path.final_path().to_path_buf(),
                    ace_type: header.AceType,
                });
            }
        }
        let mut copy = raw_bytes.to_vec();
        copy[1] &= !(INHERITED_ACE as u8);
        // Windows canonicalizes a protected DACL and removes byte-identical
        // duplicate ACEs. Mirror that harmless normalization before the
        // native write so the journaled after-state is the state Windows will
        // actually read back. Different trustees, masks, or deny entries are
        // never merged.
        if !retained_keys.insert(copy.clone()) {
            continue;
        }
        bytes =
            bytes
                .checked_add(copy.len())
                .ok_or_else(|| FilesystemAclError::AclSizeOverflow {
                    path: path.final_path().to_path_buf(),
                })?;
        retained.push((index, copy));
    }
    let revision = unsafe { (*source).AclRevision as u32 };
    let acl = OwnedAclBuffer::new(bytes, revision, path.final_path())?;
    for (index, entry) in retained {
        if unsafe {
            windows_sys::Win32::Security::AddAce(
                acl.as_ptr(),
                revision,
                u32::MAX,
                entry.as_ptr().cast(),
                entry.len() as u32,
            )
        } == 0
        {
            return Err(FilesystemAclError::AceCopy {
                path: path.final_path().to_path_buf(),
                index,
                code: unsafe { GetLastError() },
            });
        }
    }
    Ok(acl)
}

#[allow(unsafe_code)]
pub(super) fn canonical_acl(
    path: &ValidatedPath,
    base: *mut ACL,
    entries: &[PreparedAclEntry],
) -> Result<LocalAcl, FilesystemAclError> {
    let revocations = entries
        .iter()
        .map(|entry| explicit_entry(&entry.sid, REVOKE_ACCESS, 0, AclInheritance::Exact))
        .collect::<Vec<_>>();
    let mut stripped = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            revocations.len() as u32,
            revocations.as_ptr(),
            base,
            &mut stripped,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(FilesystemAclError::AclBuild {
            path: path.final_path().to_path_buf(),
            code: status,
        });
    }
    let stripped = LocalAcl(stripped);
    let declarations = entries
        .iter()
        .map(|entry| {
            explicit_entry(
                &entry.sid,
                entry.declaration.mode.native(),
                entry.declaration.mask,
                entry.declaration.inheritance,
            )
        })
        .collect::<Vec<_>>();
    let mut canonical = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            declarations.len() as u32,
            declarations.as_ptr(),
            stripped.0,
            &mut canonical,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(FilesystemAclError::AclBuild {
            path: path.final_path().to_path_buf(),
            code: status,
        });
    }
    let result = LocalAcl(canonical);
    if has_paired_trustee(entries) {
        verify_exact_entries(path, result.0, entries, false)?;
    }
    Ok(result)
}

// PendingAclOperation groups declarations by (SID, mode). All compiled
// templates retain that order when specializing inheritance for files.
pub(super) fn has_paired_trustee(entries: &[PreparedAclEntry]) -> bool {
    entries
        .windows(2)
        .any(|pair| pair[0].declaration.sid == pair[1].declaration.sid)
}

fn explicit_entry(
    sid: &LocalSid,
    mode: i32,
    mask: u32,
    inheritance: AclInheritance,
) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: inheritance.native(),
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.0.cast(),
        },
    }
}

#[allow(unsafe_code)]
pub(super) fn dacl_is_strictly_inherited(
    path: &ValidatedPath,
    dacl: *mut ACL,
) -> Result<bool, FilesystemAclError> {
    let information = acl_information(path, dacl)?;
    if information.AceCount == 0 {
        return Ok(false);
    }
    for index in 0..information.AceCount {
        let raw = ace(path, dacl, index)?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if (header.AceSize as usize) < size_of::<ACE_HEADER>() {
            return Err(FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            });
        }
        if header.AceFlags & (INHERITED_ACE as u8) == 0
            || header.AceFlags & (INHERIT_ONLY_ACE as u8) != 0
            || !matches!(
                header.AceType,
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
            )
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(unsafe_code)]
pub(super) fn verify_entry(
    path: &ValidatedPath,
    dacl: *mut ACL,
    expected: &PreparedAclEntry,
    exact_mask: bool,
) -> Result<(), FilesystemAclError> {
    let information = acl_information(path, dacl)?;
    let mut expected_mask = 0u32;
    let mut opposite = false;
    for index in 0..information.AceCount {
        let raw = ace(path, dacl, index)?;
        let ace_size = checked_ace_size(path, dacl, &information, raw, index)?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0
            || !matches!(
                header.AceType,
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
            )
        {
            continue;
        }
        if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
            return Err(FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            });
        }
        let value = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = unsafe {
            raw.cast::<u8>()
                .add(offset_of!(ACCESS_ALLOWED_ACE, SidStart))
        }
        .cast::<c_void>();
        if !crate::acl_contract::sid_fits_ace(
            raw,
            ace_size,
            offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        ) || unsafe { IsValidSid(sid) } == 0
        {
            return Err(FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            });
        }
        if unsafe { EqualSid(sid, expected.sid.0) } == 0 {
            continue;
        }
        let inherited = header.AceFlags & INHERITED_ACE as u8 != 0;
        if inherited {
            continue;
        }
        if header.AceType == expected.declaration.mode.ace_type() {
            if u32::from(header.AceFlags & !(INHERITED_ACE as u8))
                == expected.declaration.inheritance.native()
            {
                expected_mask |= value.Mask;
            }
        } else {
            opposite = true;
        }
    }
    if !opposite
        && (expected_mask == expected.declaration.mask
            || (!exact_mask
                && expected_mask & expected.declaration.mask == expected.declaration.mask))
    {
        Ok(())
    } else {
        Err(FilesystemAclError::AceMismatch {
            path: path.final_path().to_path_buf(),
            sid: expected.declaration.sid.clone(),
            mode: expected.declaration.mode.label(),
            expected: expected.declaration.mask,
        })
    }
}

fn is_read_only_pair(first: &AclEntry, second: &AclEntry) -> bool {
    let (allow, deny) = match (first.mode, second.mode) {
        (AclAccessMode::Allow, AclAccessMode::Deny) => (first, second),
        (AclAccessMode::Deny, AclAccessMode::Allow) => (second, first),
        _ => return false,
    };
    allow.mask == READ_ALLOW_MASK
        && deny.mask == FILE_POLICY_WRITE_DENY_MASK
        && allow.mask & deny.mask == 0
        && allow.inheritance == deny.inheritance
}

/// Walk a fresh ACL once for all expected trustees. Only the policy's
/// exact read allowance and disjoint write denial may share a trustee.
#[allow(unsafe_code)]
pub(super) fn verify_exact_entries(
    path: &ValidatedPath,
    dacl: *mut ACL,
    entries: &[PreparedAclEntry],
    inherited: bool,
) -> Result<(), FilesystemAclError> {
    let information = acl_information(path, dacl)?;
    let mut stack = [false; 8];
    let mut heap;
    let matched = if entries.len() <= stack.len() {
        &mut stack[..entries.len()]
    } else {
        heap = vec![false; entries.len()];
        heap.as_mut_slice()
    };
    let mismatch = |expected: &AclEntry| FilesystemAclError::AceMismatch {
        path: path.final_path().to_path_buf(),
        sid: expected.sid.clone(),
        mode: expected.mode.label(),
        expected: expected.mask,
    };
    for index in 0..information.AceCount {
        let raw = ace(path, dacl, index)?;
        let ace_size = checked_ace_size(path, dacl, &information, raw, index)?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0
            || !matches!(
                header.AceType,
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
            )
        {
            continue;
        }
        if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
            return Err(FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            });
        }
        let value = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = unsafe {
            raw.cast::<u8>()
                .add(offset_of!(ACCESS_ALLOWED_ACE, SidStart))
        }
        .cast::<c_void>();
        if !crate::acl_contract::sid_fits_ace(
            raw,
            ace_size,
            offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        ) || unsafe { IsValidSid(sid) } == 0
        {
            return Err(FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            });
        }
        let mut same_sid = None;
        let mut found = false;
        for (expected, seen) in entries.iter().zip(&mut *matched) {
            if unsafe { EqualSid(sid, expected.sid.0) } == 0 {
                continue;
            }
            if let Some(previous) = same_sid
                && !is_read_only_pair(previous, &expected.declaration)
            {
                return Err(mismatch(&expected.declaration));
            }
            same_sid = Some(&expected.declaration);
            if header.AceType != expected.declaration.mode.ace_type() {
                continue;
            }
            if *seen
                || found
                || (header.AceFlags & INHERITED_ACE as u8 != 0) != inherited
                || u32::from(header.AceFlags & !(INHERITED_ACE as u8))
                    != expected.declaration.inheritance.native()
                || value.Mask != expected.declaration.mask
            {
                return Err(mismatch(&expected.declaration));
            }
            *seen = true;
            found = true;
        }
        if let Some(expected) = same_sid.filter(|_| !found) {
            return Err(mismatch(expected));
        }
    }
    if let Some(index) = matched.iter().position(|seen| !*seen) {
        return Err(mismatch(&entries[index].declaration));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(super) fn verify_sid_absent(
    path: &ValidatedPath,
    dacl: *mut ACL,
    sid: &LocalSid,
) -> Result<(), FilesystemAclError> {
    let information = acl_information(path, dacl)?;
    for index in 0..information.AceCount {
        let raw = ace(path, dacl, index)?;
        let size = checked_ace_size(path, dacl, &information, raw, index)?;
        let bytes = unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), size) };
        if contains_bytes(bytes, sid.bytes()) {
            return Err(FilesystemAclError::AceMismatch {
                path: path.final_path().to_path_buf(),
                sid: "profile guard".to_string(),
                mode: "removed",
                expected: 0,
            });
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(super) fn acl_information(
    path: &ValidatedPath,
    dacl: *mut ACL,
) -> Result<ACL_SIZE_INFORMATION, FilesystemAclError> {
    let mut information = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut information).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(FilesystemAclError::AclInspect {
            path: path.final_path().to_path_buf(),
            code: unsafe { GetLastError() },
        });
    }
    Ok(information)
}

#[allow(unsafe_code)]
fn checked_ace_size(
    path: &ValidatedPath,
    dacl: *mut ACL,
    information: &ACL_SIZE_INFORMATION,
    raw: *mut c_void,
    index: u32,
) -> Result<usize, FilesystemAclError> {
    let acl_start = dacl as usize;
    let acl_end = acl_start
        .checked_add(information.AclBytesInUse as usize)
        .ok_or_else(|| FilesystemAclError::MalformedAce {
            path: path.final_path().to_path_buf(),
            index,
        })?;
    let ace_start = raw as usize;
    let header_end = ace_start
        .checked_add(size_of::<ACE_HEADER>())
        .ok_or_else(|| FilesystemAclError::MalformedAce {
            path: path.final_path().to_path_buf(),
            index,
        })?;
    if !ace_start.is_multiple_of(align_of::<ACE_HEADER>())
        || ace_start < acl_start
        || header_end > acl_end
    {
        return Err(FilesystemAclError::MalformedAce {
            path: path.final_path().to_path_buf(),
            index,
        });
    }
    let ace_size = unsafe { (*raw.cast::<ACE_HEADER>()).AceSize as usize };
    let ace_end =
        ace_start
            .checked_add(ace_size)
            .ok_or_else(|| FilesystemAclError::MalformedAce {
                path: path.final_path().to_path_buf(),
                index,
            })?;
    if ace_size < size_of::<ACE_HEADER>() || ace_end > acl_end {
        return Err(FilesystemAclError::MalformedAce {
            path: path.final_path().to_path_buf(),
            index,
        });
    }
    Ok(ace_size)
}

#[allow(unsafe_code)]
pub(super) fn ace(
    path: &ValidatedPath,
    dacl: *mut ACL,
    index: u32,
) -> Result<*mut c_void, FilesystemAclError> {
    let mut raw = std::ptr::null_mut();
    if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
        return Err(FilesystemAclError::AceRead {
            path: path.final_path().to_path_buf(),
            index,
            code: unsafe { GetLastError() },
        });
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::super::WRITE_ALLOW_MASK;
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    #[test]
    fn shared_trustee_requires_the_exact_read_only_pair() {
        let read = AclEntry::allow("policy", READ_ALLOW_MASK);
        let deny = AclEntry::deny("policy", FILE_POLICY_WRITE_DENY_MASK);
        assert!(is_read_only_pair(&read, &deny));
        assert!(is_read_only_pair(&deny, &read));
        assert!(!is_read_only_pair(&read, &read));
        assert!(!is_read_only_pair(&deny, &deny));
        assert!(!is_read_only_pair(
            &read,
            &AclEntry::deny("policy", FILE_ALL_ACCESS)
        ));
        assert!(!is_read_only_pair(
            &AclEntry::allow("policy", WRITE_ALLOW_MASK),
            &deny
        ));
        let mut exact = deny;
        exact.inheritance = AclInheritance::Exact;
        assert!(!is_read_only_pair(&read, &exact));
    }
}
