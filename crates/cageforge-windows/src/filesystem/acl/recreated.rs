// SPDX-License-Identifier: Apache-2.0

//! Uninstall-only revocation for a regular file that copied the exact
//! protected read ACL of a deleted file. Never restore by pathname.

use std::collections::BTreeSet;
use std::mem::size_of;

use cageforge_path::paths_equal;
use windows_sys::Win32::Security::{ACL, INHERITED_ACE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

use super::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, AclRestoreOutcome, FilesystemAclError,
    LocalSid, READ_ALLOW_MASK, SUBTREE_INHERITANCE, SecurityDescriptor, apply_persisted_dacl, ntfs,
    persisted_identity,
};
use crate::account_identity::ManagedAccountNames;
use crate::capability::state::{ManagedAclObject, PersistedDacl, PersistedFileIdentity};
use crate::capability::state_runtime::CapabilityStateTransitionError;
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::ValidatedPath;

pub(super) fn revoke_copied_reads(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    file: &ValidatedPath,
    identity: &PersistedFileIdentity,
) -> Result<AclRestoreOutcome, FilesystemAclError> {
    let mismatch = || CapabilityStateTransitionError::AclObjectIdentityMismatch {
        path: object.path().to_owned(),
    };
    let parent = state.managed_ancestor(object.path()).ok_or_else(mismatch)?;
    if object.restore_parent().is_some()
        || parent.restore_parent().is_some()
        || object.path().parent() != Some(parent.path())
        || file.final_path().as_os_str() != object.path().as_os_str()
        || file.is_directory()
        || !single_link(file)
        || identity.volume_serial_number != object.identity().volume_serial_number
        || identity.volume_serial_number != parent.identity().volume_serial_number
        || state.managed_identity(identity).is_some()
        || state.materialized_objects().iter().any(|item| {
            paths_equal(item.path(), parent.path())
                || paths_equal(item.path(), object.path())
                || paths_equal(item.marker_path(), object.path())
                || item.identity() == identity
                || item.marker_identity() == identity
        })
        || !ntfs::confirmed_deleted(object)
    {
        return Err(mismatch().into());
    }

    let directory = ValidatedPath::open_for_acl(parent.path())?;
    let owner = LocalSid::parse("setup owner", state.owner_sid())?;
    let parent_acl = SecurityDescriptor::read(&directory)?;
    let parent_before = parent_acl.snapshot(&directory)?;
    if !directory.is_fixed_directory()
        || directory.final_path().as_os_str() != parent.path().as_os_str()
        || &persisted_identity(&directory) != parent.identity()
        || &parent_before != parent.current()
        || parent_acl.verify_owner(&directory, &owner).is_err()
    {
        return Err(mismatch().into());
    }

    let names = ManagedAccountNames::for_owner(state.owner_sid());
    let group = crate::win::account_sid(&names.group).map_err(|_| mismatch())?;
    let group = LocalSid::parse("setup group", &group)?;
    let base = LocalSid::parse("read authority", &state.read_base_sid()?)?;
    let (package, after) =
        read_delta(object, 0, group.bytes(), base.bytes()).ok_or_else(mismatch)?;
    let (parent_package, _) = read_delta(
        parent,
        SUBTREE_INHERITANCE as u8,
        group.bytes(),
        base.bytes(),
    )
    .ok_or_else(mismatch)?;
    if package != parent_package {
        return Err(mismatch().into());
    }
    let descriptor = SecurityDescriptor::read(file)?;
    let actual = descriptor.snapshot(file)?;
    if descriptor.verify_owner(file, &owner).is_err()
        || (&actual != object.current() && actual != after)
    {
        return Err(mismatch().into());
    }
    state.begin_read_revocation(object, identity, &after)?;
    // Recheck after flushing the intent. A retry may already see the exact
    // protected result. Never roll back by adding permissions to another ID.
    let parent_live = SecurityDescriptor::read(&directory)?;
    if parent_live.verify_owner(&directory, &owner).is_err()
        || parent_live.snapshot(&directory)? != parent_before
    {
        return Err(mismatch().into());
    }
    let live = SecurityDescriptor::read(file)?;
    if !single_link(file)
        || live.verify_owner(file, &owner).is_err()
        || live.snapshot(file)? != actual
    {
        return Err(mismatch().into());
    }
    if actual != after {
        apply_persisted_dacl(file, &after)?;
    }
    let verified = SecurityDescriptor::read(file)?;
    if verified.verify_owner(file, &owner).is_err()
        || verified.snapshot(file)? != after
        || !single_link(file)
    {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path().to_owned(),
        });
    }
    state.finish_read_revocation(object)?;
    Ok(AclRestoreOutcome::Restored)
}

#[allow(unsafe_code)]
fn single_link(file: &ValidatedPath) -> bool {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the validated handle and output buffer live through the call.
    unsafe {
        GetFileInformationByHandle(file.raw_handle(), &raw mut info) != 0
            && info.nNumberOfLinks == 1
    }
}

// Compare in order. Only explicit allow ACEs added by the read plan may
// disappear. Preserve every other byte of the protected ACEs, including denies.
fn read_delta<'a>(
    object: &'a ManagedAclObject,
    flags: u8,
    group: &[u8],
    base: &[u8],
) -> Option<(&'a [u8], PersistedDacl)> {
    let current = object.current();
    if !current.is_protected() {
        return None;
    }
    let mut retained = current.bytes().get(..size_of::<ACL>())?.to_vec();
    let entries = simple_entries(object.original())?;
    let mut original = entries.iter().copied().peekable();
    let mut package = None;
    let mut removed = BTreeSet::new();
    let mut count = 0u16;
    for entry in simple_entries(current)? {
        let sid = &entry[8..];
        if entry[1] & INHERITED_ACE as u8 != 0 {
            return None;
        }
        if original.peek().is_some_and(|prior| {
            prior[0] == entry[0]
                && prior[1] & !(INHERITED_ACE as u8) == entry[1]
                && prior[2..] == entry[2..]
        }) {
            original.next();
            retained.extend_from_slice(entry);
            count = count.checked_add(1)?;
            continue;
        }
        if entry[0] != ACCESS_ALLOWED_ACE_TYPE
            || entry[1] != flags
            || entry[4..8] != READ_ALLOW_MASK.to_le_bytes()
            || !removed.insert(sid)
        {
            return None;
        }
        if sid != group && sid != base {
            // S-1-15-2 followed by the seven AppContainer hash words.
            if !sid.starts_with(&[1, 8, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0])
                || package.replace(sid).is_some()
            {
                return None;
            }
        }
    }
    if original.next().is_some()
        || removed.len() != 3
        || count == 0
        || entries.iter().any(|entry| removed.contains(&entry[8..]))
    {
        return None;
    }
    let size = u16::try_from(retained.len()).ok()?;
    retained[2..4].copy_from_slice(&size.to_le_bytes());
    retained[4..6].copy_from_slice(&count.to_le_bytes());
    Some((package?, PersistedDacl::new(retained, true).ok()?))
}

// Reject compound/object/callback ACEs and any data beyond a standard SID.
fn simple_entries(acl: &PersistedDacl) -> Option<Vec<&[u8]>> {
    let (header, mut rest) = acl.bytes().split_at_checked(size_of::<ACL>())?;
    let count = u16::from_le_bytes(header[4..6].try_into().ok()?);
    let mut entries = Vec::new();
    for _ in 0..count {
        let size = u16::from_le_bytes(rest.get(2..4)?.try_into().ok()?);
        let (entry, tail) = rest.split_at_checked(usize::from(size))?;
        if entry.get(8) != Some(&1)
            || !matches!(entry[0], ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE)
            || entry.len() != 16 + 4 * usize::from(*entry.get(9)?)
        {
            return None;
        }
        entries.push(entry);
        rest = tail;
    }
    rest.is_empty().then_some(entries)
}

#[cfg(test)]
mod tests {
    use super::super::WRITE_ALLOW_MASK;
    use super::*;
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::DELETE;

    fn acl(entries: &[(u8, u8, u32, &[u8])], protected: bool) -> PersistedDacl {
        let mut bytes = vec![2, 0, 0, 0, entries.len() as u8, 0, 0, 0];
        for &(kind, flags, mask, sid) in entries {
            bytes.extend([kind, flags]);
            bytes.extend(((8 + sid.len()) as u16).to_le_bytes());
            bytes.extend(mask.to_le_bytes());
            bytes.extend(sid);
        }
        let size = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&size.to_le_bytes());
        PersistedDacl::new(bytes, protected).unwrap()
    }

    #[test]
    fn copied_reads_preserve_denies_and_reject_other_deltas() {
        let group = LocalSid::parse("group", "S-1-5-21-1-2-3-1001").unwrap();
        let base = LocalSid::parse("base", "S-1-5-21-1-2-3-1002").unwrap();
        let package = LocalSid::parse("package", "S-1-15-2-1-2-3-4-5-6-7").unwrap();
        let other = LocalSid::parse("other", "S-1-5-18").unwrap();
        let deny = (ACCESS_DENIED_ACE_TYPE, 0, DELETE, other.bytes());
        let inherited = (
            ACCESS_DENIED_ACE_TYPE,
            INHERITED_ACE as u8,
            DELETE,
            other.bytes(),
        );
        let allow = |sid| (ACCESS_ALLOWED_ACE_TYPE, 0, READ_ALLOW_MASK, sid);
        let entries = [
            deny,
            allow(group.bytes()),
            allow(base.bytes()),
            allow(package.bytes()),
        ];
        let mut object = ManagedAclObject {
            path: PathBuf::from(r"C:\cache\index"),
            identity: PersistedFileIdentity::new(4, [1; 16]),
            original: acl(&[inherited], false),
            current: acl(&entries, true),
            restore_parent: None,
        };
        let cleaned = |object: &ManagedAclObject| {
            read_delta(object, 0, group.bytes(), base.bytes()).map(|(_, after)| after)
        };
        assert_eq!(cleaned(&object), Some(acl(&[deny], true)));
        for unexpected in [
            (ACCESS_DENIED_ACE_TYPE, 0, READ_ALLOW_MASK, package.bytes()),
            (
                ACCESS_ALLOWED_ACE_TYPE,
                0,
                WRITE_ALLOW_MASK,
                package.bytes(),
            ),
            (ACCESS_ALLOWED_ACE_TYPE, 1, READ_ALLOW_MASK, package.bytes()),
            allow(other.bytes()),
            allow(group.bytes()),
        ] {
            let mut changed = entries;
            changed[3] = unexpected;
            object.current = acl(&changed, true);
            assert_eq!(cleaned(&object), None);
        }
        object.current = acl(&entries, false);
        assert_eq!(cleaned(&object), None);
        object.current = acl(&entries[1..], true);
        assert_eq!(cleaned(&object), None);
        object.original = acl(&[inherited, allow(group.bytes())], true);
        object.current = acl(&entries, true);
        assert_eq!(cleaned(&object), None);
    }
}
