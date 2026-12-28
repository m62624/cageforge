// SPDX-License-Identifier: Apache-2.0

//! Uninstall-only checks for replacements. Never restore by pathname.
//! Separate untouched private objects from files with copied read grants.

use std::collections::{BTreeSet, HashSet};
use std::mem::size_of;
use std::path::Path;

use cageforge_path::paths_equal;
use windows_sys::Win32::Security::{ACL, INHERITED_ACE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

use super::cleanup::Cleanup;
use super::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, AclRestoreOutcome, FilesystemAclError,
    FilesystemAuthorities, LocalSid, READ_ALLOW_MASK, SUBTREE_INHERITANCE, SecurityDescriptor,
    apply_persisted_dacl, ntfs, persisted_identity,
};
use crate::capability::state::{
    CapabilityRole, CapabilityState, ManagedAclObject, PersistedDacl, PersistedFileIdentity,
};
use crate::capability::state_runtime::CapabilityStateTransitionError;
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::{PathBuffers, ValidatedPath};
use crate::filesystem::plan::legacy_read_digests;

#[derive(Debug, Default, PartialEq, Eq)]
struct ReadGrants<'a> {
    package: Option<&'a [u8]>,
    capability: Option<&'a [u8]>,
}

impl ReadGrants<'_> {
    // Offline uses a package. Direct and Proxy use a named file capability.
    // A capability SID prefix alone never proves that Cageforge added it.
    fn verified(
        &self,
        state: &CapabilityState,
        parent: &ManagedAclObject,
        base: &str,
    ) -> Result<bool, FilesystemAclError> {
        if self.capability.is_none() {
            return Ok(self.package.is_some());
        }
        self.matches_recorded_policy(state, parent.path(), parent.identity(), base)
    }

    // Without a parent ACL record even an Offline package needs an
    // independent proof. An imported profile guard binds the exact old
    // read-root policy. Modern project records also bind the directory ID.
    fn matches_recorded_policy(
        &self,
        state: &CapabilityState,
        root: &Path,
        identity: &PersistedFileIdentity,
        base: &str,
    ) -> Result<bool, FilesystemAclError> {
        for project in &state.projects {
            if project.capability == self.capability.is_some()
                && &project.identity == identity
                && paths_equal(&project.root, root)
                && self.matches_policy(base, &project.package)?
            {
                return Ok(true);
            }
        }
        if state.unassigned
            && let Some((profile, package)) = legacy_read_digests(root)
            && state.entries.iter().any(|entry| {
                entry.role == CapabilityRole::ProfileGuard && entry.profile_sha256 == profile
            })
        {
            return self.matches_policy(base, &package);
        }
        Ok(false)
    }

    fn matches_policy(&self, base: &str, policy: &str) -> Result<bool, FilesystemAclError> {
        if let Some(capability) = self.capability {
            let (_, sid) = FilesystemAuthorities::file_identity(base, policy, true)?;
            if capability != LocalSid::parse("file capability", &sid)?.bytes() {
                return Ok(false);
            }
        }
        if let Some(package) = self.package {
            let (_, sid) = FilesystemAuthorities::file_identity(base, policy, false)?;
            return Ok(package == LocalSid::parse("package", &sid)?.bytes());
        }
        Ok(self.capability.is_some())
    }
}

pub(super) fn recover_replacement(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    file: &ValidatedPath,
    identity: &PersistedFileIdentity,
    non_recursive: &mut HashSet<PersistedFileIdentity>,
    cleanup: &Cleanup<'_>,
) -> Result<AclRestoreOutcome, FilesystemAclError> {
    let mismatch = || CapabilityStateTransitionError::AclObjectIdentityMismatch {
        path: object.path().to_owned(),
    };
    let parent = state.managed_ancestor(object.path());
    if object.restore_parent().is_some()
        || file.final_path().as_os_str() != object.path().as_os_str()
        || (!file.is_directory() && !single_link(file))
        || identity.volume_serial_number != object.identity().volume_serial_number
        || state.managed_identity(identity).is_some()
        || state.materialized_objects().iter().any(|item| {
            parent.is_some_and(|parent| paths_equal(item.path(), parent.path()))
                || paths_equal(item.path(), object.path())
                || paths_equal(item.marker_path(), object.path())
                || item.identity() == identity
                || item.marker_identity() == identity
        })
        || !ntfs::confirmed_deleted(object)
    {
        return Err(mismatch().into());
    }
    let owner = LocalSid::parse("setup owner", state.owner_sid())?;
    let descriptor = SecurityDescriptor::read(file)?;
    if descriptor.verify_owner(file, &owner).is_err() {
        return Err(mismatch().into());
    }
    let actual = descriptor.snapshot(file)?;
    let group = LocalSid::parse("setup group", cleanup.group().ok_or_else(mismatch)?)?;
    let base_sid = state.read_base_sid()?;
    let base = LocalSid::parse("read authority", &base_sid)?;
    let flags = if file.is_directory() {
        SUBTREE_INHERITANCE as u8
    } else {
        0
    };
    let (grants, after) =
        read_delta(object, flags, group.bytes(), base.bytes()).ok_or_else(mismatch)?;

    // A cache can replace the whole tree. A deleted object's ACL is not
    // authority to write to its replacement, even if the path is identical.
    if !actual.is_protected() {
        if (file.is_directory() && !file.is_fixed_directory())
            || !clean_replacement(&actual, object.original(), &owner)?
        {
            return Err(mismatch().into());
        }
        let live = SecurityDescriptor::read(file)?;
        if live.verify_owner(file, &owner).is_err()
            || live.snapshot(file)? != actual
            || (!file.is_directory() && !single_link(file))
        {
            return Err(mismatch().into());
        }
        let mut ancestor = parent;
        while let Some(row) = ancestor {
            if row.restore_parent().is_some() {
                return Err(mismatch().into());
            }
            if !non_recursive.insert(row.identity().clone()) {
                break;
            }
            ancestor = state.managed_ancestor(row.path());
        }
        // Keep the evidence that forbids propagation until every managed
        // ancestor has actually been restored, even across archived retries.
        if cleanup.is_uninstall()
            && let Some(row) = parent
        {
            return Ok(AclRestoreOutcome::WaitForParent(row.identity().clone()));
        }
        state.retire_deleted_acl(object)?;
        return Ok(AclRestoreOutcome::Restored);
    }

    // Only a protected file carrying the exact copied read grants can
    // be changed. Never fall back to policy matching for a drifted record.
    let root = object.path().parent().ok_or_else(mismatch)?;
    if file.is_directory() || (&actual != object.current() && actual != after) {
        return Err(mismatch().into());
    }
    let directory = if parent.is_some() {
        ValidatedPath::open_for_acl(root)?
    } else {
        ValidatedPath::open_for_acl_inspection(root)?
    };
    let parent_id = persisted_identity(&directory);
    let parent_acl = SecurityDescriptor::read(&directory)?;
    let parent_before = parent_acl.snapshot(&directory)?;
    if !directory.is_fixed_directory()
        || directory.final_path().as_os_str() != root.as_os_str()
        || parent_id.volume_serial_number != identity.volume_serial_number
        || parent_acl.verify_owner(&directory, &owner).is_err()
    {
        return Err(mismatch().into());
    }
    if let Some(parent) = parent {
        if parent.restore_parent().is_some()
            || root.as_os_str() != parent.path().as_os_str()
            || &parent_id != parent.identity()
            || &parent_before != parent.current()
        {
            return Err(mismatch().into());
        }
        let (parent_grants, _) = read_delta(
            parent,
            SUBTREE_INHERITANCE as u8,
            group.bytes(),
            base.bytes(),
        )
        .ok_or_else(mismatch)?;
        if grants != parent_grants || !grants.verified(state.metadata(), parent, &base_sid)? {
            return Err(mismatch().into());
        }
    } else if !cleanup.is_uninstall()
        || state.managed_identity(&parent_id).is_some()
        || state.materialized_objects().iter().any(|item| {
            item.identity() == &parent_id
                || item.marker_identity() == &parent_id
                || paths_equal(item.path(), root)
                || paths_equal(item.marker_path(), root)
        })
        || !grants.matches_recorded_policy(state.metadata(), root, &parent_id, &base_sid)?
    {
        return Err(mismatch().into());
    }
    state.begin_read_revocation(object, identity, &after)?;
    let mut revoke = || -> Result<_, FilesystemAclError> {
        // Recheck after flushing the intent. A retry may already see the exact
        // protected result. Never roll back by adding permissions to another ID.
        let parent_live = SecurityDescriptor::read(&directory)?;
        if !directory.is_current_directory()?
            || parent_live.verify_owner(&directory, &owner).is_err()
            || parent_live.snapshot(&directory)? != parent_before
        {
            return Err(mismatch().into());
        }
        let live = SecurityDescriptor::read(file)?;
        let mut buffers = PathBuffers::default();
        if !file.is_current_leaf(&mut buffers)?
            || !single_link(file)
            || live.verify_owner(file, &owner).is_err()
            || live.snapshot(file)? != actual
        {
            return Err(mismatch().into());
        }
        if actual != after {
            apply_persisted_dacl(file, &after)?;
        }
        let verified = SecurityDescriptor::read(file)?;
        if !file.is_current_leaf(&mut buffers)?
            || verified.verify_owner(file, &owner).is_err()
            || verified.snapshot(file)? != after
            || !single_link(file)
        {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: object.path().to_owned(),
            });
        }
        state.finish_read_revocation(object)?;
        Ok(AclRestoreOutcome::Restored)
    };
    // No further journal record may follow an unresolved revocation.
    revoke().map_err(|source| FilesystemAclError::InterruptedReadRevocation {
        source: Box::new(source),
    })
}

// SetSecurityInfo on a parent would also give its original inheritable
// entries to an unrelated replacement. Before and after restoring only the
// parent, check that no sibling depends on propagation to revoke our grants.
pub(super) fn verify_independent_children(
    state: &CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    directory: &ValidatedPath,
    group_sid: Option<&str>,
) -> Result<(), FilesystemAclError> {
    let mismatch = || CapabilityStateTransitionError::AclObjectIdentityMismatch {
        path: object.path().to_owned(),
    };
    if !directory.is_fixed_directory()
        || directory.final_path().as_os_str() != object.path().as_os_str()
    {
        return Err(mismatch().into());
    }
    let group = LocalSid::parse("setup group", group_sid.ok_or_else(mismatch)?)?;
    let base = LocalSid::parse("read authority", &state.read_base_sid()?)?;
    let (grants, _) = read_delta(
        object,
        SUBTREE_INHERITANCE as u8,
        group.bytes(),
        base.bytes(),
    )
    .ok_or_else(mismatch)?;
    let added = [
        Some(group.bytes()),
        Some(base.bytes()),
        grants.package,
        grants.capability,
    ];
    let enumerate = |source| FilesystemAclError::Enumerate {
        path: object.path().to_owned(),
        source,
    };
    for entry in std::fs::read_dir(object.path()).map_err(enumerate)? {
        let child = entry.map_err(enumerate)?.path();
        let pinned = ValidatedPath::open_for_acl_inspection(&child)?;
        if pinned.final_path().as_os_str() != child.as_os_str() {
            return Err(mismatch().into());
        }
        let dacl = SecurityDescriptor::read(&pinned)?.snapshot(&pinned)?;
        if !dacl.is_protected()
            && simple_entries(&dacl)
                .ok_or_else(mismatch)?
                .iter()
                .any(|entry| added.contains(&Some(&entry[8..])))
        {
            return Err(mismatch().into());
        }
    }
    Ok(())
}

// Use the pinned kernel handle for both the write and any rollback. The
// file-object setter recursively adjusts even children with no managed ACEs.
#[allow(unsafe_code)]
pub(super) fn apply_directory_only(
    directory: &ValidatedPath,
    descriptor: &PersistedDacl,
) -> Result<(), FilesystemAclError> {
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, InitializeSecurityDescriptor, SE_DACL_AUTO_INHERIT_REQ,
        SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR, SetKernelObjectSecurity,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    };
    let acl = super::OwnedAclBuffer::from_persisted(descriptor);
    let mut sd = SECURITY_DESCRIPTOR::default();
    let ptr = (&raw mut sd).cast();
    let flags = SE_DACL_AUTO_INHERITED
        | SE_DACL_AUTO_INHERIT_REQ
        | if descriptor.is_protected() {
            SE_DACL_PROTECTED
        } else {
            0
        };
    // SAFETY: the aligned ACL, descriptor and verified handle live throughout.
    let ok = unsafe {
        InitializeSecurityDescriptor(ptr, 1) != 0
            && SetSecurityDescriptorDacl(ptr, 1, acl.as_ptr(), 0) != 0
            && SetSecurityDescriptorControl(ptr, flags, flags) != 0
            && SetKernelObjectSecurity(directory.raw_handle(), DACL_SECURITY_INFORMATION, ptr) != 0
    };
    if !ok {
        return Err(FilesystemAclError::AclApply {
            path: directory.final_path().to_path_buf(),
            code: unsafe { windows_sys::Win32::Foundation::GetLastError() },
        });
    }
    Ok(())
}

// read_delta has already proved that the original contains none of
// the added trustees. Other ACLs must contain only private local grants.
fn clean_replacement(
    actual: &PersistedDacl,
    original: &PersistedDacl,
    owner: &LocalSid,
) -> Result<bool, FilesystemAclError> {
    if actual.is_protected() {
        return Ok(false);
    }
    if actual == original {
        return Ok(true);
    }
    let system = LocalSid::parse("Local System", "S-1-5-18")?;
    let admins = LocalSid::parse("Administrators", "S-1-5-32-544")?;
    let trusted = [owner.bytes(), system.bytes(), admins.bytes()];
    Ok(simple_entries(actual).is_some_and(|entries| {
        !entries.is_empty()
            && entries.iter().all(|entry| {
                entry[0] == ACCESS_ALLOWED_ACE_TYPE
                    && entry[1] & !(SUBTREE_INHERITANCE as u8) == 0
                    && trusted.contains(&&entry[8..])
            })
    }))
}

#[allow(unsafe_code)]
pub(super) fn single_link(file: &ValidatedPath) -> bool {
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
) -> Option<(ReadGrants<'a>, PersistedDacl)> {
    let current = object.current();
    if !current.is_protected() {
        return None;
    }
    let mut retained = current.bytes().get(..size_of::<ACL>())?.to_vec();
    let entries = simple_entries(object.original())?;
    let mut original = entries.iter().copied().peekable();
    let mut grants = ReadGrants::default();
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
            let slot = match sid {
                // S-1-15-2-... or S-1-15-3-1024-... . Verify the policy separately.
                [1, 8, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, ..] => &mut grants.package,
                [1, 10, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 0, 4, 0, 0, ..] => &mut grants.capability,
                _ => return None,
            };
            if slot.replace(sid).is_some() {
                return None;
            }
        }
    }
    if original.next().is_some()
        || !removed.contains(group)
        || !removed.contains(base)
        || grants == ReadGrants::default()
        || count == 0
        || entries.iter().any(|entry| removed.contains(&entry[8..]))
    {
        return None;
    }
    let size = u16::try_from(retained.len()).ok()?;
    retained[2..4].copy_from_slice(&size.to_le_bytes());
    retained[4..6].copy_from_slice(&count.to_le_bytes());
    Some((grants, PersistedDacl::new(retained, true).ok()?))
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
    fn clean_replacements_exclude_inherited_or_partial_grants() {
        let owner = LocalSid::parse("owner", "S-1-5-21-1-2-3-1000").unwrap();
        let system = LocalSid::parse("system", "S-1-5-18").unwrap();
        let admins = LocalSid::parse("admins", "S-1-5-32-544").unwrap();
        let package = LocalSid::parse("package", "S-1-15-2-1-2-3-4-5-6-7").unwrap();
        let allow = |flags, sid| (ACCESS_ALLOWED_ACE_TYPE, flags, READ_ALLOW_MASK, sid);
        let original = acl(&[allow(INHERITED_ACE as u8, owner.bytes())], false);
        let accepts = |dacl| clean_replacement(&dacl, &original, &owner).unwrap();
        assert!(accepts(original.clone()));
        for flags in [0, SUBTREE_INHERITANCE as u8] {
            let mut entries = vec![
                allow(flags, owner.bytes()),
                allow(flags, system.bytes()),
                allow(flags, admins.bytes()),
            ];
            assert!(accepts(acl(&entries, false)));
            assert!(!accepts(acl(&entries, true)));
            entries.push(allow(flags, package.bytes()));
            assert!(!accepts(acl(&entries, false)));
        }
        assert!(!accepts(acl(
            &[allow(INHERITED_ACE as u8, system.bytes())],
            false
        )));
    }

    #[test]
    fn network_reads_require_the_journaled_profile_and_the_exact_policy_sids() {
        let mut state: CapabilityState = serde_json::from_value(serde_json::json!({
            "version": 1, "namespace_sid": "S-1-5-21-1-2-3-4",
            "entries": [], "acl_objects": [], "materialized_objects": []
        }))
        .unwrap();
        let base_sid = state.read_base_sid().unwrap();
        let root = PathBuf::from(r"C:\project");
        let (profile, policy) = legacy_read_digests(&root).unwrap();
        let identity = |named| {
            let (_, sid) = FilesystemAuthorities::file_identity(&base_sid, &policy, named).unwrap();
            LocalSid::parse("policy", &sid).unwrap()
        };
        let package = identity(false);
        let capability = identity(true);
        let base = LocalSid::parse("base", &base_sid).unwrap();
        let group = LocalSid::parse("group", "S-1-5-21-1-2-3-1001").unwrap();
        let owner = LocalSid::parse("system", "S-1-5-18").unwrap();
        let allow = |sid| (ACCESS_ALLOWED_ACE_TYPE, 0, READ_ALLOW_MASK, sid);
        let mut parent = ManagedAclObject {
            path: root.clone(),
            identity: PersistedFileIdentity::new(4, [1; 16]),
            original: acl(&[allow(owner.bytes())], true),
            current: acl(&[], true),
            restore_parent: None,
        };
        state
            .ensure_authority(&profile, CapabilityRole::ProfileGuard, root.clone())
            .unwrap();
        for mixed in [false, true] {
            let mut entries = vec![
                allow(owner.bytes()),
                allow(group.bytes()),
                allow(base.bytes()),
                allow(capability.bytes()),
            ];
            if mixed {
                entries.push(allow(package.bytes()));
            }
            parent.current = acl(&entries, true);
            let (grants, retained) = read_delta(&parent, 0, group.bytes(), base.bytes()).unwrap();
            assert_eq!(&retained, parent.original());
            assert!(grants.verified(&state, &parent, &base_sid).unwrap());
            assert!(!grants.matches_policy(&base_sid, &"b".repeat(64)).unwrap());
            state.unassigned = false;
            assert!(!grants.verified(&state, &parent, &base_sid).unwrap());
            state.unassigned = true;
            let wrong = LocalSid::parse("other", "S-1-15-2-1-2-3-4-5-6-7").unwrap();
            let mismatched = ReadGrants {
                package: Some(wrong.bytes()),
                ..grants
            };
            assert!(!mismatched.verified(&state, &parent, &base_sid).unwrap());
            entries.push(allow(capability.bytes()));
            parent.current = acl(&entries, true);
            assert!(read_delta(&parent, 0, group.bytes(), base.bytes()).is_none());
        }
    }

    #[test]
    fn missing_parent_requires_independent_proof_even_for_an_offline_package() {
        use crate::capability::state::ProjectUse;
        let mut state: CapabilityState = serde_json::from_value(serde_json::json!({
            "version": 1, "namespace_sid": "S-1-5-21-1-2-3-4",
            "entries": [], "acl_objects": [], "materialized_objects": []
        }))
        .unwrap();
        let base = state.read_base_sid().unwrap();
        let root = PathBuf::from(r"C:\project");
        let identity = PersistedFileIdentity::new(4, [1; 16]);
        let (profile, policy) = legacy_read_digests(&root).unwrap();
        let (_, package) = FilesystemAuthorities::file_identity(&base, &policy, false).unwrap();
        let sid = LocalSid::parse("package", &package).unwrap();
        let grants = ReadGrants {
            package: Some(sid.bytes()),
            capability: None,
        };
        let accepts = |state: &CapabilityState, root: &Path, identity: &PersistedFileIdentity| {
            grants
                .matches_recorded_policy(state, root, identity, &base)
                .unwrap()
        };
        assert!(!accepts(&state, &root, &identity));
        state
            .ensure_authority(&profile, CapabilityRole::ProfileGuard, root.clone())
            .unwrap();
        assert!(accepts(&state, &root, &identity));
        assert!(!accepts(&state, &root.join("other"), &identity));
        state.unassigned = false;
        assert!(!accepts(&state, &root, &identity));
        state.projects.push(ProjectUse {
            profile,
            root: root.clone(),
            package: policy,
            capability: false,
            identity: identity.clone(),
        });
        assert!(accepts(&state, &root, &identity));
        assert!(!accepts(
            &state,
            &root,
            &PersistedFileIdentity::new(4, [2; 16])
        ));
        assert!(!accepts(&state, &root.join("other"), &identity));
        state.projects[0].capability = true;
        assert!(!accepts(&state, &root, &identity));
        state.projects[0].capability = false;
        state.projects[0].package = "0".repeat(64);
        assert!(!accepts(&state, &root, &identity));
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
