// SPDX-License-Identifier: Apache-2.0

//! Selective cleanup uses the policy trustees in each journaled DACL as a
//! sparse object index. Only the last owner can retire a trustee. Never use
//! a path prefix to decide ownership or a cached descriptor to authorize a write.

#[path = "maintenance.rs"]
mod maintenance;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::mem::{offset_of, size_of};

use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACL};

use super::cleanup::Cleanup;
use super::recovery::{recover_pending_acl_mutation, recover_pending_inherited_acl_release};
use super::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FilesystemAclEnforcement, FilesystemAclError,
    FilesystemAuthorities, LocalSid, SecurityDescriptor, apply_persisted_dacl, persisted_identity,
    recovery,
};

use crate::capability::state::{
    CapabilityState, CapabilityStateError, ManagedAclObject, PersistedDacl, PersistedFileIdentity,
};
use crate::capability::state_runtime::AclMutationRecovery;
use crate::capability::store::{CapabilityStateSession, CapabilityStateStore};
use crate::filesystem::path::ValidatedPath;

struct Trustees {
    retired: HashSet<Vec<u8>>,
    live: HashSet<Vec<u8>>,
    group: Vec<u8>,
    base: Vec<u8>,
}

#[derive(Default)]
struct Plan {
    restore: HashSet<PersistedFileIdentity>,
    shared: Vec<(ManagedAclObject, PersistedDacl)>,
}

enum Change {
    Keep,
    Restore,
    Reduce(PersistedDacl),
}

impl Trustees {
    fn new(
        state: &CapabilityState,
        group: &str,
        remove: impl Fn(&crate::capability::state::ProjectUse) -> bool,
    ) -> Result<Self, FilesystemAclError> {
        let base = state.read_base_sid()?;
        let mut retired = HashSet::new();
        let mut live = HashSet::new();
        let mut profiles = BTreeSet::new();
        let mut removed = BTreeSet::new();
        for project in &state.projects {
            let (_, id) =
                FilesystemAuthorities::file_identity(&base, &project.package, project.capability)?;
            let sid = LocalSid::parse("file policy", &id)?.bytes().to_vec();
            if remove(project) {
                retired.insert(sid);
                removed.insert(&project.profile);
            } else {
                live.insert(sid);
                profiles.insert(&project.profile);
            }
        }
        for entry in &state.entries {
            let sid = LocalSid::parse("profile", &entry.sid)?.bytes().to_vec();
            if profiles.contains(&entry.profile_sha256) {
                live.insert(sid);
            } else if removed.contains(&entry.profile_sha256) {
                retired.insert(sid);
            } else {
                return Err(FilesystemAclError::UnassignedProject);
            }
        }
        retired.retain(|sid| !live.contains(sid));
        Ok(Self {
            retired,
            live,
            group: LocalSid::parse("sandbox group", group)?.bytes().to_vec(),
            base: LocalSid::parse("read base", &base)?.bytes().to_vec(),
        })
    }

    fn project(
        &self,
        original: &PersistedDacl,
        current: &PersistedDacl,
    ) -> Result<Change, FilesystemAclError> {
        let mut affected = false;
        let mut shared = false;
        let mut mask = 0;
        let entries = aces(current)?;
        for entry in &entries {
            let Some(sid) = trustee(entry) else { continue };
            affected |= self.retired.contains(sid);
            if self.live.contains(sid) {
                shared = true;
                if entry[0] == ACCESS_ALLOWED_ACE_TYPE {
                    mask |= u32::from_le_bytes(
                        entry[4..8]
                            .try_into()
                            .map_err(|_| CapabilityStateError::InvalidDacl)?,
                    );
                }
            }
        }
        if !affected {
            return Ok(Change::Keep);
        }
        if !shared {
            return Ok(Change::Restore);
        }
        // A protected descriptor can be reduced without taking new inheritance.
        // Never strip an ACE that belonged to the original owner.
        if !current.protected
            || aces(original)?
                .iter()
                .filter_map(|e| trustee(e))
                .any(|sid| self.retired.contains(sid) || sid == self.group || sid == self.base)
        {
            return Err(FilesystemAclError::UnassignedProject);
        }
        let mut bytes = current.bytes[..size_of::<ACL>()].to_vec();
        let mut count = 0u16;
        for entry in entries {
            let offset = bytes.len();
            if let Some(sid) = trustee(entry) {
                if self.retired.contains(sid) {
                    continue;
                }
                if (sid == self.group || sid == self.base) && entry[0] == ACCESS_ALLOWED_ACE_TYPE {
                    if mask == 0 {
                        continue;
                    }
                    let old = u32::from_le_bytes(
                        entry[4..8]
                            .try_into()
                            .map_err(|_| CapabilityStateError::InvalidDacl)?,
                    );
                    bytes.extend_from_slice(entry);
                    bytes[offset + 4..offset + 8].copy_from_slice(&(old & mask).to_le_bytes());
                    count += 1;
                    continue;
                }
            }
            bytes.extend_from_slice(entry);
            count += 1;
        }
        let size = u16::try_from(bytes.len()).map_err(|_| CapabilityStateError::InvalidDacl)?;
        bytes[2..4].copy_from_slice(&size.to_le_bytes());
        bytes[4..6].copy_from_slice(&count.to_le_bytes());
        Ok(Change::Reduce(PersistedDacl::new(bytes, true)?))
    }
}

impl Plan {
    fn new(
        state: &CapabilityState,
        group: &str,
        key: &PersistedFileIdentity,
    ) -> Result<Self, FilesystemAclError> {
        if state.unassigned
            || state.pending_acl_mutation.is_some()
            || state.pending_inherited_acl_release.is_some()
            || state.pending_materialization.is_some()
            || state.pending_materialization_removal.is_some()
            || !state.named_pipe_acls.is_empty()
            || !state.projects.iter().any(|p| &p.identity == key)
        {
            return Err(FilesystemAclError::UnassignedProject);
        }
        let trustees = Trustees::new(state, group, |p| &p.identity == key)?;
        let mut plan = Self::default();
        let mut changes = HashMap::new();
        for item in state.acl_objects.paths.values() {
            // The descriptor pool interns equal pairs. Compare by value even on a collision.
            let pair = (
                item.original.bytes.as_ref(),
                item.current.bytes.as_ref(),
                item.current.protected,
            );
            let change = match changes.entry(pair) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(trustees.project(&item.original, &item.current)?)
                }
            };
            match change {
                Change::Keep => {}
                Change::Restore => {
                    plan.restore.insert(item.identity.clone());
                }
                Change::Reduce(after) => plan.shared.push((item.clone(), after.clone())),
            }
        }
        // A surviving child must be able to resume inheritance from its original parent.
        for item in state.acl_objects.paths.values() {
            if let Some(parent) = &item.restore_parent
                && plan.restore.contains(&parent.identity) != plan.restore.contains(&item.identity)
            {
                return Err(FilesystemAclError::UnassignedProject);
            }
        }
        Ok(plan)
    }
}

impl FilesystemAclEnforcement {
    pub(crate) fn prune(
        store: &CapabilityStateStore,
        image: CapabilityState,
        group: &str,
        project: Option<&str>,
        dry_run: bool,
    ) -> Result<(usize, usize), FilesystemAclError> {
        let count = image.acl_objects.paths.len();
        if let Some(id) = project {
            let project = image
                .projects
                .iter()
                .find(|p| project_id(&p.identity) == id)
                .ok_or(FilesystemAclError::UnknownProject)?;
            if image.unassigned {
                return Err(FilesystemAclError::UnassignedProject);
            }
            let key = project.identity.clone();
            if image.projects.iter().any(|p| p.identity != key) {
                if dry_run {
                    let plan = Plan::new(&image, group, &key)?;
                    return Ok((plan.restore.len(), plan.shared.len()));
                }
                drop(image);
                let mut state = store.begin()?;
                recover_pending_acl_mutation(&mut state)?;
                recover_pending_inherited_acl_release(&mut state)?;
                let plan = Plan::new(state.metadata(), group, &key)?;
                let counts = (plan.restore.len(), plan.shared.len());
                for (object, after) in plan.shared {
                    reduce(&mut state, &object, after)?;
                }
                recovery::restore_selected(
                    &mut state,
                    |identity| plan.restore.contains(identity),
                    &mut Cleanup::Prune(group),
                )?;
                state.forget_projects(Some(key))?;
                state.finish()?;
                return Ok(counts);
            }
        }
        drop(image);
        if !dry_run {
            Cleanup::Prune(group).run(store)?;
        }
        Ok((count, 0))
    }
}

pub(crate) fn project_id(identity: &PersistedFileIdentity) -> String {
    identity.key().iter().map(|b| format!("{b:02x}")).collect()
}

fn trustee(entry: &[u8]) -> Option<&[u8]> {
    if matches!(entry[0], ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE) {
        entry.get(offset_of!(ACCESS_ALLOWED_ACE, SidStart)..)
    } else {
        None
    }
}

fn aces(descriptor: &PersistedDacl) -> Result<Vec<&[u8]>, CapabilityStateError> {
    descriptor.validate()?;
    let bytes = descriptor.bytes.as_ref();
    let count = u16::from_le_bytes([bytes[4], bytes[5]]);
    let mut rest = &bytes[size_of::<ACL>()..];
    let mut entries = Vec::new();
    for _ in 0..count {
        let header = rest.get(..4).ok_or(CapabilityStateError::InvalidDacl)?;
        let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if size < 4 || size > rest.len() {
            return Err(CapabilityStateError::InvalidDacl);
        }
        entries.push(&rest[..size]);
        rest = &rest[size..];
    }
    Ok(entries)
}

fn reduce(
    state: &mut CapabilityStateSession<'_>,
    item: &ManagedAclObject,
    after: PersistedDacl,
) -> Result<(), FilesystemAclError> {
    let path = ValidatedPath::open_for_acl(&item.path)?;
    let mismatch = || FilesystemAclError::DescriptorSnapshotMismatch {
        path: item.path.clone(),
    };
    if persisted_identity(&path) != item.identity
        || SecurityDescriptor::read(&path)?.snapshot(&path)? != item.current
    {
        return Err(mismatch());
    }
    state.begin_acl_mutation(
        item.path.clone(),
        item.identity.clone(),
        item.current.clone(),
        after.clone(),
    )?;
    apply_persisted_dacl(&path, &after)?;
    let actual = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if actual != after
        || state.confirm_verified_acl(&path, &item.identity, &actual)? != AclMutationRecovery::Next
    {
        return Err(mismatch());
    }
    Ok(())
}
