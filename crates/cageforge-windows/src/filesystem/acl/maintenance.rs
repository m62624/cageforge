// SPDX-License-Identifier: Apache-2.0

//! Background pruning may coincide with an unrelated session. Select an
//! entire policy under byte zero before touching any object. Directory writes
//! use the pinned kernel handle and never propagate to untracked children.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use cageforge_path::NativePathKey;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

use super::super::{
    ACCESS_ALLOWED_ACE_TYPE, FilesystemAclEnforcement, FilesystemAclError, SecurityDescriptor,
    apply_persisted_dacl, leaf_recovery::matches_leaf, ntfs, persisted_identity, recovery,
    recreated,
};
use super::{Change, Trustees, aces};
use crate::ValidatedPathError;
use crate::capability::state::{CapabilityStateError, ManagedAclObject, PersistedFileIdentity};
use crate::capability::state_runtime::{AclMutationRecovery, InheritedAclReleaseRecovery};
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::{PathBuffers, ValidatedPath};

const BATCH: usize = 1024;

struct Item {
    id: PersistedFileIdentity,
    depth: usize,
    pair: usize,
}

impl FilesystemAclEnforcement {
    // Some(n) ends this policy's pass with n outstanding records. None
    // yields after the durable prefix. A subsequent slice rechecks ownership.
    pub(crate) fn retire_unused(
        state: &mut CapabilityStateSession<'_>,
        group: &str,
        profile: &str,
        blocked: &mut HashSet<PersistedFileIdentity>,
        yield_now: &impl Fn() -> bool,
    ) -> Result<Option<usize>, FilesystemAclError> {
        let header = state.metadata();
        let defer_all = |blocked: &mut HashSet<_>| {
            blocked.extend(state.compact_records().map(|(id, ..)| id.clone()));
            Ok(Some(state.record_count().max(1)))
        };
        if header.unassigned {
            return defer_all(blocked);
        }
        let trustees = match Trustees::new(header, group, |p| p.profile == profile) {
            Ok(value) => value,
            Err(FilesystemAclError::UnassignedProject) => {
                return defer_all(blocked);
            }
            Err(error) => return Err(error),
        };
        let other_pinned = header
            .projects
            .iter()
            .any(|p| p.profile != profile && state.in_use(&p.profile));
        // Paths only exclude candidates. Actual authority comes from the
        // journal, identity and current DACL, never from a prefix match.
        let materialized = header
            .materialized_objects
            .iter()
            .map(|m| (NativePathKey::new(&m.path), ()))
            .collect();
        let mut changes = HashMap::new();
        let mut items = Vec::new();
        let mut affected = 0usize;
        let mut conflict = false;
        let mut held = HashSet::new();
        let mut shared = 0usize;
        // A descriptor slot is local to the complete, validated snapshot.
        // Inspect each DACL pair once without decoding unrelated paths.
        for (i, (id, path, pair, (original, current, parent))) in
            state.compact_records().enumerate()
        {
            if i.is_multiple_of(4096) && yield_now() {
                return Ok(None);
            }
            let change = match changes.entry(pair) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let change = match trustees.project(original, current) {
                        Ok(change) => change,
                        Err(FilesystemAclError::UnassignedProject) => {
                            return defer_all(blocked);
                        }
                        Err(error) => return Err(error),
                    };
                    if other_pinned
                        && !matches!(change, Change::Keep)
                        && (matches!(change, Change::Reduce(_))
                            || aces(current)?
                                .iter()
                                .any(|entry| entry[0] != ACCESS_ALLOWED_ACE_TYPE))
                    {
                        held.insert(pair);
                    }
                    e.insert(change)
                }
            };
            if let Some(parent) = parent
                && let Some(ancestor) = state.managed_identity(&parent.identity)
            {
                let parent_change = trustees.project(&ancestor.original, &ancestor.current)?;
                conflict |=
                    matches!(change, Change::Restore) != matches!(parent_change, Change::Restore);
            }
            if matches!(change, Change::Keep) {
                shared += 1;
                continue;
            }
            affected += 1;
            if held.contains(&pair) || overlap(path, &materialized) {
                blocked.insert(id.clone());
                continue;
            }
            if !blocked.contains(id) {
                items.push(Item {
                    id: id.clone(),
                    depth: path.components().count(),
                    pair,
                });
            }
        }
        if conflict || header.projects.iter().all(|p| p.profile == profile) && shared != 0 {
            blocked.extend(items.into_iter().map(|item| item.id));
            if affected == 0 {
                return defer_all(blocked);
            }
            return Ok(Some(affected));
        }
        // A protected child resumes inheritance only after its exact parent.
        // Only order the next slice. Do not sort a million entries per batch.
        let order = |item: &Item| (item.depth, item.id.key());
        if items.len() > BATCH {
            items.select_nth_unstable_by_key(BATCH, order);
            items.truncate(BATCH);
        }
        items.sort_unstable_by_key(order);
        let mut restored = 0;
        for (i, item) in items.into_iter().enumerate() {
            if i.is_multiple_of(16) && yield_now() {
                return Ok(None);
            }
            let object = state
                .managed_identity(&item.id)
                .cloned()
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            let change = changes
                .get(&item.pair)
                .ok_or(CapabilityStateError::InvalidAclMutation)?;
            if restore_idle(state, &object, change, &trustees, yield_now)? {
                restored += 1;
            } else if yield_now() {
                return Ok(None);
            } else {
                blocked.insert(item.id);
            }
        }
        let remaining = affected - restored;
        if remaining == 0 {
            state.forget_profile(profile)?;
        } else if remaining > blocked.len() {
            return Ok(None);
        }
        Ok(Some(remaining))
    }
}

fn overlap(path: &Path, roots: &BTreeMap<NativePathKey, ()>) -> bool {
    if roots.is_empty() {
        return false;
    }
    let key = NativePathKey::new(path);
    key.subtree_in(roots).next().is_some() || key.ancestor_in(roots).is_some()
}

// Only touch a directory if no unprotected child still depends on the
// selected trustees. New independent children must retain their exact ACL.
fn independent(
    directory: &ValidatedPath,
    trustees: &Trustees,
    yield_now: &impl Fn() -> bool,
) -> Option<()> {
    if !directory.is_fixed_directory() {
        return None;
    }
    for (index, entry) in std::fs::read_dir(directory.final_path()).ok()?.enumerate() {
        if index.is_multiple_of(64) && yield_now() {
            return None;
        }
        let file = entry.ok()?.path();
        let pin = ValidatedPath::open_for_acl_inspection(&file).ok()?;
        if pin.final_path().as_os_str() != file.as_os_str() {
            return None;
        }
        let acl = SecurityDescriptor::read(&pin).ok()?.snapshot(&pin).ok()?;
        if acl.protected {
            continue;
        }
        for entry in aces(&acl).ok()? {
            let sid = super::trustee(entry)?;
            if trustees.retired.contains(sid) || sid == trustees.group || sid == trustees.base {
                return None;
            }
        }
    }
    Some(())
}

fn restore_idle(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    change: &Change,
    trustees: &Trustees,
    yield_now: &impl Fn() -> bool,
) -> Result<bool, FilesystemAclError> {
    let path = match ValidatedPath::pin_for_maintenance(&object.path) {
        Ok(path) => path,
        Err(ValidatedPathError::Open {
            code: ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND,
            ..
        }) if ntfs::confirmed_deleted(object) => {
            state.retire_deleted_acl(object)?;
            return Ok(true);
        }
        Err(_) => return Ok(false),
    };
    let same_target = || {
        if path.is_directory() {
            path.is_fixed_directory()
                && path.final_path().as_os_str() == object.path.as_os_str()
                && persisted_identity(&path) == object.identity
                && path.is_current_directory().unwrap_or(false)
        } else {
            matches_leaf(&path, &object.path, &object.identity)
                && path
                    .is_current_leaf(&mut PathBuffers::default())
                    .unwrap_or(false)
        }
    };
    let unchanged = || {
        same_target()
            && SecurityDescriptor::read(&path)
                .and_then(|desc| desc.snapshot(&path))
                .is_ok_and(|current| current == object.current)
    };
    if !unchanged() {
        return Ok(false);
    }
    if let Some(parent) = &object.restore_parent {
        if path.is_directory()
            || state.managed_identity(&parent.identity).is_some()
            || !matches!(change, Change::Restore)
        {
            return Ok(false);
        }
        let Ok(parent_pin) = ValidatedPath::pin_batch_member(parent.path()) else {
            return Ok(false);
        };
        if persisted_identity(&parent_pin) != *parent.identity() || yield_now() {
            return Ok(false);
        }
        state.begin_inherited_acl_release(object.path(), &object.identity)?;
        if recovery::verified_parent(parent).is_err() || !unchanged() {
            state.cancel_unwritten_restore(object)?;
            return Ok(false);
        }
        // Never put the old descriptor back over a concurrent edit. Only
        // settle an attempted release if the normal recovery proof succeeds.
        let applied = apply_persisted_dacl(&path, &object.original);
        let recovery = if unchanged() {
            InheritedAclReleaseRecovery::Current
        } else if same_target() && recovery::inherited_acl_release_is_verified(&path, parent)? {
            InheritedAclReleaseRecovery::Released
        } else {
            applied?;
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: object.path.clone(),
            });
        };
        state.resolve_inherited_acl_release(&object.identity, recovery)?;
        return Ok(recovery == InheritedAclReleaseRecovery::Released);
    }
    let after = match change {
        Change::Restore => &object.original,
        Change::Reduce(after) => after,
        Change::Keep => return Ok(false),
    };
    if recovery::pending_parent(object, path.is_directory(), |child| {
        state.managed_ancestor(child)
    })
    .is_some()
    {
        return Ok(false);
    }
    let apply = if path.is_directory() {
        if independent(&path, trustees, yield_now).is_none() {
            return Ok(false);
        }
        recreated::apply_directory_only
    } else {
        apply_persisted_dacl
    };
    // Enumeration can be slow. Respect edits made since the initial check.
    if yield_now() || !unchanged() {
        return Ok(false);
    }
    state.begin_acl_mutation(
        object.path.clone(),
        object.identity.clone(),
        object.current.clone(),
        after.clone(),
    )?;
    if yield_now() || !unchanged() {
        state.cancel_unwritten_restore(object)?;
        return Ok(false);
    }
    let applied = apply(&path, after);
    let readback = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if readback == object.current {
        state.resolve_acl_mutation(&object.identity, &readback)?;
        return Ok(false);
    }
    if &readback != after {
        // A third state is not ours to roll back. Leave the durable intent.
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path.clone(),
        });
    }
    let confirmed = applied.is_ok()
        && (!path.is_directory() || independent(&path, trustees, yield_now).is_some());
    // Repeat the proof after the second walk, both for commit and rollback.
    if !same_target() || SecurityDescriptor::read(&path)?.snapshot(&path)? != *after {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path.clone(),
        });
    }
    if confirmed {
        return Ok(
            state.confirm_verified_acl(&path, &object.identity, &readback)?
                == AclMutationRecovery::Next,
        );
    }
    apply(&path, &object.current)?;
    let reverted = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if reverted != object.current
        || state.resolve_acl_mutation(&object.identity, &reverted)? != AclMutationRecovery::Prior
    {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path.clone(),
        });
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::capability::store::test_store;
    use crate::filesystem::acl::{
        AclEntry, FILE_WRITE_DATA, LocalSid, PersistedDacl, PreparedAclEntry, canonical_acl,
    };

    fn snapshot(pin: &ValidatedPath) -> PersistedDacl {
        SecurityDescriptor::read(pin)
            .unwrap()
            .snapshot(pin)
            .unwrap()
    }

    fn record_protected(
        pin: &ValidatedPath,
        state: &mut CapabilityStateSession<'_>,
    ) -> (ManagedAclObject, Trustees) {
        let original = snapshot(pin);
        assert!(!original.is_protected());
        let mut protected = original.clone();
        protected.protected = true;
        apply_persisted_dacl(pin, &protected).unwrap();
        let current = snapshot(pin);
        assert!(current.is_protected());
        let id = persisted_identity(pin);
        state
            .begin_acl_mutation(
                pin.final_path().to_owned(),
                id.clone(),
                original,
                current.clone(),
            )
            .unwrap();
        state.resolve_acl_mutation(&id, &current).unwrap();
        let object = state.managed_identity(&id).unwrap().clone();
        let trustees = Trustees {
            retired: HashSet::new(),
            live: HashSet::new(),
            group: vec![],
            base: vec![],
        };
        (object, trustees)
    }

    #[test]
    fn a_pause_or_an_external_edit_after_flushing_the_intent_keeps_the_managed_row() {
        let files = tempfile::tempdir().unwrap();
        let file = files.path().join("entry");
        std::fs::write(&file, b"entry").unwrap();
        let pin = ValidatedPath::open_for_acl(&file).unwrap();
        let (_dir, store) = test_store();
        let mut state = store.begin().unwrap();
        let (object, trustees) = record_protected(&pin, &mut state);
        state.finish().unwrap();
        for edit in [false, true] {
            let mut state = store.begin().unwrap();
            let checks = Cell::new(0);
            let restored = restore_idle(&mut state, &object, &Change::Restore, &trustees, &|| {
                checks.set(checks.get() + 1);
                if checks.get() != 2 {
                    return false;
                }
                if edit {
                    apply_persisted_dacl(&pin, &object.original).unwrap();
                }
                !edit
            })
            .unwrap();
            assert_eq!(checks.get(), 2);
            assert!(!restored);
            assert!(state.pending_acl_path().is_none());
            state.finish().unwrap();
            assert_eq!(
                store.begin().unwrap().managed_identity(&object.identity),
                Some(&object)
            );
            let expected = if edit {
                &object.original
            } else {
                &object.current
            };
            assert_eq!(&snapshot(&pin), expected);
        }
    }

    #[test]
    fn an_edit_during_the_second_directory_scan_survives_commit_and_rollback_checks() {
        for pause in [false, true] {
            let files = tempfile::tempdir().unwrap();
            let folder = files.path().join("folder");
            std::fs::create_dir(&folder).unwrap();
            let pin = ValidatedPath::open_for_acl(&folder).unwrap();
            let (_dir, store) = test_store();
            let mut state = store.begin().unwrap();
            let (object, trustees) = record_protected(&pin, &mut state);
            std::fs::write(folder.join("child"), b"entry").unwrap();

            // A second handle adds an unrelated denial after our write.
            let other = ValidatedPath::open_for_acl(&folder).unwrap();
            let entry = PreparedAclEntry {
                declaration: AclEntry::deny("S-1-0-0", FILE_WRITE_DATA),
                sid: LocalSid::parse("null SID", "S-1-0-0").unwrap().into(),
            };
            let base = SecurityDescriptor::read(&other).unwrap();
            let edited = canonical_acl(&other, base.dacl, &[entry])
                .unwrap()
                .snapshot(true)
                .unwrap();
            let changed = Cell::new(false);
            let result = restore_idle(&mut state, &object, &Change::Restore, &trustees, &|| {
                if snapshot(&other) != object.original {
                    return false;
                }
                recreated::apply_directory_only(&other, &edited).unwrap();
                changed.set(true);
                pause
            });
            assert!(changed.get());
            assert!(matches!(
                result,
                Err(FilesystemAclError::DescriptorSnapshotMismatch { .. })
            ));
            assert_eq!(snapshot(&pin), edited);
            assert_eq!(state.pending_acl_path(), Some(pin.final_path()));
        }
    }

    #[test]
    fn materialized_ancestors_and_descendants_match_whole_native_components() {
        let mut roots = BTreeMap::new();
        let examples = [r"C:\repo\src", r"C:\repo\src2", r"C:\repo\ü", r"D:\other"];
        for candidate in examples {
            assert!(!overlap(Path::new(candidate), &roots));
        }
        for root in examples {
            roots.insert(NativePathKey::new(Path::new(root)), ());
            for candidate in [
                r"C:\REPO",
                r"c:\repo\SRC",
                r"C:\repo\src\sub",
                r"C:\repo\src22",
                r"C:\repo\Ü\x",
                r"D:\repo\src",
                r"C:\repo2",
                r"C:\",
                r"D:\OTHER\sub",
            ] {
                let path = Path::new(candidate);
                let expected = examples
                    .iter()
                    .map(Path::new)
                    .filter(|p| roots.contains_key(&NativePathKey::new(p)))
                    .any(|p| {
                        cageforge_path::is_within(path, p) || cageforge_path::is_within(p, path)
                    });
                assert_eq!(overlap(path, &roots), expected, "{candidate}");
            }
        }
    }
}
