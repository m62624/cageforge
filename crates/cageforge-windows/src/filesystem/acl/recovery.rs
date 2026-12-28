// SPDX-License-Identifier: Apache-2.0

//! Resolve interrupted descriptor writes and restore managed ACLs in dependency order.

use std::collections::HashSet;
use std::path::Path;

use cageforge_path::NativePathKey;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

use super::cleanup::Cleanup;
use super::entries::dacl_is_strictly_inherited;
use super::{
    AclRestoreBlocker, AclRestoreOutcome, FilesystemAclError, SecurityDescriptor,
    apply_persisted_dacl, dacl_entry_summary, ntfs, persisted_identity, recreated,
};
use crate::ValidatedPathError;
use crate::capability::state::{
    CapabilityStateError, ManagedAclObject, ManagedAclParent, PersistedFileIdentity,
};
use crate::capability::state_runtime::{
    AclMutationRecovery, CapabilityStateTransitionError, InheritedAclReleaseRecovery,
    dacl_fingerprint,
};
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::ValidatedPath;

pub(super) fn recover_pending_acl_mutation(
    state: &mut CapabilityStateSession<'_>,
) -> Result<(), FilesystemAclError> {
    let Some(path) = state.pending_acl_path().map(Path::to_path_buf) else {
        return Ok(());
    };
    let validated = ValidatedPath::open_for_acl(&path)?;
    let identity = persisted_identity(&validated);
    let actual = SecurityDescriptor::read(&validated)?.snapshot(&validated)?;
    state.resolve_acl_mutation(&identity, &actual)?;
    Ok(())
}

pub(super) fn recover_pending_inherited_acl_release(
    state: &mut CapabilityStateSession<'_>,
) -> Result<(), FilesystemAclError> {
    let Some(object) = state.pending_inherited_acl_release().cloned() else {
        return Ok(());
    };
    let parent = object
        .restore_parent()
        .ok_or(CapabilityStateError::InvalidInheritedAclDependency)?;
    let path = ValidatedPath::open_for_acl(object.path())?;
    let identity = persisted_identity(&path);
    if &identity != object.identity() {
        return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    let current = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    let recovery = if current == *object.current() {
        InheritedAclReleaseRecovery::Current
    } else if inherited_acl_release_is_verified(&path, parent)? {
        InheritedAclReleaseRecovery::Released
    } else {
        return Err(CapabilityStateTransitionError::AclBeforeMismatch {
            path: object.path().to_path_buf(),
            expected: dacl_fingerprint(object.current()),
            actual: dacl_fingerprint(&current),
        }
        .into());
    };
    state.resolve_inherited_acl_release(&identity, recovery)?;
    Ok(())
}

pub(super) fn restore_selected(
    state: &mut CapabilityStateSession<'_>,
    include: impl Fn(&PersistedFileIdentity) -> bool,
    cleanup: &mut Cleanup<'_>,
) -> Result<(), FilesystemAclError> {
    let mut ready = Vec::new();
    // A normal directory restore propagates its ACL to unprotected children.
    // Keep this across deferred rounds, including when the cache itself moved.
    let mut non_recursive = HashSet::new();
    let mut waiting = std::collections::HashMap::<_, Vec<_>>::new();
    for object in state
        .managed_acl_objects()
        .filter(|object| include(object.identity()))
    {
        // Uninstall must inspect a waiting child before its parent can
        // propagate permissions to an unrelated replacement.
        if !cleanup.is_uninstall()
            && let Some(parent) = object.restore_parent()
            && state.managed_identity(parent.identity()).is_some()
        {
            waiting
                .entry(parent.identity().clone())
                .or_default()
                .push(object.clone());
        } else {
            ready.push(object.clone());
        }
    }
    let mut blockers = Vec::new();
    while !ready.is_empty() {
        ready.sort_by_cached_key(|object| {
            (
                std::cmp::Reverse(object.path().components().count()),
                NativePathKey::new(object.path()),
            )
        });
        let mut deferred = Vec::new();
        let mut restored = false;
        blockers.clear();
        for object in ready {
            if cleanup.blocked(object.path()) {
                cleanup.advance();
                continue;
            }
            match restore_one(state, &object, &mut non_recursive, cleanup) {
                Ok(AclRestoreOutcome::Restored) => {
                    cleanup.advance();
                    restored = true;
                    if let Some(children) = waiting.remove(object.identity()) {
                        deferred.extend(children);
                    }
                }
                Ok(AclRestoreOutcome::WaitForParent(parent)) => {
                    waiting.entry(parent).or_default().push(object);
                }
                Ok(AclRestoreOutcome::Deferred { blocker }) => {
                    // A verified rollback can still need a later round
                    // after an ancestor is restored. Only a protected
                    // child can safely wait for propagation to finish.
                    if cleanup.is_uninstall() && !object.current().is_protected() {
                        cleanup.retain(object.path());
                        cleanup.advance();
                    } else {
                        deferred.push(object);
                        if !cleanup.is_uninstall() {
                            blockers.push(blocker);
                        }
                    }
                }
                Err(error) if cleanup.can_retain(state, &error) => {
                    cleanup.retain(object.path());
                    cleanup.advance();
                }
                Err(error) => return Err(error),
            }
        }
        if !restored {
            for object in deferred {
                cleanup.retain(object.path());
                cleanup.advance();
            }
            break;
        }
        ready = deferred;
    }
    if cleanup.is_uninstall() {
        for object in waiting.into_values().flatten() {
            cleanup.retain(object.path());
            cleanup.advance();
        }
        return Ok(());
    }
    if !waiting.is_empty() || !blockers.is_empty() {
        for object in waiting.into_values().flatten() {
            if let Some(parent) = object.restore_parent() {
                blockers.push(AclRestoreBlocker {
                    path: object.path().to_path_buf(),
                    expected: format!("restored parent {:?}", parent.path()),
                    actual: "parent ACL record remains managed".to_string(),
                });
            }
        }
        blockers.sort_by_cached_key(|blocker| NativePathKey::new(&blocker.path));
        return Err(FilesystemAclError::AclRestoreDependency { blockers });
    }
    Ok(())
}

fn restore_one(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    non_recursive: &mut HashSet<PersistedFileIdentity>,
    cleanup: &Cleanup<'_>,
) -> Result<AclRestoreOutcome, FilesystemAclError> {
    match ValidatedPath::open_for_acl(object.path()) {
        Ok(path) if object.restore_parent().is_some() => {
            restore_inherited_managed_acl(state, object, path)
        }
        Ok(path) => restore_managed_acl(state, object, path, non_recursive, cleanup),
        Err(ValidatedPathError::Open {
            code: ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND,
            ..
        }) if ntfs::confirmed_deleted(object) => {
            state.retire_deleted_acl(object)?;
            Ok(AclRestoreOutcome::Restored)
        }
        Err(error) => Err(error.into()),
    }
}

fn restore_inherited_managed_acl(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    path: ValidatedPath,
) -> Result<AclRestoreOutcome, FilesystemAclError> {
    let parent = object
        .restore_parent()
        .ok_or(CapabilityStateError::InvalidInheritedAclDependency)?;
    let identity = persisted_identity(&path);
    if &identity != object.identity() {
        return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    let current = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if &current != object.current() {
        return Err(CapabilityStateTransitionError::AclBeforeMismatch {
            path: object.path().to_path_buf(),
            expected: dacl_fingerprint(object.current()),
            actual: dacl_fingerprint(&current),
        }
        .into());
    }
    if state.managed_identity(parent.identity()).is_some() {
        return Ok(AclRestoreOutcome::WaitForParent(parent.identity().clone()));
    }
    state.begin_inherited_acl_release(object.path(), &identity)?;
    if let Err(error) = apply_persisted_dacl(&path, object.original()) {
        return Err(rollback_inherited_acl_release(
            state, &path, &identity, object, error,
        ));
    }
    match inherited_acl_release_is_verified(&path, parent) {
        Ok(true) => {
            state
                .resolve_inherited_acl_release(&identity, InheritedAclReleaseRecovery::Released)?;
            Ok(AclRestoreOutcome::Restored)
        }
        Ok(false) => {
            let actual = SecurityDescriptor::read(&path)?.snapshot(&path)?;
            let blocker = AclRestoreBlocker {
                path: object.path().to_path_buf(),
                expected: format!("inherited descriptor from {:?}", parent.path()),
                actual: dacl_fingerprint(&actual),
            };
            restore_inherited_acl_current(state, &path, &identity, object)?;
            Ok(AclRestoreOutcome::Deferred { blocker })
        }
        Err(error) => Err(rollback_inherited_acl_release(
            state, &path, &identity, object, error,
        )),
    }
}

pub(super) fn inherited_acl_release_is_verified(
    path: &ValidatedPath,
    parent: &ManagedAclParent,
) -> Result<bool, FilesystemAclError> {
    let _parent = verified_parent(parent)?;
    let descriptor = SecurityDescriptor::read(path)?;
    if descriptor.snapshot(path)?.is_protected() {
        return Ok(false);
    }
    dacl_is_strictly_inherited(path, descriptor.dacl)
}

pub(super) fn verified_parent(
    parent: &ManagedAclParent,
) -> Result<ValidatedPath, FilesystemAclError> {
    let parent_path = ValidatedPath::open_for_acl(parent.path())?;
    if &persisted_identity(&parent_path) != parent.identity() {
        return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
            path: parent.path().to_path_buf(),
        }
        .into());
    }
    let parent_current = SecurityDescriptor::read(&parent_path)?.snapshot(&parent_path)?;
    if &parent_current != parent.release_descriptor() {
        return Err(CapabilityStateTransitionError::AclBeforeMismatch {
            path: parent.path().to_path_buf(),
            expected: dacl_fingerprint(parent.release_descriptor()),
            actual: dacl_fingerprint(&parent_current),
        }
        .into());
    }
    Ok(parent_path)
}

fn restore_inherited_acl_current(
    state: &mut CapabilityStateSession<'_>,
    path: &ValidatedPath,
    identity: &PersistedFileIdentity,
    object: &ManagedAclObject,
) -> Result<(), FilesystemAclError> {
    apply_persisted_dacl(path, object.current())?;
    let restored = SecurityDescriptor::read(path)?.snapshot(path)?;
    if &restored != object.current() {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path().to_path_buf(),
        });
    }
    state.resolve_inherited_acl_release(identity, InheritedAclReleaseRecovery::Current)?;
    Ok(())
}

fn rollback_inherited_acl_release(
    state: &mut CapabilityStateSession<'_>,
    path: &ValidatedPath,
    identity: &PersistedFileIdentity,
    object: &ManagedAclObject,
    original: FilesystemAclError,
) -> FilesystemAclError {
    match restore_inherited_acl_current(state, path, identity, object) {
        Ok(()) => original,
        Err(recovery) => FilesystemAclError::JournalRecovery {
            original: Box::new(original),
            recovery: Box::new(recovery),
        },
    }
}

fn restore_managed_acl(
    state: &mut CapabilityStateSession<'_>,
    object: &ManagedAclObject,
    path: ValidatedPath,
    non_recursive: &mut HashSet<PersistedFileIdentity>,
    cleanup: &Cleanup<'_>,
) -> Result<AclRestoreOutcome, FilesystemAclError> {
    let identity = persisted_identity(&path);
    if &identity != object.identity() {
        return recreated::recover_replacement(
            state,
            object,
            &path,
            &identity,
            non_recursive,
            cleanup,
        );
    }
    let current = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if &current != object.current() {
        return Err(CapabilityStateTransitionError::AclBeforeMismatch {
            path: object.path().to_path_buf(),
            expected: dacl_fingerprint(object.current()),
            actual: dacl_fingerprint(&current),
        }
        .into());
    }
    // Removing protection while the parent still grants inherited access
    // can immediately reintroduce those grants. Keep this file protected
    // until its direct parent is restored. Reopen and verify it again then.
    // Replacements need the live managed parent and are handled above.
    if let Some(parent) = pending_parent(object, path.is_directory(), |child| {
        state.managed_ancestor(child)
    }) {
        return Ok(AclRestoreOutcome::WaitForParent(parent.clone()));
    }
    let isolated = non_recursive.contains(&identity);
    let apply = if isolated {
        recreated::verify_independent_children(state, object, &path, cleanup.group())?;
        recreated::apply_directory_only
    } else {
        apply_persisted_dacl
    };
    state.begin_acl_mutation(
        object.path().to_path_buf(),
        identity.clone(),
        current,
        object.original().clone(),
    )?;
    apply(&path, object.original())?;
    let read_back = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    let children = if isolated {
        recreated::verify_independent_children(state, object, &path, cleanup.group())
    } else {
        Ok(())
    };
    if &read_back == object.original() && children.is_ok() {
        let outcome = state.confirm_verified_acl(&path, &identity, &read_back)?;
        if outcome != AclMutationRecovery::Next {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: object.path().to_path_buf(),
            });
        }
        return Ok(AclRestoreOutcome::Restored);
    }
    apply(&path, object.current())?;
    let restored_current = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if &restored_current != object.current() {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path().to_path_buf(),
        });
    }
    let outcome = state.resolve_acl_mutation(&identity, &restored_current)?;
    if outcome != AclMutationRecovery::Prior {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: object.path().to_path_buf(),
        });
    }
    children?;
    Ok(AclRestoreOutcome::Deferred {
        blocker: AclRestoreBlocker {
            path: object.path().to_path_buf(),
            expected: dacl_fingerprint(object.original()),
            actual: format!(
                "{} {}",
                dacl_fingerprint(&read_back),
                dacl_entry_summary(&path, &read_back)?
            ),
        },
    })
}

pub(super) fn pending_parent<'a>(
    object: &ManagedAclObject,
    is_directory: bool,
    lookup: impl FnOnce(&Path) -> Option<&'a ManagedAclObject>,
) -> Option<&'a PersistedFileIdentity> {
    if is_directory || !object.current().is_protected() || object.original().is_protected() {
        return None;
    }
    let parent = lookup(object.path())?;
    (object.path().parent()?.as_os_str() == parent.path().as_os_str()).then(|| parent.identity())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::state::PersistedDacl;

    // Final ACLs alone cannot tell whether a release was written, rolled back
    // and then written again. Exercise the scheduling decision directly.
    #[test]
    fn only_a_protected_file_resuming_inheritance_waits_for_its_direct_parent() {
        let empty =
            |protected| PersistedDacl::new(vec![2, 0, 8, 0, 0, 0, 0, 0], protected).unwrap();
        let parent = ManagedAclObject {
            path: r"C:\work".into(),
            identity: PersistedFileIdentity::new(1, [1; 16]),
            original: empty(false),
            current: empty(true),
            restore_parent: None,
        };
        let mut child = ManagedAclObject {
            path: parent.path().join("file"),
            identity: PersistedFileIdentity::new(1, [2; 16]),
            ..parent.clone()
        };
        assert_eq!(
            pending_parent(&child, false, |_| Some(&parent)),
            Some(parent.identity())
        );
        assert_eq!(pending_parent(&child, false, |_| None), None);
        assert_eq!(pending_parent(&child, true, |_| Some(&parent)), None);
        child.path = parent.path().join("subdir").join("file");
        assert_eq!(pending_parent(&child, false, |_| Some(&parent)), None);
        child.path = parent.path().join("file");
        child.original = empty(true);
        assert_eq!(pending_parent(&child, false, |_| Some(&parent)), None);
        child.original = empty(false);
        child.current = empty(false);
        assert_eq!(pending_parent(&child, false, |_| Some(&parent)), None);
    }
}
