// SPDX-License-Identifier: Apache-2.0

//! Resolve interrupted descriptor writes and restore managed ACLs in dependency order.

use super::*;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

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

pub(super) fn restore_managed_acls(
    state: &mut CapabilityStateSession<'_>,
) -> Result<(), FilesystemAclError> {
    let mut ready = Vec::new();
    let mut waiting = std::collections::HashMap::<_, Vec<_>>::new();
    for object in state.managed_acl_objects() {
        if let Some(parent) = object.restore_parent()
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
            let outcome = match ValidatedPath::open_for_acl(object.path()) {
                Ok(path) if object.restore_parent().is_some() => {
                    restore_inherited_managed_acl(state, &object, path)?
                }
                Ok(path) => restore_managed_acl(state, &object, path)?,
                Err(ValidatedPathError::Open {
                    code: ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND,
                    ..
                }) if ntfs::confirmed_deleted(&object) => {
                    state.retire_deleted_acl(&object)?;
                    AclRestoreOutcome::Restored
                }
                Err(error) => return Err(error.into()),
            };
            match outcome {
                AclRestoreOutcome::Restored => {
                    restored = true;
                    if let Some(children) = waiting.remove(object.identity()) {
                        deferred.extend(children);
                    }
                }
                AclRestoreOutcome::Deferred { blocker } => {
                    deferred.push(object);
                    blockers.push(blocker);
                }
            }
        }
        if !restored {
            break;
        }
        ready = deferred;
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

fn inherited_acl_release_is_verified(
    path: &ValidatedPath,
    parent: &ManagedAclParent,
) -> Result<bool, FilesystemAclError> {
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
    let descriptor = SecurityDescriptor::read(path)?;
    if descriptor.snapshot(path)?.is_protected() {
        return Ok(false);
    }
    dacl_is_strictly_inherited(path, descriptor.dacl)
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
) -> Result<AclRestoreOutcome, FilesystemAclError> {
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
    state.begin_acl_mutation(
        object.path().to_path_buf(),
        identity.clone(),
        current,
        object.original().clone(),
    )?;
    apply_persisted_dacl(&path, object.original())?;
    let read_back = SecurityDescriptor::read(&path)?.snapshot(&path)?;
    if &read_back == object.original() {
        let outcome = state.confirm_verified_acl(&path, &identity, &read_back)?;
        if outcome != AclMutationRecovery::Next {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: object.path().to_path_buf(),
            });
        }
        return Ok(AclRestoreOutcome::Restored);
    }
    apply_persisted_dacl(&path, object.current())?;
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
