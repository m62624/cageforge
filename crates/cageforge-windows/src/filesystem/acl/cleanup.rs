// SPDX-License-Identifier: Apache-2.0

//! Pruning keeps the installation live and requires complete recovery.
//! Only uninstall can retire the installation with verified records outstanding.

use std::collections::HashSet;
use std::path::Path;

use cageforge_path::NativePathKey;

use super::materialization::{
    MaterializedMissingPaths, recover_pending_materialization_removal, remove_materialized_object,
};
use super::{FilesystemAclEnforcement, FilesystemAclError, LocalSid, recovery};
use crate::capability::state_runtime::CapabilityStateTransitionError;
use crate::capability::store::{CapabilityStateSession, CapabilityStateStore};

pub(super) enum Cleanup<'a> {
    Prune(&'a str),
    Uninstall {
        group: Option<&'a str>,
        blocked: HashSet<NativePathKey>,
        progress: &'a mut dyn FnMut(usize, usize),
        processed: usize,
        total: usize,
    },
}

impl FilesystemAclEnforcement {
    /// The exclusive lifetime lease belongs to the caller. Use only the
    /// original installation's group SID, including on an archived retry.
    pub(crate) fn cleanup_uninstall(
        store: &CapabilityStateStore,
        group_sid: Option<&str>,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<(usize, usize), FilesystemAclError> {
        Cleanup::Uninstall {
            group: group_sid,
            blocked: HashSet::new(),
            progress,
            processed: 0,
            total: 0,
        }
        .run(store)
    }
}

impl Cleanup<'_> {
    pub(super) fn run(
        mut self,
        store: &CapabilityStateStore,
    ) -> Result<(usize, usize), FilesystemAclError> {
        let mut state = store.begin()?;
        recovery::recover_pending_acl_mutation(&mut state)?;
        recovery::recover_pending_inherited_acl_release(&mut state)?;
        let owner = LocalSid::parse("materialization owner", state.owner_sid())?;
        MaterializedMissingPaths {
            retained_paths: Vec::new(),
            directories: Vec::new(),
        }
        .recover_pending(&mut state, &owner)?;
        let count = |state: &CapabilityStateSession<'_>| {
            state.managed_acl_objects().count() + state.materialized_objects().len()
        };
        let initial = count(&state);
        if let Self::Uninstall {
            total, progress, ..
        } = &mut self
        {
            *total = initial;
            progress(0, initial);
        }
        // Only one intent can be armed. A retained removal must keep its
        // exact phase and marker evidence. Do not start another transaction.
        match recover_pending_materialization_removal(&mut state, &owner) {
            Ok(()) => {
                recovery::restore_selected(&mut state, |_| true, &mut self)?;
                self.remove_directories(&mut state, &owner)?;
            }
            Err(error) if self.can_retain(&state, &error) => {}
            Err(error) => return Err(error),
        }
        let remaining = count(&state);
        if state.filesystem_cleanup_complete() {
            state.forget_projects(None)?;
        } else if !self.is_uninstall()
            || remaining == 0
            || !state.named_pipe_acl_objects().is_empty()
        {
            return Err(CapabilityStateTransitionError::InvalidMaterializationRemoval.into());
        }
        // Keep policy and trustee identities with every unretired record.
        state.finish()?;
        if let Self::Uninstall {
            progress,
            processed,
            total,
            ..
        } = self
            && processed < total
        {
            progress(total, total);
        }
        Ok((initial - remaining, remaining))
    }

    fn remove_directories(
        &mut self,
        state: &mut CapabilityStateSession<'_>,
        owner: &LocalSid,
    ) -> Result<(), FilesystemAclError> {
        let mut materialized = state.materialized_objects().to_vec();
        materialized.sort_by_key(|object| std::cmp::Reverse(object.path().components().count()));
        for object in materialized {
            if !self.blocked(object.path())
                && let Err(error) = remove_materialized_object(state, &object, owner)
            {
                if !self.can_retain(state, &error) {
                    return Err(error);
                }
                self.retain(object.path());
                if state.pending_materialization_removal().is_some() {
                    break;
                }
            }
            self.advance();
        }
        Ok(())
    }

    pub(super) fn is_uninstall(&self) -> bool {
        matches!(self, Self::Uninstall { .. })
    }

    pub(super) fn group(&self) -> Option<&str> {
        match self {
            Self::Prune(group) => Some(group),
            Self::Uninstall { group, .. } => *group,
        }
    }

    pub(super) fn advance(&mut self) {
        if let Self::Uninstall {
            processed,
            total,
            progress,
            ..
        } = self
        {
            *processed += 1;
            if *processed == *total || processed.is_multiple_of(128) {
                progress(*processed, *total);
            }
        }
    }

    pub(super) fn blocked(&self, path: &Path) -> bool {
        matches!(self, Self::Uninstall { blocked, .. }
            if !blocked.is_empty() && blocked.contains(&NativePathKey::new(path)))
    }

    // A normal directory restore can rewrite an unprotected child's ACL.
    // A path match can veto a write but never authorize one.
    pub(super) fn retain(&mut self, path: &Path) {
        if let Self::Uninstall { blocked, .. } = self {
            // The row itself stays in the database. Store only ancestors
            // so a missing volume with many siblings needs one set of keys.
            for ancestor in path.ancestors().skip(1) {
                if !blocked.insert(NativePathKey::new(ancestor)) {
                    break;
                }
            }
        }
    }

    // Only object-level conflicts may remain. Database, journal, identity
    // namespace or interrupted ACL write errors must still stop teardown.
    pub(super) fn can_retain(
        &self,
        state: &CapabilityStateSession<'_>,
        error: &FilesystemAclError,
    ) -> bool {
        use crate::ValidatedPathError as PathError;
        use CapabilityStateTransitionError as Transition;
        use FilesystemAclError as Error;
        self.is_uninstall()
            && state.pending_acl_path().is_none()
            && state.pending_inherited_acl_release().is_none()
            && state.pending_materialization().is_none()
            && matches!(
                error,
                Error::InvalidPath(
                    PathError::Open { .. }
                        | PathError::AttributeRead { .. }
                        | PathError::ObjectIdentityRead { .. }
                        | PathError::ReparsePoint { .. }
                        | PathError::FinalPathRead { .. }
                        | PathError::FinalPathLength { .. }
                        | PathError::LongPathRead { .. }
                        | PathError::LongPathLength { .. }
                        | PathError::FinalPathMismatch { .. }
                ) | Error::CapabilityTransition(
                    Transition::AclObjectIdentityMismatch { .. }
                        | Transition::AclBeforeMismatch { .. }
                        | Transition::MaterializationDrift { .. }
                ) | Error::DescriptorRead { .. }
                    | Error::DescriptorControl { .. }
                    | Error::NullDacl { .. }
                    | Error::NullOwner { .. }
                    | Error::InvalidDaclSnapshot { .. }
                    | Error::AclInspect { .. }
                    | Error::AceRead { .. }
                    | Error::MalformedAce { .. }
                    | Error::Enumerate { .. }
                    | Error::MaterializationMetadata { .. }
                    | Error::MaterializationMarkerRead { .. }
                    | Error::MaterializationMarkerMismatch { .. }
                    | Error::MaterializationOwnerMismatch { .. }
                    | Error::MaterializationNotEmpty { .. }
                    | Error::MaterializationRemove { .. }
                    | Error::MaterializationRemoveReadBack { .. }
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::state::{PersistedDacl, PersistedFileIdentity};
    use crate::capability::store::test_store;

    #[test]
    fn only_ancestors_are_blocked_and_unfinished_mutations_stay_fatal() {
        let (_dir, store) = test_store();
        let mut state = store.begin().unwrap();
        let mut cleanup = Cleanup::Uninstall {
            group: None,
            blocked: HashSet::new(),
            progress: &mut |_, _| {},
            processed: 0,
            total: 0,
        };
        let first = Path::new(r"C:\work\sub\one");
        cleanup.retain(first);
        assert!(cleanup.blocked(Path::new(r"C:\WORK\SUB")));
        assert!(cleanup.blocked(Path::new(r"C:\work")));
        assert!(!cleanup.blocked(Path::new(r"C:\work\sub\two")));
        assert!(!cleanup.blocked(Path::new(r"C:\work2")));
        let drift = FilesystemAclError::CapabilityTransition(
            CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: first.to_owned(),
            },
        );
        assert!(cleanup.can_retain(&state, &drift));
        assert!(!Cleanup::Prune("S-1-5-21-1-2-3-1001").can_retain(&state, &drift));
        let empty =
            |protected| PersistedDacl::new(vec![2, 0, 8, 0, 0, 0, 0, 0], protected).unwrap();
        let id = PersistedFileIdentity::new(1, [2; 16]);
        state
            .begin_acl_mutation(first.to_owned(), id.clone(), empty(false), empty(true))
            .unwrap();
        assert!(!cleanup.can_retain(&state, &drift));
        state.resolve_acl_mutation(&id, &empty(false)).unwrap();
        assert!(!cleanup.can_retain(
            &state,
            &FilesystemAclError::InterruptedReadRevocation {
                source: Box::new(drift),
            }
        ));
    }
}
