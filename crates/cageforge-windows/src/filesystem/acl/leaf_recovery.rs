// SPDX-License-Identifier: Apache-2.0

//! Read back a pending group of serial ACL writes without changing any file.

use std::path::Path;

use super::{SecurityDescriptor, persisted_identity, watch};
use crate::capability::state::journal::{LEAF_BATCH_LIMIT, LeafBatch};
use crate::capability::state::{CapabilityStateError, PersistedFileIdentity};
use crate::filesystem::path::{PathBuffers, ValidatedPath};

pub(super) fn matches_leaf(
    path: &ValidatedPath,
    expected_path: &Path,
    identity: &PersistedFileIdentity,
) -> bool {
    !path.is_directory()
        && path.final_path().as_os_str() == expected_path.as_os_str()
        && expected_path
            .file_name()
            .is_some_and(|name| !name.as_encoded_bytes().contains(&b':'))
        && &persisted_identity(path) == identity
        && watch::single_link(path)
}

/// The journal has checked the group and its transition. Keep all files pinned
/// until their live descriptors establish one unambiguous interruption point.
pub(crate) fn recover_leaf_prefix(
    batch: &LeafBatch,
) -> Result<(usize, Vec<std::fs::File>), CapabilityStateError> {
    use CapabilityStateError::InvalidAclMutation;

    if !(2..=LEAF_BATCH_LIMIT).contains(&batch.members.len())
        || !batch.after.is_protected()
        || batch.before == batch.after
    {
        return Err(InvalidAclMutation);
    }
    let directory = batch.members[0].0.parent().ok_or(InvalidAclMutation)?;
    let parent = ValidatedPath::pin_batch_member(directory).map_err(|_| InvalidAclMutation)?;
    if !parent.is_fixed_directory()
        || parent.final_path().as_os_str() != directory.as_os_str()
        || !parent
            .is_current_directory()
            .map_err(|_| InvalidAclMutation)?
    {
        return Err(InvalidAclMutation);
    }
    let mut pins = Vec::with_capacity(batch.members.len() + 1);
    for (expected, _) in &batch.members {
        pins.push(ValidatedPath::pin_batch_member(expected).map_err(|_| InvalidAclMutation)?);
    }

    let mut buffers = PathBuffers::default();
    let mut prefix = 0;
    for (index, (path, (expected, identity))) in pins.iter().zip(&batch.members).enumerate() {
        if !matches_leaf(path, expected, identity)
            || path.identity().volume_serial_number() != parent.identity().volume_serial_number()
            || expected.parent().map(Path::as_os_str) != Some(directory.as_os_str())
            || !path
                .is_current_leaf(&mut buffers)
                .map_err(|_| InvalidAclMutation)?
        {
            return Err(InvalidAclMutation);
        }
        let actual = SecurityDescriptor::read(path)
            .and_then(|descriptor| descriptor.snapshot(path))
            .map_err(|_| InvalidAclMutation)?;
        if actual == batch.after && index == prefix {
            prefix += 1;
        } else if actual != batch.before {
            return Err(InvalidAclMutation);
        }
    }
    pins.push(parent);
    Ok((
        prefix,
        pins.into_iter().map(ValidatedPath::into_pin).collect(),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{CapabilityStateError, LeafBatch, matches_leaf, recover_leaf_prefix};
    use crate::capability::state::journal::{Record, encode_log};
    use crate::capability::state::{CapabilityState, PersistedDacl};
    use crate::filesystem::acl::{
        OwnedAclBuffer, SecurityDescriptor, apply_persisted_dacl, persisted_identity, snapshot_dacl,
    };
    use crate::filesystem::path::ValidatedPath;
    use windows_sys::Win32::Security::{ACL, ACL_REVISION};

    fn snapshot(path: &ValidatedPath) -> PersistedDacl {
        SecurityDescriptor::read(path)
            .unwrap()
            .snapshot(path)
            .unwrap()
    }

    fn fixture() -> (tempfile::TempDir, LeafBatch) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let create = |name: &str| {
            let path = root.join(name);
            fs::write(&path, b"fixture").unwrap();
            ValidatedPath::open_for_acl(&path).unwrap()
        };
        // Take the protected result from a separate sibling. Leave all
        // journal members in their original state until the test writes them.
        let sample = create("sample");
        let before = snapshot(&sample);
        assert!(!before.is_protected());
        let mut protected = before.clone();
        protected.protected = true;
        apply_persisted_dacl(&sample, &protected).unwrap();
        let after = snapshot(&sample);
        assert!(after.is_protected());
        let members = ["first", "second", "third"]
            .map(|name| {
                let file = create(name);
                assert_eq!(snapshot(&file), before);
                (file.final_path().to_owned(), persisted_identity(&file))
            })
            .into();
        (
            temp,
            LeafBatch {
                members,
                before,
                after,
            },
        )
    }

    fn apply(batch: &LeafBatch, index: usize) {
        let file = ValidatedPath::open_for_acl(&batch.members[index].0).unwrap();
        apply_persisted_dacl(&file, &batch.after).unwrap();
        assert_eq!(snapshot(&file), batch.after);
    }

    fn assert_rejected(batch: &LeafBatch) {
        assert!(matches!(
            recover_leaf_prefix(batch),
            Err(CapabilityStateError::InvalidAclMutation)
        ));
    }

    #[test]
    fn uninstall_retires_independent_files_and_preserves_a_moved_identity_for_retry() {
        use super::super::FilesystemAclEnforcement;
        use super::super::cleanup::Cleanup;
        use crate::capability::store::test_store;

        let (_files, batch) = fixture();
        let (_dir, store) = test_store();
        let mut state = store.begin().unwrap();
        for (index, (path, id)) in batch.members.iter().enumerate() {
            state
                .begin_acl_mutation(
                    path.clone(),
                    id.clone(),
                    batch.before.clone(),
                    batch.after.clone(),
                )
                .unwrap();
            apply(&batch, index);
            state.resolve_acl_mutation(id, &batch.after).unwrap();
        }
        state.finish().unwrap();

        let (first, id) = &batch.members[0];
        let moved = first.with_file_name("moved");
        fs::rename(first, &moved).unwrap();
        assert!(Cleanup::Prune("S-1-5-21-1-2-3-1001").run(&store).is_err());

        let mut updates = vec![];
        let result =
            FilesystemAclEnforcement::cleanup_uninstall(&store, None, &mut |processed, total| {
                updates.push((processed, total))
            })
            .unwrap();
        assert_eq!(result, (2, 1));
        assert_eq!(updates, [(0, 3), (3, 3)]);
        let state = store.begin().unwrap();
        assert_eq!(state.managed_acl_objects().count(), 1);
        assert_eq!(state.managed_identity(id).unwrap().path(), first);
        state.finish().unwrap();
        let read = |path| snapshot(&ValidatedPath::open_for_acl_inspection(path).unwrap());
        assert_eq!(read(&moved), batch.after);
        for (path, _) in &batch.members[1..] {
            assert_eq!(read(path), batch.before);
        }
        fs::rename(&moved, first).unwrap();
        let retry =
            || FilesystemAclEnforcement::cleanup_uninstall(&store, None, &mut |_, _| {}).unwrap();
        assert_eq!(retry(), (1, 0));
        assert_eq!(read(first), batch.before);
        assert_eq!(retry(), (0, 0));
    }

    #[test]
    fn recovers_every_serial_prefix_without_writing_to_the_files() {
        let (_temp, batch) = fixture();
        for prefix in 0..=batch.members.len() {
            if prefix > 0 {
                apply(&batch, prefix - 1);
            }
            assert_eq!(recover_leaf_prefix(&batch).unwrap().0, prefix);
            for (index, (name, _)) in batch.members.iter().enumerate() {
                let file = ValidatedPath::open_for_acl_inspection(name).unwrap();
                let expected = if index < prefix {
                    &batch.after
                } else {
                    &batch.before
                };
                assert_eq!(&snapshot(&file), expected);
            }
        }
    }

    #[test]
    fn batch_pins_an_empty_directory_against_rename() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap().join("parent");
        fs::create_dir(&parent).unwrap();
        let moved = parent.with_file_name("moved");
        let pin = ValidatedPath::pin_batch_member(&parent).unwrap();
        assert!(fs::rename(&parent, &moved).is_err());
        drop(pin);
        fs::rename(&parent, moved).unwrap();
    }

    #[test]
    fn replay_of_an_unconfirmed_group_publishes_only_the_live_prefix() {
        let (_temp, batch) = fixture();
        apply(&batch, 0);
        let seed = [17; 32];
        let mut frame = Vec::new();
        let record = Record::LeafBatch(Box::new(LeafBatch {
            members: batch.members.clone(),
            before: batch.before.clone(),
            after: batch.after.clone(),
        }));
        let tag = encode_log(&mut frame, &seed, false, Some(&record)).unwrap();
        let mut log = seed.to_vec();
        log.extend_from_slice(&frame);
        let mut state = CapabilityState::decode(
            br#"{"version":1,"namespace_sid":"S-1-5-21-1-2-3-4","entries":[],"acl_objects":[],"materialized_objects":[]}"#,
        )
        .unwrap();
        // Even an exact ACL match is ambiguous without a verified readback.
        assert!(state.replay_log(seed, &log).is_err());
        assert!(state.acl_objects.is_empty());
        encode_log(
            &mut frame,
            &tag,
            false,
            Some(&Record::LeafVerified { applied: 1 }),
        )
        .unwrap();
        log.extend_from_slice(&frame);
        let pins = state.replay_log(seed, &log).unwrap();
        assert_eq!(pins.len(), batch.members.len() + 1);
        let last = &batch.members[2].0;
        let moved = last.with_file_name("moved");
        for (leaf, _) in &batch.members {
            assert!(fs::rename(leaf, &moved).is_err());
        }
        drop(pins);
        fs::rename(last, moved).unwrap();
        assert_eq!(state.acl_objects.paths.len(), 1);
        let (path, id) = &batch.members[0];
        let entry = state
            .checked_acl_object(path, id, &batch.after)
            .unwrap()
            .unwrap();
        assert_eq!(entry.original(), &batch.before);
        assert_eq!(entry.current(), &batch.after);
    }

    #[test]
    fn pin_is_effective_before_the_first_acl_write() {
        use crate::filesystem::path::PathBuffers;
        let (_temp, batch) = fixture();
        let file = &batch.members[0].0;
        let moved = file.with_file_name("moved");
        let parent = ValidatedPath::pin_batch_member(file.parent().unwrap()).unwrap();
        let pin = parent
            .pin_batch_child(file, &mut PathBuffers::default())
            .unwrap();
        assert!(fs::rename(file, &moved).is_err());
        drop(pin);
        fs::rename(file, moved).unwrap();
    }

    #[test]
    fn failed_write_does_not_claim_an_unattempted_matching_sibling() {
        use crate::capability::store::test_store;

        let (_files, batch) = fixture();
        let (_dir, store) = test_store();
        let (first, id) = batch.members[0].clone();
        let (_, external) = batch.members[1].clone();
        let mut session = store.begin().unwrap();
        let (count, failure) = session
            .apply_leaf_batch(batch, |group, progress| {
                progress
                    .write(|| {
                        apply(group, 0);
                        Ok::<_, super::super::FilesystemAclError>(())
                    })
                    .unwrap();
                // A different writer reached the target before our next check.
                apply(group, 1);
                Err(())
            })
            .unwrap();
        assert_eq!((count, failure), (1, Some(())));
        session.finish().unwrap();
        let (state, _) = store.inspect().unwrap();
        assert_eq!(state.acl_objects.paths.len(), 1);
        assert_eq!(state.acl_objects.paths.values().next().unwrap().path, first);
        assert!(state.acl_objects.identities.contains_key(&id));
        assert!(!state.acl_objects.identities.contains_key(&external));
    }

    #[test]
    fn another_writer_cannot_extend_the_interrupted_prefix_with_an_exact_match() {
        use crate::capability::state::CAPABILITY_STATE_NAME;
        use crate::capability::store::test_store;

        let (_files, batch) = fixture();
        let (dir, store) = test_store();
        let log = dir
            .path()
            .join(CAPABILITY_STATE_NAME)
            .with_extension("intent");
        let external = batch.members[1].0.clone();
        let original = batch.before.clone();
        let target = batch.after.clone();
        let mut session = store.begin().unwrap();
        let result = session.apply_leaf_batch(batch, |group, progress| {
            progress.write(|| {
                apply(group, 0);
                Ok::<_, super::super::FilesystemAclError>(())
            })?;
            // Stop with one verified record and no group commit.
            progress.write(|| {
                Err(
                    super::super::FilesystemAclError::DescriptorSnapshotMismatch {
                        path: external.clone(),
                    },
                )
            })
        });
        assert!(result.is_err());
        assert!(session.finish().is_err());
        let journal = fs::read(&log).unwrap();
        let file = ValidatedPath::open_for_acl(&external).unwrap();
        apply_persisted_dacl(&file, &target).unwrap();
        assert_eq!(snapshot(&file), target);
        assert!(store.inspect().is_err());
        assert!(store.verify().is_err());
        assert_eq!(fs::read(&log).unwrap(), journal);
        assert_eq!(snapshot(&file), target);
        apply_persisted_dacl(&file, &original).unwrap();
        assert_eq!(snapshot(&file), original);
        store.verify().unwrap();
        assert!(!log.exists());
        assert_eq!(store.inspect().unwrap().0.acl_objects.paths.len(), 1);
    }

    #[test]
    fn unresolved_group_survives_inspection_and_checkpoints_only_once() {
        use crate::capability::state::CAPABILITY_STATE_NAME;
        use crate::capability::store::test_store;

        let (_files, batch) = fixture();
        let (dir, store) = test_store();
        let log = dir
            .path()
            .join(CAPABILITY_STATE_NAME)
            .with_extension("intent");
        let (first, id) = batch.members[0].clone();
        let last = batch.members[2].0.clone();
        let moved = last.with_file_name("moved");
        let before = batch.before.clone();
        let after = batch.after.clone();
        let mut session = store.begin().unwrap();
        let result = session.apply_leaf_batch(batch, |group, progress| {
            progress
                .write(|| {
                    apply(group, 0);
                    Ok::<_, super::super::FilesystemAclError>(())
                })
                .unwrap();
            // Simulate a missing suffix during recovery without changing
            // the original object's identity.
            fs::rename(&last, &moved).unwrap();
            Err(())
        });
        assert!(result.is_err());
        assert!(session.finish().is_err());
        let bytes = fs::read(&log).unwrap();
        assert!(store.inspect().is_err());
        assert!(store.verify().is_err());
        assert_eq!(fs::read(&log).unwrap(), bytes);
        fs::rename(&moved, &last).unwrap();
        let (observed, _) = store.inspect().unwrap();
        assert_eq!(observed.acl_objects.paths.len(), 1);
        let restored = observed
            .checked_acl_object(&first, &id, &after)
            .unwrap()
            .unwrap();
        assert_eq!(restored.original(), &before);
        assert_eq!(fs::read(&log).unwrap(), bytes);
        for _ in 0..2 {
            store.verify().unwrap();
            assert!(!log.exists());
            let (actual, _) = store.inspect().unwrap();
            assert_eq!(actual, observed);
        }
    }

    #[test]
    fn rejects_out_of_order_changes_and_indistinguishable_descriptors() {
        let (_temp, mut batch) = fixture();
        apply(&batch, 1);
        assert_rejected(&batch);
        apply(&batch, 0);
        apply(&batch, 2);
        batch.before = batch.after.clone();
        assert_rejected(&batch);
    }

    #[test]
    fn rejects_unexpected_acl_bytes_even_with_the_expected_protection() {
        let (_temp, mut batch) = fixture();
        apply(&batch, 0);
        let first = ValidatedPath::open_for_acl_inspection(&batch.members[0].0).unwrap();
        let empty =
            OwnedAclBuffer::new(size_of::<ACL>(), ACL_REVISION, first.final_path()).unwrap();
        batch.after = snapshot_dacl(&first, empty.as_ptr(), true).unwrap();
        assert_rejected(&batch);
    }

    #[test]
    fn validates_the_whole_suffix_including_missing_or_replaced_files() {
        let (_temp, batch) = fixture();
        apply(&batch, 0);
        let last = &batch.members[2].0;
        fs::rename(last, last.with_file_name("moved")).unwrap();
        assert_rejected(&batch);
        fs::write(last, b"replacement").unwrap();
        assert_rejected(&batch);
    }

    #[test]
    fn requires_exact_name_volume_and_one_link_to_a_regular_file() {
        let (_temp, mut batch) = fixture();
        let (name, identity) = &batch.members[0];
        let file = ValidatedPath::open_for_acl_inspection(name).unwrap();
        assert!(!matches_leaf(
            &file,
            &name.with_file_name("FIRST"),
            identity
        ));
        let parent = ValidatedPath::open_for_acl_inspection(name.parent().unwrap()).unwrap();
        assert!(!matches_leaf(
            &parent,
            parent.final_path(),
            &persisted_identity(&parent)
        ));
        drop(file);
        batch.members[0].1.volume_serial_number ^= 1;
        assert_rejected(&batch);
        batch.members[0].1.volume_serial_number ^= 1;
        let name = &batch.members[0].0;
        fs::hard_link(name, name.with_file_name("another-link")).unwrap();
        assert_rejected(&batch);
    }
}
