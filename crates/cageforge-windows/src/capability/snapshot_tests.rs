// SPDX-License-Identifier: Apache-2.0

//! Exercise changes between setup verification and the first launch. The
//! public API cannot suspend a launch at the journal handoff.

use super::*;

pub(super) fn try_read(
    store: &CapabilityStateStore,
) -> Result<Option<LaunchSnapshot>, database::DatabaseError> {
    let _lock = store.lock().unwrap();
    let db = store.files().clean_database()?.unwrap();
    LaunchSnapshot::read(&db)
}

pub(super) fn read(store: &CapabilityStateStore) -> LaunchSnapshot {
    try_read(store).unwrap().unwrap()
}

fn id(number: u128) -> PersistedFileIdentity {
    PersistedFileIdentity::new(9, number.to_le_bytes())
}

fn add(state: &mut CapabilityState, number: u128, path: &Path) {
    let object = ManagedAclObject {
        identity: id(number),
        path: path.into(),
        original: empty(false),
        current: empty(true),
        restore_parent: None,
    };
    state.acl_objects.replace(path, Some(object)).unwrap();
}

#[test]
fn compact_lookup_matches_native_paths_ids_and_live_descriptors_and_preserves_cold_rows() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    let child = Path::new(r"\\?\C:\work\данные\input");
    add(&mut state, 256, child);
    add(&mut state, 1, Path::new(r"C:\work"));
    // Reach the adaptive threshold with a bounded number of real codec rows.
    let prefix = PathBuf::from(r"C:\work").join("directory\\".repeat(240));
    for i in 300..550 {
        add(&mut state, i, &prefix.join(i.to_string()));
    }
    legacy(&store, &state.encode().unwrap());
    assert!(store.launch_snapshot().unwrap().is_none());
    store.verify().unwrap();
    let before = fs::read(&store.state_path).unwrap();
    let session = store
        .begin_launch(store.launch_snapshot().unwrap())
        .unwrap();
    assert!(session.index.is_some());
    let alias = Path::new(r"c:\WORK\ДАННЫЕ\INPUT");
    let row = session
        .checked_acl_object(alias, &id(256), &empty(true))
        .unwrap()
        .unwrap();
    assert_eq!(
        row,
        state
            .checked_acl_object(alias, &id(256), &empty(true))
            .unwrap()
            .unwrap()
    );
    assert_eq!(Some(row), session.managed_identity(&id(256)));
    assert_eq!(
        Some(row),
        session.managed_ancestor(&alias.join("subdir").join("file"))
    );
    assert_eq!(
        session.managed_ancestor(alias),
        session.managed_identity(&id(1))
    );
    assert!(session.managed_ancestor(Path::new(r"C:\work2\a")).is_none());
    assert!(
        session
            .checked_acl_object(alias, &id(999), &empty(true))
            .is_err()
    );
    assert!(
        session
            .checked_acl_object(Path::new(r"C:\other"), &id(256), &empty(true))
            .is_err()
    );
    assert!(
        session
            .checked_acl_object(alias, &id(256), &empty(false))
            .is_err()
    );
    assert!(!session.filesystem_cleanup_complete());
    session.finish().unwrap();
    assert_eq!(fs::read(&store.state_path).unwrap(), before);

    let mut session = store
        .begin_launch(store.launch_snapshot().unwrap())
        .unwrap();
    assert!(session.index.is_some());
    session
        .begin_acl_mutation(child.into(), id(256), empty(true), empty(false))
        .unwrap();
    assert!(session.index.is_some());
    assert_eq!(session.metadata().acl_objects.paths.len(), 1);
    session
        .resolve_acl_mutation(&id(256), &empty(false))
        .unwrap();
    session.finish().unwrap();
    state.acl_objects.replace(child, None).unwrap();
    assert_eq!(store.files().inspect().unwrap(), state);
}

#[test]
fn a_session_reuses_a_small_index_and_rejects_a_changed_row() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    for i in 1..=8 {
        add(&mut state, i, &PathBuf::from(format!(r"C:\work\file{i}")));
    }
    legacy(&store, &state.encode().unwrap());
    store.verify().unwrap();
    assert!(store.launch_snapshot().unwrap().is_none());
    let _pin = store.cache.enter();
    for _ in 0..2 {
        let session = store.begin_launch(None).unwrap();
        assert!(session.index.is_some());
        session.finish().unwrap();
    }
    let db = Connection::open(&store.state_path).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
    assert_eq!(
        db.execute(
            "UPDATE acl SET value=zeroblob(length(value)) WHERE id=?1",
            rusqlite::params![id(8).key()]
        )
        .unwrap(),
        1
    );
    drop(db);
    assert!(store.begin_launch(None).is_err());
}

#[test]
fn a_peer_commit_with_the_same_header_and_object_count_invalidates_the_index() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    let path = PathBuf::from(r"C:\work\data");
    let mut session = store.begin().unwrap();
    session
        .begin_acl_mutation(path.clone(), id(1), empty(false), empty(true))
        .unwrap();
    session.resolve_acl_mutation(&id(1), &empty(true)).unwrap();
    session.finish().unwrap();
    assert!(store.launch_snapshot().unwrap().is_none());
    // Warm the byte-image check before another process commits an equally
    // sized object table. The prior image must no longer qualify.
    let _pin = store.cache.enter();
    store
        .begin_launch(Some(read(&store)))
        .unwrap()
        .finish()
        .unwrap();
    store.begin_launch(None).unwrap().finish().unwrap();
    let peer = store.clone();
    let changed = path.clone();
    std::thread::spawn(move || {
        let mut writer = peer.begin().unwrap();
        writer
            .begin_acl_mutation(changed.clone(), id(1), empty(true), empty(false))
            .unwrap();
        writer.resolve_acl_mutation(&id(1), &empty(false)).unwrap();
        writer
            .begin_acl_mutation(changed, id(2), empty(false), empty(true))
            .unwrap();
        writer.resolve_acl_mutation(&id(2), &empty(true)).unwrap();
        writer.finish().unwrap();
    })
    .join()
    .unwrap();
    let session = store.begin_launch(None).unwrap();
    assert!(session.index.is_none());
    assert!(session.managed_identity(&id(1)).is_none());
    assert!(
        session
            .checked_acl_object(&path, &id(2), &empty(true))
            .unwrap()
            .is_some()
    );
    session.finish().unwrap();
}

#[test]
fn interrupted_journal_is_replayed_instead_of_reusing_a_clean_index() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    store.verify().unwrap();
    let snapshot = read(&store);
    let path = PathBuf::from(r"C:\work\pending");
    let mut writer = store.begin().unwrap();
    writer
        .begin_acl_mutation(path.clone(), id(1), empty(false), empty(true))
        .unwrap();
    drop(writer);
    let session = store.begin_launch(Some(snapshot)).unwrap();
    assert!(session.index.is_none());
    assert_eq!(session.pending_acl_path(), Some(path.as_path()));
    session.finish().unwrap();
    assert!(try_read(&store).unwrap().is_none());
    let mut session = store.begin().unwrap();
    session.resolve_acl_mutation(&id(1), &empty(false)).unwrap();
    session.finish().unwrap();
    assert!(try_read(&store).unwrap().is_some());
}

#[test]
fn reopening_a_different_database_file_requires_full_verification() {
    let (dir, store) = fixture();
    legacy(&store, LEGACY);
    store.verify().unwrap();
    let snapshot = read(&store);
    let original = dir.path().join("original");
    fs::rename(&store.state_path, &original).unwrap();
    let mut replacement = store.files().create(&store.state_path).unwrap();
    replacement.write_all(&fs::read(original).unwrap()).unwrap();
    drop(replacement);
    let session = store.begin_launch(Some(snapshot)).unwrap();
    assert!(session.index.is_none());
    session.finish().unwrap();
}

#[test]
fn distinct_valid_rows_with_the_same_native_path_require_duplicate_detection() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    add(&mut state, 1, Path::new(r"C:\work\one"));
    add(&mut state, 2, Path::new(r"C:\work\two"));
    legacy(&store, &state.encode().unwrap());
    store.verify().unwrap();
    let snapshot = read(&store);

    // Generate a second, valid row with the same identity and descriptor
    // as "two", but an equivalent spelling of "one". All row bindings hold.
    let (_peer_dir, peer) = fixture();
    let mut alternate = CapabilityState::decode(LEGACY).unwrap();
    add(&mut alternate, 2, Path::new(r"\\?\C:\WORK\ONE"));
    legacy(&peer, &alternate.encode().unwrap());
    peer.verify().unwrap();
    let row: Vec<u8> = Connection::open(&peer.state_path)
        .unwrap()
        .query_row("SELECT value FROM acl", [], |row| row.get(0))
        .unwrap();
    let db = Connection::open(&store.state_path).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
    assert_eq!(
        db.execute(
            "UPDATE acl SET value=?1 WHERE id=?2",
            rusqlite::params![row, id(2).key()]
        )
        .unwrap(),
        1
    );
    drop(db);
    assert!(try_read(&store).unwrap().is_none());
    assert!(store.begin_launch(Some(snapshot)).is_err());
    assert!(store.verify().is_err());
}

#[test]
fn session_cache_rechecks_the_database_and_releases_its_last_pin() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    store.verify().unwrap();
    let first = store.cache.enter();
    let second = store.cache.enter();
    assert!(Arc::ptr_eq(&first, &second));
    let before = fs::read(&store.state_path).unwrap();
    store
        .begin_launch(Some(read(&store)))
        .unwrap()
        .finish()
        .unwrap();
    drop(first);
    let next = store.begin_launch(None).unwrap();
    assert!(next.index.is_some());
    next.finish().unwrap();
    assert_eq!(fs::read(&store.state_path).unwrap(), before);
    fs::write(&store.state_path, b"broken").unwrap();
    assert!(store.begin_launch(None).is_err());
    drop(second);
    assert!(store.cache.pin().is_none());
}

#[test]
fn imported_authorities_have_no_guessed_project_owner() {
    let mut old = CapabilityState::decode(LEGACY).unwrap();
    add(&mut old, 1, Path::new(r"C:\project"));
    let mut source = serde_json::to_value(&old).unwrap();
    source.as_object_mut().unwrap().remove("unassigned");
    source.as_object_mut().unwrap().remove("projects");
    let state = CapabilityState::decode(&serde_json::to_vec(&source).unwrap()).unwrap();
    assert!(state.unassigned);
    assert!(!CapabilityState::decode(LEGACY).unwrap().unassigned);
}

#[test]
fn interrupted_cleanup_rechecks_the_migrated_identities_on_retry() {
    let (_dir, store) = fixture();
    let mut old = CapabilityState::decode(LEGACY).unwrap();
    add(&mut old, 1, Path::new(r"C:\cache"));
    add(&mut old, 2, Path::new(r"C:\cache\index"));
    let mut source = serde_json::to_value(&old).unwrap();
    source.as_object_mut().unwrap().remove("unassigned");
    source.as_object_mut().unwrap().remove("projects");
    let json = legacy(&store, &serde_json::to_vec(&source).unwrap());

    // The previous CLI imported the journal, then stopped before the
    // checkpoint. The cache can change again before the user retries.
    let mut first = store.begin().unwrap();
    assert!(store.state_path.is_file());
    assert!(!json.exists());
    let file = first.managed_identity(&id(2)).unwrap().clone();
    first.retire_deleted_acl(&file).unwrap();
    drop(first);

    let mut retry = store.begin().unwrap();
    assert!(retry.metadata().unassigned);
    assert_eq!(retry.managed_identity(&id(2)), Some(&file));
    assert!(retry.managed_identity(&id(3)).is_none());
    let directory = retry.managed_identity(&id(1)).unwrap().clone();
    retry.retire_deleted_acl(&file).unwrap();
    retry.retire_deleted_acl(&directory).unwrap();
    retry.forget_projects(None).unwrap();
    retry.finish().unwrap();
    let done = store.begin().unwrap();
    assert_eq!(done.managed_acl_objects().count(), 0);
    assert!(!done.metadata().unassigned);
}

#[test]
fn cleanup_returns_unused_pages_and_keeps_the_surviving_descriptor() {
    let (_dir, store) = fixture();
    let mut initial = CapabilityState::decode(LEGACY).unwrap();
    let prefix = PathBuf::from(r"C:\work").join("directory\\".repeat(100));
    for i in 1..=128 {
        add(&mut initial, i, &prefix.join(i.to_string()));
    }
    legacy(&store, &initial.encode().unwrap());
    store.verify().unwrap();
    let size = || fs::metadata(&store.state_path).unwrap().len();
    let full = size();
    let mut state = store.begin().unwrap();
    for i in 2..=128 {
        let object = state.managed_identity(&id(i)).unwrap().clone();
        state.retire_deleted_acl(&object).unwrap();
    }
    state.finish().unwrap();
    assert!(size() < full);
    let state = store.begin().unwrap();
    assert_eq!(state.managed_acl_objects().count(), 1);
    assert!(
        state
            .checked_acl_object(&prefix.join("1"), &id(1), &empty(true))
            .unwrap()
            .is_some()
    );
    state.finish().unwrap();
}

#[test]
fn disjoint_insert_keeps_the_compact_index_and_checks_both_kinds_of_alias() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    for n in 1..=12 {
        add(&mut state, n, &PathBuf::from(format!(r"C:\A\{n}")));
    }
    legacy(&store, &state.encode().unwrap());
    store.verify().unwrap();
    let mut change = store.begin_launch(Some(read(&store))).unwrap();
    let fresh = Path::new(r"C:\B\new");
    change
        .begin_acl_mutation(fresh.to_owned(), id(22), empty(false), empty(true))
        .unwrap();
    change.resolve_acl_mutation(&id(22), &empty(true)).unwrap();
    assert_eq!(change.index.as_ref().unwrap().len(), 12);
    assert_eq!(change.metadata().acl_objects.paths.len(), 1);
    for (path, number) in [(fresh, 1), (Path::new(r"c:\a\1"), 22)] {
        assert!(
            change
                .checked_acl_object(path, &id(number), &empty(true))
                .is_err()
        );
    }
    assert!(change.managed_ancestor(&fresh.join("leaf")).is_some());
    assert!(change.managed_ancestor(Path::new(r"c:\a\1\leaf")).is_some());
    change.finish().unwrap();
    add(&mut state, 22, fresh);
    assert_eq!(store.files().inspect().unwrap(), state);
}
