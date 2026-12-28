// SPDX-License-Identifier: Apache-2.0

//! Private persistence boundaries. These fixtures leave a journal at exact
//! commit boundaries that cannot be chosen through the public launch API.

#[path = "maintenance_tests.rs"]
mod maintenance;
#[path = "snapshot_tests.rs"]
mod snapshots;

use std::fs;

use rusqlite::{Connection, OpenFlags};

use super::*;

const LEGACY: &[u8] = br#"{"version":1,"namespace_sid":"S-1-5-21-1-2-3-4","entries":[],"acl_objects":[],"materialized_objects":[]}"#;

fn fixture() -> (tempfile::TempDir, CapabilityStateStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = CapabilityStateStore::new(dir.path(), &crate::win::current_user_sid().unwrap());
    drop(store.files().create(&store.lock_path).unwrap());
    (dir, store)
}

fn legacy(store: &CapabilityStateStore, bytes: &[u8]) -> PathBuf {
    let path = store.state_path.with_extension("json");
    let mut file = store.files().create(&path).unwrap();
    file.write_all(bytes).unwrap();
    path
}

pub(crate) fn test_store() -> (tempfile::TempDir, CapabilityStateStore) {
    let (dir, store) = fixture();
    legacy(&store, LEGACY);
    store.verify().unwrap();
    (dir, store)
}

fn empty(protected: bool) -> PersistedDacl {
    PersistedDacl::new(vec![2, 0, 8, 0, 0, 0, 0, 0], protected).unwrap()
}

#[test]
fn migration_replays_the_original_chain_once_and_never_masks_database_errors() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    state
        .begin_acl_mutation(
            PathBuf::from(r"C:\work\file"),
            PersistedFileIdentity::new(1, [2; 16]),
            empty(false),
            empty(true),
        )
        .unwrap();
    // A pending ACL intent in the released format has no project attribution.
    // Migration keeps the intent and must require full cleanup.
    state.unassigned = true;
    let intent = Record::intent(state.pending_acl_mutation.as_ref().unwrap(), &mut None);
    let mut bytes = LEGACY.to_vec();
    bytes.extend(journal::frame(&journal::digest(LEGACY), &intent).unwrap().0);
    let path = legacy(&store, &bytes);
    store.validate_primary().unwrap();
    assert!(!store.state_path.exists());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    store.verify().unwrap();
    assert!(!path.exists());
    assert_eq!(store.files().inspect().unwrap(), state);
    let path = legacy(&store, LEGACY);
    assert_eq!(store.files().open(None).unwrap().0, state);
    fs::write(&store.state_path, b"broken").unwrap();
    assert!(store.verify().is_err());
    assert_eq!(fs::read(&store.state_path).unwrap(), b"broken");
    assert_eq!(fs::read(path).unwrap(), LEGACY);
}

#[test]
fn failed_import_preserves_legacy_and_rejects_an_aliased_source() {
    let (dir, store) = fixture();
    let path = legacy(&store, b"{}");
    assert!(store.verify().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"{}");
    fs::write(&path, LEGACY).unwrap();
    fs::hard_link(&path, dir.path().join("alias")).unwrap();
    assert!(store.verify().is_err());
    assert!(!store.state_path.exists());
    assert_eq!(fs::read(path).unwrap(), LEGACY);
}

#[test]
fn interrupted_import_deletes_only_the_verified_original() {
    let (_dir, store) = fixture();
    let path = legacy(&store, b"different");
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    drop(store.files().create(&store.state_path).unwrap());
    let db = store
        .files()
        .database(&store.state_path, false, true)
        .unwrap();
    let source = database::Migration {
        backup: false,
        digest: journal::digest(LEGACY),
    };
    db.checkpoint(&mut state, Some(&source)).unwrap();
    drop(db);
    assert!(store.verify().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"different");
    fs::write(&path, LEGACY).unwrap();
    store.validate_primary().unwrap();
    assert!(path.exists());
    store.verify().unwrap();
    assert!(!path.exists());
    let db = store
        .files()
        .database(&store.state_path, true, false)
        .unwrap();
    assert!(db.read().unwrap().migration.is_none());
}

#[test]
fn interrupted_log_requires_the_matching_complete_chain_and_replays_once() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    let path = PathBuf::from(r"C:\work\file");
    let id = PersistedFileIdentity::new(1, [7; 16]);
    {
        let mut session = store.begin().unwrap();
        session
            .begin_acl_mutation(path.clone(), id.clone(), empty(false), empty(true))
            .unwrap();
        // Leave a durable intent without a checkpoint.
    }
    let log = store.state_path.with_extension("intent");
    let bytes = fs::read(&log).unwrap();
    fs::rename(&log, log.with_extension("missing")).unwrap();
    assert!(store.verify().is_err());
    fs::rename(log.with_extension("missing"), &log).unwrap();
    for index in [0, 32, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        fs::write(&log, &bad).unwrap();
        assert!(store.verify().is_err());
        assert_eq!(fs::read(&log).unwrap(), bad);
    }
    fs::write(&log, &bytes[..bytes.len() - 1]).unwrap();
    assert!(store.verify().is_err());
    fs::write(&log, &bytes).unwrap();
    store.validate_primary().unwrap();
    assert!(log.exists());
    let mut recovered = store.begin().unwrap();
    assert_eq!(recovered.pending_acl_path(), Some(path.as_path()));
    assert!(!log.exists());
    recovered.resolve_acl_mutation(&id, &empty(true)).unwrap();
    recovered.finish().unwrap();
    assert!(!log.exists());
    let before = fs::read(&store.state_path).unwrap();
    store.verify().unwrap();
    assert_eq!(fs::read(&store.state_path).unwrap(), before);
    assert_eq!(store.files().inspect().unwrap().acl_objects.paths.len(), 1);
}

#[test]
fn failed_journal_io_never_advances_the_chain_or_releases_the_pin() {
    let fixture = tempfile::NamedTempFile::new().unwrap();
    let path = fixture.path();
    for file in [File::open(path).unwrap(), fixture.reopen().unwrap()] {
        // Read-only handle rejects the write. The writable handle starts
        // one byte earlier than expected, so exact readback must fail.
        let mut writer = JournalWriter {
            file,
            digest: [9; 32],
            offset: 1,
            last: None,
            buffer: Vec::new(),
            readback: Vec::new(),
            receipts: Vec::new(),
            verified: Some(fixture.reopen().unwrap()),
        };
        assert!(matches!(
            writer.flush(path, None),
            Err(CapabilityStateStoreError::Write { .. })
        ));
        assert_eq!(writer.digest, [9; 32]);
        assert_eq!(writer.offset, 1);
        assert!(writer.verified.is_some());
    }
}

fn count(store: &CapabilityStateStore) -> (i64, i64) {
    let db =
        Connection::open_with_flags(&store.state_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.query_row(
        "SELECT (SELECT count(*) FROM acl), (SELECT count(*) FROM descriptors)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

#[test]
fn recurring_commands_share_one_template_and_recycle_restored_rows() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    let mut size = 0;
    for cycle in 0..5u8 {
        let mut session = store.begin().unwrap();
        for i in 1..=32u8 {
            let id = PersistedFileIdentity::new(3, [i; 16]);
            let path = PathBuf::from(format!(r"C:\work\file-{i:02}"));
            session
                .begin_acl_mutation(path, id.clone(), empty(false), empty(true))
                .unwrap();
            session.resolve_acl_mutation(&id, &empty(true)).unwrap();
        }
        session.finish().unwrap();
        assert_eq!(count(&store), (32, 1));
        let bytes = fs::read(&store.state_path).unwrap();
        if cycle == 0 {
            size = bytes.len();
        }
        assert_eq!(bytes.len(), size);
        for _ in 0..3 {
            store.verify().unwrap();
        }
        assert_eq!(bytes, fs::read(&store.state_path).unwrap());
        let mut session = store.begin().unwrap();
        for i in 1..=32u8 {
            let id = PersistedFileIdentity::new(3, [i; 16]);
            let path = PathBuf::from(format!(r"C:\work\file-{i:02}"));
            session
                .begin_acl_mutation(path, id.clone(), empty(true), empty(false))
                .unwrap();
            session.resolve_acl_mutation(&id, &empty(false)).unwrap();
        }
        session.finish().unwrap();
        assert_eq!(count(&store), (0, 0));
        assert_eq!(
            fs::metadata(store.state_path.with_extension("db-journal"))
                .unwrap()
                .len(),
            0
        );
        assert!(!store.state_path.with_extension("intent").exists());
    }
}

#[test]
fn checkpoint_rejects_a_missing_update_even_when_the_row_count_matches() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    let id = PersistedFileIdentity::new(5, [9; 16]);
    let path = PathBuf::from(r"C:\work\document");
    let mut session = store.begin().unwrap();
    session
        .begin_acl_mutation(path, id.clone(), empty(false), empty(true))
        .unwrap();
    session.resolve_acl_mutation(&id, &empty(true)).unwrap();
    session.finish().unwrap();

    // Model an omitted database write after the changed-identity set was built.
    // Both versions are internally valid, including their checksums and counts.
    for change in 0..3 {
        let (mut state, db) = store.files().open(None).unwrap();
        let record = state.acl_objects.paths.values_mut().next().unwrap();
        match change {
            0 => record.path = PathBuf::from(r"C:\WORK\document"),
            1 => std::mem::swap(&mut record.original, &mut record.current),
            _ => {
                record.restore_parent = Some(ManagedAclParent::new(
                    PathBuf::from(r"C:\work"),
                    PersistedFileIdentity::new(5, [10; 16]),
                    empty(true),
                ))
            }
        }
        state.validate().unwrap();
        state.acl_objects.changed = Some(Default::default());
        db.arm(&[1; 32]).unwrap();
        assert!(matches!(
            db.checkpoint(&mut state, None),
            Err(database::DatabaseError::Invalid)
        ));
        assert_eq!(state.acl_objects.paths.len(), 1);
    }
}

#[test]
fn migration_and_delta_writes_keep_paths_and_descriptor_dependencies_distinct() {
    let (_dir, store) = fixture();
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    let paths = [
        r"C:\work\long-directory-name\long-unicode-данные.txt",
        r"C:\work\a",
        r"C:\work\another",
    ];
    // Lexical path order differs from the little-endian identity blob order.
    for (i, path) in paths.iter().enumerate() {
        let path = PathBuf::from(path);
        let mut file_id = [0; 16];
        file_id[..2].copy_from_slice(&[2, 1, 256u16][i].to_le_bytes());
        let identity = PersistedFileIdentity::new(9, file_id);
        let parent = (i == 1).then(|| {
            ManagedAclParent::new(
                PathBuf::from(r"C:\work"),
                PersistedFileIdentity::new(9, [7; 16]),
                empty(false),
            )
        });
        let object = ManagedAclObject {
            path: path.clone(),
            identity,
            original: empty(false),
            current: empty(true),
            restore_parent: parent,
        };
        state.acl_objects.replace(&path, Some(object)).unwrap();
    }
    let old = legacy(&store, &state.encode().unwrap());
    let imported = store.begin().unwrap();
    assert_eq!(imported.state, state);
    assert!(!old.exists());
    imported.finish().unwrap();
    assert_eq!(count(&store), (3, 2));

    // The import returns the JSON snapshot. Sharing starts on SQLite load.
    let mut session = store.begin().unwrap();
    assert_eq!(session.state, state);
    let first = session
        .managed_identity(&PersistedFileIdentity::new(9, 2u128.to_le_bytes()))
        .unwrap();
    let third = session
        .managed_identity(&PersistedFileIdentity::new(9, 256u128.to_le_bytes()))
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &first.current.bytes,
        &third.current.bytes
    ));
    let id = PersistedFileIdentity::new(9, 1u128.to_le_bytes());
    session
        .begin_acl_mutation(paths[1].into(), id.clone(), empty(true), empty(false))
        .unwrap();
    session.resolve_acl_mutation(&id, &empty(false)).unwrap();
    session.finish().unwrap();
    assert_eq!(count(&store), (2, 1));
    store.validate_primary().unwrap();
}

#[test]
fn recovery_preserves_the_last_checkpoint_across_a_torn_sqlite_transaction() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    store.verify().unwrap();
    let journal = store.state_path.with_extension("db-journal");
    let before = fs::read(&store.state_path).unwrap();
    // Capture a hot SQLite rollback journal after dirty pages hit the DB,
    // then reproduce exactly that pair without asking SQLite to close cleanly.
    let (dirty, rollback) = {
        let db = Connection::open(&store.state_path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=TRUNCATE;
                          PRAGMA synchronous=FULL;
                          BEGIN IMMEDIATE;
                          UPDATE installation SET value=zeroblob(131072) WHERE id=0;",
        )
        .unwrap();
        db.cache_flush().unwrap();
        (
            fs::read(&store.state_path).unwrap(),
            fs::read(&journal).unwrap(),
        )
    };
    assert_ne!(before, dirty);
    assert!(rollback.len() > 512);
    fs::write(&store.state_path, &dirty).unwrap();
    fs::write(&journal, &rollback).unwrap();
    assert!(store.validate_primary().is_err());
    assert_eq!(fs::read(&store.state_path).unwrap(), dirty);
    assert_eq!(fs::read(&journal).unwrap(), rollback);
    store.verify().unwrap();
    assert_eq!(
        store.files().inspect().unwrap(),
        CapabilityState::decode(LEGACY).unwrap()
    );
    assert_eq!(fs::metadata(&journal).unwrap().len(), 0);
}

#[test]
fn database_and_rollback_files_must_have_unique_verified_paths() {
    for extension in ["db", "db-journal"] {
        let (dir, store) = fixture();
        legacy(&store, LEGACY);
        store.verify().unwrap();
        let snapshot = snapshots::read(&store);
        let path = store.state_path.with_extension(extension);
        let alias = dir.path().join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(store.begin_launch(Some(snapshot)).is_err());
        assert!(store.validate_primary().is_err());
        assert!(store.verify().is_err());
        fs::remove_file(alias).unwrap();
        store.verify().unwrap();
    }
}

#[test]
fn malformed_rows_never_replace_the_original_descriptor() {
    for sql in [
        "UPDATE acl SET value=zeroblob(length(value))",
        "UPDATE acl SET id=zeroblob(24)",
        "UPDATE descriptors SET value=zeroblob(length(value))",
        "UPDATE descriptors SET digest=zeroblob(32)",
        "UPDATE acl SET descriptor=descriptor+1",
        "DELETE FROM acl",
        "DELETE FROM descriptors",
    ] {
        let (_dir, store) = fixture();
        legacy(&store, LEGACY);
        let mut session = store.begin().unwrap();
        let id = PersistedFileIdentity::new(9, [14; 16]);
        session
            .begin_acl_mutation(
                PathBuf::from(r"C:\work\file"),
                id.clone(),
                empty(false),
                empty(true),
            )
            .unwrap();
        session.resolve_acl_mutation(&id, &empty(true)).unwrap();
        session.finish().unwrap();
        let snapshot = snapshots::read(&store);
        let db = Connection::open(&store.state_path).unwrap();
        db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
        assert_eq!(db.execute(sql, []).unwrap(), 1);
        drop(db);
        let damaged = fs::read(&store.state_path).unwrap();
        assert!(store.begin_launch(Some(snapshot)).is_err());
        assert!(snapshots::try_read(&store).is_err());
        assert!(store.verify().is_err());
        assert_eq!(fs::read(&store.state_path).unwrap(), damaged);
    }
}

#[test]
fn valid_template_bytes_and_matching_row_ids_do_not_replace_the_original_binding() {
    let (_dir, store) = fixture();
    legacy(&store, LEGACY);
    let mut session = store.begin().unwrap();
    let id = PersistedFileIdentity::new(11, [3; 16]);
    session
        .begin_acl_mutation(
            r"C:\work\object".into(),
            id.clone(),
            empty(false),
            empty(true),
        )
        .unwrap();
    session.resolve_acl_mutation(&id, &empty(true)).unwrap();
    session.finish().unwrap();
    let db = Connection::open(&store.state_path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=TRUNCATE;
        UPDATE descriptors SET id=id+1;
        UPDATE acl SET descriptor=descriptor+1;",
    )
    .unwrap();
    drop(db);
    assert!(store.validate_primary().is_err());

    let db = Connection::open(&store.state_path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=TRUNCATE;
        UPDATE descriptors SET id=id-1;
        UPDATE acl SET descriptor=descriptor-1;",
    )
    .unwrap();
    drop(db);
    store.validate_primary().unwrap();

    // Keep the same local ID but substitute another independently valid pair.
    let bytes =
        postcard::to_stdvec(&(empty(true), empty(false), None::<ManagedAclParent>)).unwrap();
    let db = Connection::open(&store.state_path).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
    db.execute(
        "UPDATE descriptors SET digest=?1, value=?2",
        rusqlite::params![journal::digest(&bytes), bytes],
    )
    .unwrap();
    drop(db);
    assert!(store.validate_primary().is_err());
    assert!(store.verify().is_err());
}

// Mimic the helper's final rename. A newly retired DB has no sidecar.
fn archive(store: &CapabilityStateStore, group: Option<&str>) -> CapabilityStateStore {
    let (state, _) = store.inspect().unwrap();
    let path = store
        .state_path
        .with_file_name(state.retired_name(group).unwrap());
    fs::remove_file(store.state_path.with_extension("db-journal")).unwrap();
    fs::rename(&store.state_path, &path).unwrap();
    store.retired(path)
}

#[test]
fn archive_inspection_is_read_only_and_discard_is_limited_to_the_verified_archive() {
    let (dir, store) = test_store();
    let group = Some("S-1-5-21-1-2-3-1004");
    let id = PersistedFileIdentity::new(1, [2; 16]);
    let mut state = store.begin().unwrap();
    state
        .begin_acl_mutation(
            r"C:\work\file".into(),
            id.clone(),
            empty(false),
            empty(true),
        )
        .unwrap();
    state.resolve_acl_mutation(&id, &empty(true)).unwrap();
    let user = tempfile::tempdir().unwrap();
    let directory = user.path().canonicalize().unwrap();
    let marker = directory.join(".cageforge-materialized-path");
    fs::write(&marker, [7; 32]).unwrap();
    state
        .begin_materialization(
            directory.clone(),
            empty(true),
            marker.clone(),
            empty(true),
            [7; 32],
        )
        .unwrap();
    state
        .resolve_materialization(Some(MaterializationEvidence::new(
            PersistedFileIdentity::new(1, [3; 16]),
            empty(true),
            PersistedFileIdentity::new(1, [4; 16]),
            empty(true),
            [7; 32],
        )))
        .unwrap();
    state.begin_materialization_removal(&directory).unwrap();
    state.finish().unwrap();
    let saved = archive(&store, group);
    let path = &saved.state_path;
    let before = fs::read(path).unwrap();
    // One managed ACL and one materialized directory, including its
    // already verified marker removal intent. Never count the intent twice.
    assert_eq!(saved.inspect_retired(group).unwrap(), 2);
    assert!(saved.discard_retired(None, false).is_err());
    assert!(saved.discard_retired(group, true).is_err());
    assert!(!path.with_extension("db-journal").exists());
    assert_eq!(fs::read(path).unwrap(), before);

    // A new install in the same directory is a different journal.
    legacy(&store, LEGACY);
    store.verify().unwrap();
    let live = fs::read(&store.state_path).unwrap();
    store.uninstall_digest().unwrap();
    let stale = legacy(&store, LEGACY);
    assert!(store.uninstall_digest().is_err());
    assert_eq!(fs::read(&stale).unwrap(), LEGACY);
    fs::remove_file(stale).unwrap();
    assert!(store.inspect_retired(group).is_err());
    assert!(store.discard_retired(group, false).is_err());
    let foreign = dir.path().join("unrelated");
    fs::create_dir(&foreign).unwrap();
    let relocated = foreign.join(path.file_name().unwrap());
    fs::rename(path, &relocated).unwrap();
    assert!(
        store
            .retired(relocated.clone())
            .discard_retired(group, false)
            .is_err()
    );
    fs::rename(&relocated, path).unwrap();

    let alias = dir.path().join("alias");
    fs::hard_link(path, &alias).unwrap();
    assert!(saved.inspect_retired(group).is_err());
    assert!(saved.discard_retired(group, false).is_err());
    fs::remove_file(alias).unwrap();
    let mut digest = saved
        .files()
        .read_retired(group)
        .unwrap()
        .1
        .cleanup_digest()
        .unwrap();
    digest[0] ^= 1;
    assert!(saved.files().retire_handle(digest).is_err());
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(saved.discard_retired(group, false).unwrap(), 2);
    assert_eq!(fs::read(&marker).unwrap(), [7; 32]);
    assert!(!path.exists());
    assert_eq!(fs::read(&store.state_path).unwrap(), live);
    store.verify().unwrap();
}

#[test]
fn archive_discard_rejects_wrong_names_and_outstanding_writes() {
    let (_dir, store) = test_store();
    let saved = archive(&store, None);
    let path = &saved.state_path;
    let before = fs::read(path).unwrap();
    let wrong = path.with_file_name(format!("recovery-none.{}.db", "0".repeat(64)));
    fs::rename(path, &wrong).unwrap();
    assert!(
        store
            .retired(wrong.clone())
            .discard_retired(None, false)
            .is_err()
    );
    fs::rename(wrong, path).unwrap();

    for suffix in ["intent", "db.next", "db-journal", "db-wal", "db-shm"] {
        let sidecar = path.with_extension(suffix);
        saved
            .files()
            .create(&sidecar)
            .unwrap()
            .write_all(b"pending")
            .unwrap();
        assert!(saved.inspect_retired(None).is_err());
        assert!(saved.discard_retired(None, false).is_err());
        assert_eq!(fs::read(&sidecar).unwrap(), b"pending");
        assert_eq!(fs::read(path).unwrap(), before);
        fs::remove_file(sidecar).unwrap();
    }
    saved.verify_retired(None).unwrap();
    let rollback = path.with_extension("db-journal");
    assert!(rollback.is_file());
    assert_eq!(saved.inspect_retired(None).unwrap(), 0);
    assert_eq!(saved.discard_retired(None, true).unwrap(), 0);
    assert!(!path.exists());
    assert!(!rollback.exists());
}

#[test]
fn archive_discard_never_resolves_an_interrupted_acl_mutation() {
    let (_dir, store) = test_store();
    let mut session = store.begin().unwrap();
    session
        .begin_acl_mutation(
            r"C:\work\file".into(),
            PersistedFileIdentity::new(1, [2; 16]),
            empty(false),
            empty(true),
        )
        .unwrap();
    session.finish().unwrap();
    let saved = archive(&store, None);
    let before = fs::read(&saved.state_path).unwrap();
    assert!(saved.inspect_retired(None).is_err());
    assert!(saved.discard_retired(None, false).is_err());
    assert_eq!(fs::read(&saved.state_path).unwrap(), before);
}
