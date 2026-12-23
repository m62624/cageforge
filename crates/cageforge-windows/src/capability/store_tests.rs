// SPDX-License-Identifier: Apache-2.0

//! Private persistence boundaries. These fixtures leave a journal at exact
//! commit boundaries that cannot be chosen through the public launch API.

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
        let path = store.state_path.with_extension(extension);
        let alias = dir.path().join("alias");
        fs::hard_link(&path, &alias).unwrap();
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
        let db = Connection::open(&store.state_path).unwrap();
        db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
        assert_eq!(db.execute(sql, []).unwrap(), 1);
        drop(db);
        let damaged = fs::read(&store.state_path).unwrap();
        assert!(store.verify().is_err());
        assert_eq!(fs::read(&store.state_path).unwrap(), damaged);
    }
}
