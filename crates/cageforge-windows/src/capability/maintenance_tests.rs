// SPDX-License-Identifier: Apache-2.0

//! Exercise version transitions, torn migrations and schema corruption
//! behind the setup lease. Public operations never expose the SQLite handle.

use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::{LEGACY, archive, empty, fixture, legacy, snapshots, test_store};
use crate::capability::maintenance::FOREGROUND;
use crate::capability::state::{
    CapabilityRole, CapabilityState, ManagedAclObject, ManagedAclParent, PersistedFileIdentity,
    ProjectUse,
    database::{self, Maintenance},
};
use crate::capability::store::CapabilityStateStore;

fn project(index: u8, name: &str) -> ProjectUse {
    ProjectUse {
        root: PathBuf::from(format!(r"C:\work\project-{index}")),
        identity: PersistedFileIdentity::new(9, [index; 16]),
        profile: name.repeat(64),
        package: "b".repeat(64),
        capability: false,
    }
}

fn old_state() -> CapabilityState {
    let mut state = CapabilityState::decode(LEGACY).unwrap();
    for project in [project(1, "a"), project(2, "a"), project(3, "c")] {
        state
            .ensure_authority(
                &project.profile,
                CapabilityRole::ProfileGuard,
                project.root.clone(),
            )
            .unwrap();
        state.projects.push(project);
    }
    state
}

fn upgrade(store: &CapabilityStateStore) -> Maintenance {
    let _guard = store.lock().unwrap();
    let (mut state, file) = store.files().open(None).unwrap();
    file.upgrade_maintenance(&mut state).unwrap();
    let current = file.read().unwrap();
    assert_eq!(current.state, state);
    current.maintenance.unwrap()
}

fn metadata(store: &CapabilityStateStore) -> Maintenance {
    let _guard = store.lock().unwrap();
    let db = store
        .files()
        .database(&store.state_path, true, false)
        .unwrap();
    db.maintenance().unwrap().unwrap()
}

#[test]
fn fresh_setup_writes_v2_and_stats_never_repair_or_rewrite_it() {
    let (_dir, store) = fixture();
    let timestamp = database::now();
    let saved = {
        let _guard = store.lock().unwrap();
        let (_, db) = store
            .files()
            .open(Some(|| CapabilityState::decode(LEGACY)))
            .unwrap();
        let mut settings = db.maintenance().unwrap().unwrap();
        assert!(settings.legacy.is_empty());
        assert!(settings.used.is_empty());
        assert!(settings.last_activity >= timestamp);
        settings.last_cleanup = Some(77);
        settings.next_check = 1_400;
        settings.pressure = true;
        settings.deferred = 3;
        db.save_maintenance(&settings).unwrap();
        let mut invalid = settings.clone();
        invalid.legacy.insert("a".repeat(64));
        assert!(db.save_maintenance(&invalid).is_err());
        settings
    };
    let before = fs::read(&store.state_path).unwrap();
    assert_eq!(store.summary().unwrap().cleanup, (Some(77), 3));
    assert_eq!(upgrade(&store), saved);
    assert_eq!(fs::read(&store.state_path).unwrap(), before);
}

#[test]
fn json_import_and_v1_upgrade_preserve_identities_descriptors_and_migration_grace() {
    let (_dir, store) = fixture();
    let mut state = old_state();
    state.unassigned = true;
    let path = PathBuf::from(r"C:\work\old\file");
    state
        .acl_objects
        .replace(
            &path,
            Some(ManagedAclObject {
                path: path.clone(),
                identity: PersistedFileIdentity::new(9, [7; 16]),
                original: empty(false),
                current: empty(true),
                restore_parent: Some(ManagedAclParent::new(
                    PathBuf::from(r"C:\work\old"),
                    PersistedFileIdentity::new(9, [8; 16]),
                    empty(false),
                )),
            }),
        )
        .unwrap();
    let json = legacy(&store, &state.encode().unwrap());
    assert_eq!(store.summary().unwrap().cleanup, (None, 0));
    assert!(json.exists());
    assert!(!store.state_path.exists());
    store.verify().unwrap();
    assert!(!json.exists());
    let v1 = fs::read(&store.state_path).unwrap();
    assert_eq!(store.summary().unwrap().cleanup, (None, 0));
    assert!(
        store
            .files()
            .inspect_with_maintenance()
            .unwrap()
            .1
            .is_none()
    );
    assert_eq!(fs::read(&store.state_path).unwrap(), v1);

    let started = database::now();
    let data = upgrade(&store);
    assert!(data.last_activity >= started);
    assert_eq!(data.used.len(), 2);
    for key in ["a".repeat(64), "c".repeat(64)] {
        assert_eq!(data.used[&key], data.last_activity);
        assert!(data.legacy.contains(&key));
    }
    assert_eq!(store.files().inspect().unwrap(), state);
    assert_eq!(upgrade(&store), data);
}

#[test]
fn activity_follows_distinct_profiles_through_replay_and_manual_prune() {
    let (_dir, store) = fixture();
    legacy(&store, &old_state().encode().unwrap());
    let before = upgrade(&store);
    let new = project(4, "d");
    {
        let mut session = store.begin().unwrap();
        session
            .ensure_authorities(
                &new.profile,
                [(new.root.clone(), CapabilityRole::ProfileGuard)],
            )
            .unwrap();
        session.track_project(new.clone()).unwrap();
        // A crash before the SQLite checkpoint must replay the profile once.
    }
    store.verify().unwrap();
    let mut current = metadata(&store);
    assert_eq!(current.used.len(), 3);
    assert!(current.used.contains_key(&new.profile));
    assert!(!current.legacy.contains(&new.profile));
    assert_eq!(current.legacy, before.legacy);
    assert_eq!(current.used[&"a".repeat(64)], before.used[&"a".repeat(64)]);
    for index in [1, 2] {
        let mut session = store.begin().unwrap();
        session
            .forget_projects(Some(project(index, "a").identity))
            .unwrap();
        session.finish().unwrap();
        current = metadata(&store);
        assert_eq!(current.used.contains_key(&"a".repeat(64)), index == 1);
        assert_eq!(current.legacy.contains(&"a".repeat(64)), index == 1);
    }
    let mut session = store.begin().unwrap();
    session.forget_projects(None).unwrap();
    session.finish().unwrap();
    let cleared = metadata(&store);
    assert!(cleared.used.is_empty());
    assert!(cleared.legacy.is_empty());
}

#[test]
fn every_interrupted_schema_change_recovers_before_the_upgrade_is_retried() {
    // Read the actual DDL and serialized rows back from an identical v1 fixture
    // after upgrade. Simulate power loss after each statement before COMMIT.
    let (_source_dir, source) = test_store();
    upgrade(&source);
    let upgraded = Connection::open(&source.state_path).unwrap();
    let scalar = |sql: &str| {
        upgraded
            .query_row(sql, [], |row| row.get::<_, String>(0))
            .unwrap()
    };
    let schema = scalar("SELECT sql FROM sqlite_schema WHERE name='maintenance'");
    let row = scalar("SELECT quote(value) FROM maintenance WHERE id=0");
    let header = scalar("SELECT quote(value) FROM installation WHERE id=0");
    let statements = [
        schema,
        "PRAGMA user_version=2".to_owned(),
        format!("INSERT INTO maintenance VALUES(0,{row})"),
        format!("UPDATE installation SET value={header} WHERE id=0"),
    ];
    for end in 1..=statements.len() {
        let (_dir, store) = test_store();
        let path = &store.state_path;
        let journal = path.with_extension("db-journal");
        let (dirty, rollback) = {
            let db = Connection::open(path).unwrap();
            db.execute_batch(
                "PRAGMA journal_mode=TRUNCATE;
                 PRAGMA synchronous=FULL;
                 BEGIN IMMEDIATE;",
            )
            .unwrap();
            db.execute_batch(&statements[..end].join(";")).unwrap();
            db.cache_flush().unwrap();
            (fs::read(path).unwrap(), fs::read(&journal).unwrap())
        };
        assert!(rollback.len() > 512);
        fs::write(path, &dirty).unwrap();
        fs::write(&journal, &rollback).unwrap();
        assert!(store.summary().is_err());
        assert_eq!(fs::read(path).unwrap(), dirty);
        assert_eq!(fs::read(&journal).unwrap(), rollback);
        let after = upgrade(&store);
        assert!(after.legacy.is_empty());
        assert_eq!(
            store.files().inspect().unwrap(),
            CapabilityState::decode(LEGACY).unwrap()
        );
        assert_eq!(fs::metadata(&journal).unwrap().len(), 0);
    }
}

#[test]
fn invalid_schemas_or_maintenance_rows_never_become_empty_defaults() {
    for sql in [
        "PRAGMA user_version=99; CREATE TABLE future(id INTEGER)",
        "PRAGMA user_version=0",
        "DELETE FROM maintenance",
        "DROP TABLE maintenance",
        "UPDATE maintenance SET value=zeroblob(length(value))",
        "CREATE TABLE unknown(id INTEGER)",
    ] {
        let (_dir, store) = test_store();
        upgrade(&store);
        let snapshot = snapshots::read(&store);
        let db = Connection::open(&store.state_path).unwrap();
        db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
        db.execute_batch(sql).unwrap();
        drop(db);
        let before = fs::read(&store.state_path).unwrap();
        assert!(store.begin_launch(Some(snapshot)).is_err(), "{sql}");
        let error = store.summary().unwrap_err();
        if sql.contains("99") {
            assert!(error.to_string().contains("user_version 99"), "{error}");
        }
        assert!(store.verify().is_err(), "{sql}");
        assert_eq!(fs::read(&store.state_path).unwrap(), before);
    }
}

#[test]
fn previous_archive_format_survives_an_upgrade_of_the_live_installation() {
    let (_dir, store) = test_store();
    let saved = archive(&store, None);
    let before = fs::read(&saved.state_path).unwrap();
    legacy(&store, LEGACY);
    upgrade(&store);
    assert_eq!(saved.inspect_retired(None).unwrap(), 0);
    assert!(!saved.state_path.with_extension("db-journal").exists());
    assert_eq!(fs::read(&saved.state_path).unwrap(), before);
    saved.verify_retired(None).unwrap();
    let (mut state, db) = saved.files().open(None).unwrap();
    assert!(db.upgrade_maintenance(&mut state).is_err());
    assert!(db.maintenance().unwrap().is_none());
}

#[test]
fn handoff_and_warm_launch_use_the_latest_activity_even_if_no_acl_changed() {
    let (_dir, store) = fixture();
    let mut saved = {
        let _guard = store.lock().unwrap();
        let (_, db) = store.files().open(Some(|| Ok(old_state()))).unwrap();
        db.maintenance().unwrap().unwrap()
    };
    let snapshot = snapshots::read(&store);
    let _pin = store.cache.enter();
    // Change only the separate, checksummed activity row in another caller.
    // An identical ACL digest must not cause a later writer to undo its work.
    for (previous, next) in [(Some(snapshot), 77), (None, 99), (None, 99)] {
        saved.next_check = next;
        saved.used.insert("a".repeat(64), next);
        {
            let _guard = store.lock().unwrap();
            let db = store.files().clean_database().unwrap().unwrap();
            db.save_maintenance(&saved).unwrap();
        }
        let mut session = store.begin_launch(previous).unwrap();
        assert!(session.index.is_some());
        assert_eq!(session.launch_maintenance().unwrap().as_ref(), Some(&saved));
        session.finish().unwrap();
    }
}

#[test]
fn a_foreground_request_survives_a_simultaneous_worker_probe() {
    let (_dir, store) = fixture();
    let timeout = Duration::from_secs(5);
    thread::scope(|scope| {
        let probe = store.range(FOREGROUND, true).unwrap();
        let (started, ready) = mpsc::sync_channel(0);
        let (send, acquired) = mpsc::channel();
        let foreground = &store;
        scope.spawn(move || {
            started.send(()).unwrap();
            send.send(foreground.lock().unwrap()).unwrap();
        });
        ready.recv_timeout(timeout).unwrap();
        // The probe is busy but byte zero is free. A best-effort foreground
        // signal would be lost and let the caller take byte zero immediately.
        assert!(matches!(
            acquired.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let batch = store.range(0, true).unwrap();
        drop(probe);
        let deadline = Instant::now() + timeout;
        while store.range(FOREGROUND, true).is_ok() {
            assert!(Instant::now() < deadline, "lost foreground signal");
            thread::sleep(Duration::from_millis(1));
        }
        drop(batch);
        let _mutation = acquired.recv_timeout(timeout).unwrap();
        assert!(store.range(0, true).is_err());
        assert!(store.range(FOREGROUND, true).is_ok());
    });
    assert!(store.lock().is_ok());
}

#[test]
fn polling_statistics_never_tells_the_worker_to_abandon_a_directory() {
    let (_dir, store) = test_store();
    let probe = store.range(FOREGROUND, true).unwrap();
    thread::scope(|scope| {
        let (send, received) = mpsc::channel();
        let reader = &store;
        let mutation = store.range(0, true).unwrap();
        scope.spawn(move || send.send(reader.summary()).unwrap());
        // A status read must wait for the checkpoint but never the probe.
        assert!(matches!(
            received.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(mutation);
        let result = received.recv_timeout(Duration::from_secs(5));
        drop(probe);
        result.unwrap().unwrap();
    });
}
