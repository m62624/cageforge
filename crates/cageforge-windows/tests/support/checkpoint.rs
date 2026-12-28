// SPDX-License-Identifier: Apache-2.0

//! Independent checkpoint checks. Fixtures adjust maintenance timestamps
//! only when commands are gated or finished.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};

pub(super) struct Walk {
    pub(super) bytes: Vec<u8>,
    pub(super) managed: Managed,
    modified: SystemTime,
    maintenance: Maintenance,
}

#[derive(PartialEq, Eq)]
pub(super) struct Managed {
    installation: Vec<u8>,
    objects: Vec<(Vec<u8>, i64, Vec<u8>)>,
    descriptors: Vec<(i64, Vec<u8>, Vec<u8>)>,
}

#[derive(PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Maintenance {
    next_check: u64,
    last_cleanup: Option<u64>,
    deferred: u64,
    pressure: bool,
    last_activity: u64,
    used: BTreeMap<String, u64>,
    legacy: BTreeSet<String>,
}

type Header = (
    u8,
    u64,
    u32,
    String,
    Vec<Entry>,
    Vec<()>,
    Vec<Pipe>,
    Option<()>,
);

type Pipe = (String, String, Dacl, Dacl);

type Entry = (String, u32, PathBuf, String);

type Dacl = (Vec<u8>, bool);

fn open(path: &Path) -> Result<(Connection, Header), Box<dyn Error>> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let header: Vec<u8> = db.query_row("SELECT value FROM installation WHERE id=0", [], |row| {
        row.get(0)
    })?;
    let (data, _) =
        postcard::take_from_bytes::<Header>(header.get(32..).ok_or("truncated header")?)?;
    Ok((db, data))
}

impl Walk {
    pub(super) fn count(&self) -> usize {
        self.managed.objects.len()
    }

    pub(super) fn last_activity(&self) -> u64 {
        self.maintenance.last_activity
    }

    pub(super) fn assert_unchanged(&self, prior: &Self) {
        assert!(
            self.managed == prior.managed,
            "managed ACL checkpoint changed"
        );
        let current = &self.maintenance;
        let previous = &prior.maintenance;
        assert!(current.last_activity >= previous.last_activity);
        assert!(current.used.keys().eq(previous.used.keys()));
        assert!(
            previous
                .used
                .iter()
                .all(|(key, time)| current.used[key] >= *time)
        );
        if current == previous {
            // Without an activity refresh even an identical rewrite is a regression.
            assert!(
                self.bytes == prior.bytes,
                "unchanged database was rewritten"
            );
            assert_eq!(self.modified, prior.modified);
        }
    }
}

pub(super) fn walk(path: &Path) -> Walk {
    let (db, (format, count, _, namespace, _, rows, _, pending)) = open(path).unwrap();
    assert_eq!(format, 2);
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM maintenance", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(pending.is_none());
    assert!(rows.is_empty());
    assert_eq!(
        db.query_row("SELECT count(*) FROM installation", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let installation = db
        .query_row("SELECT value FROM installation WHERE id=0", [], |r| {
            r.get(0)
        })
        .unwrap();
    let objects = db
        .prepare("SELECT id, descriptor, value FROM acl ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(objects.len(), usize::try_from(count).unwrap());
    let descriptors = db
        .prepare("SELECT id, digest, value FROM descriptors ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    Walk {
        bytes: std::fs::read(path).unwrap(),
        modified: std::fs::metadata(path).unwrap().modified().unwrap(),
        managed: Managed {
            installation,
            objects,
            descriptors,
        },
        maintenance: read_maintenance(&db, &namespace).1,
    }
}

// Force a real activity refresh on the next launch without waiting a minute
// or making a cleanup worker due.
pub(super) fn age_activity(path: &Path) {
    update_maintenance(path, |state| {
        state.last_activity = 1;
        state.next_check = u64::MAX;
    });
}

// Timestamp only the profiles in the first project, before the second
// exists. Keep the production row checksum and SQLite rollback journal.
pub(super) fn expire_policies(path: &Path) {
    update_maintenance(path, |state| {
        state.next_check = 0;
        state.last_cleanup = None;
        state.last_activity = 1;
        for used in state.used.values_mut() {
            *used = 1;
        }
    });
}

fn digest(namespace: &str, bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"maintenance-v2\0")
        .chain_update(namespace.as_bytes())
        .chain_update(bytes)
        .finalize()
        .into()
}

fn read_maintenance(db: &Connection, namespace: &str) -> (Vec<u8>, Maintenance) {
    let old: Vec<u8> = db
        .query_row("SELECT value FROM maintenance WHERE id=0", [], |row| {
            row.get(0)
        })
        .unwrap();
    let (tag, bytes) = old.split_at(32);
    assert_eq!(tag, digest(namespace, bytes));
    let state = postcard::from_bytes(bytes).unwrap();
    (old, state)
}

fn update_maintenance(path: &Path, update: impl FnOnce(&mut Maintenance)) {
    let (read_only, (format, _, _, namespace, ..)) = open(path).unwrap();
    assert_eq!(format, 2);
    drop(read_only);
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE").unwrap();
    let (old, mut state) = read_maintenance(&db, &namespace);
    assert!(!state.used.is_empty());
    assert!(state.legacy.is_empty());
    update(&mut state);
    let data = postcard::to_stdvec(&state).unwrap();
    let value = [&digest(&namespace, &data)[..], &data].concat();
    assert_eq!(
        db.execute(
            "UPDATE maintenance SET value=?1 WHERE id=0 AND value=?2",
            rusqlite::params![value, old]
        )
        .unwrap(),
        1
    );
}

pub(super) fn diagnostic(path: &Path, group: &str) -> String {
    describe(path, group)
        .unwrap_or_else(|error| format!("could not read filesystem authorities: {error}"))
}

fn describe(path: &Path, group: &str) -> Result<String, Box<dyn Error>> {
    let (tx, (_, _, _, namespace, entries, _, _, _)) = open(path)?;
    let entries = entries
        .into_iter()
        .map(|(_, role, path, sid)| {
            let role = match role {
                0 => "profile_guard",
                1 => "write_root",
                _ => "unknown",
            };
            format!("{role}:{}:{sid}", path.display())
        })
        .collect::<Vec<_>>()
        .join(",");
    let mut pairs = tx.prepare("SELECT value FROM descriptors WHERE id=?1")?;
    let mut objects = Vec::new();
    let mut query = tx.prepare("SELECT descriptor, value FROM acl")?;
    let mut rows = query.query([])?;
    while let Some(record) = rows.next()? {
        let key: i64 = record.get(0)?;
        let row: Vec<u8> = record.get(1)?;
        let path: PathBuf = postcard::from_bytes(row.get(32..).ok_or("truncated row")?)?;
        let pair: Vec<u8> = pairs.query_row([key], |r| r.get(0))?;
        let ((original, current), _) = postcard::take_from_bytes::<(Dacl, Dacl)>(&pair)?;
        objects.push(format!(
            "{}:original={},current={}",
            path.display(),
            fingerprint(original),
            fingerprint(current)
        ));
    }
    Ok(format!(
        "group={group}; read_base={namespace}-1; capabilities=[{entries}]; acl_objects=[{}]",
        objects.join(",")
    ))
}

fn fingerprint((bytes, protected): Dacl) -> String {
    format!(
        "protected={protected} bytes={} sha256={}",
        bytes.len(),
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
