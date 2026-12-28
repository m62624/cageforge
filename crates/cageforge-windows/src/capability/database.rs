// SPDX-License-Identifier: Apache-2.0

//! Versioned SQLite tables shared by the runtime and the elevated installer.
//! The Windows file is opened and verified before the storage engine sees it.

#[path = "database_maintenance.rs"]
mod maintenance;

use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::path::Path;
use std::sync::Arc;

pub(crate) use maintenance::{Maintenance, now};
use rusqlite::{Connection, OpenFlags, config::DbConfig, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{
    CapabilityState, CapabilityStateError, ManagedAclObject, ManagedAclParent, PersistedDacl,
    PersistedFileIdentity, journal::digest, managed_acl_key, storage::ProtectedDatabase,
};

const META: &str = "CREATE TABLE installation(id INTEGER PRIMARY KEY, value BLOB NOT NULL) STRICT";
const OBJECTS: &str = "CREATE TABLE acl(id BLOB PRIMARY KEY, descriptor INTEGER NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID";
const DESCRIPTORS: &str = "CREATE TABLE descriptors(id INTEGER PRIMARY KEY CHECK(id>0), digest BLOB NOT NULL, value BLOB NOT NULL) STRICT";
const DESCRIPTOR_INDEX: &str = "CREATE UNIQUE INDEX descriptor_hash ON descriptors(digest)";
const STATE: u8 = 0;
const ACTIVE_LOG: u8 = 1;
const MIGRATION: u8 = 2;
const LEGACY_FORMAT: u8 = 1;
const FORMAT: u8 = 2;

pub(crate) struct Image {
    pub(crate) state: CapabilityState,
    pub(crate) active: Option<[u8; 32]>,
    pub(crate) migration: Option<Migration>,
    pub(crate) maintenance: Option<Maintenance>,
}

type Result<T> = std::result::Result<T, DatabaseError>;

#[derive(serde::Deserialize, Serialize, PartialEq, Eq, Debug)]
pub(crate) struct Migration {
    pub(crate) backup: bool,
    pub(crate) digest: [u8; 32],
}

#[derive(Debug, Error)]
pub(crate) enum DatabaseError {
    #[error(transparent)]
    State(#[from] CapabilityStateError),
    #[error("unsupported capability database schema (SQLite user_version {0})")]
    UnsupportedSchema(i64),
    #[error("unsupported capability database format {format} (SQLite user_version {user_version})")]
    UnsupportedFormat { format: u8, user_version: i64 },
    #[error("invalid capability database or log")]
    Invalid,
    #[error("capability database I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid protected capability file: {0}")]
    Pin(#[from] crate::SetupPinnedFileError),
    #[error("invalid capability database value: {0}")]
    Codec(#[from] postcard::Error),
    #[error(transparent)]
    Engine(#[from] rusqlite::Error),
}

pub(crate) enum StoredRow<'a> {
    Descriptor {
        id: i64,
        hash: [u8; 32],
        data: &'a [u8],
    },
    Object {
        key: [u8; 24],
        id: i64,
        data: &'a [u8],
    },
}

struct Template {
    slot: usize,
    hash: [u8; 32],
    used: bool,
}

pub(crate) type Descriptors = (PersistedDacl, PersistedDacl, Option<ManagedAclParent>);

/// Rows retained in the verified compact index, ordered by encoded file ID.
/// Read-back consumes each exactly once without allocating another path map.
pub(crate) struct UntouchedRows<'a> {
    pub(crate) count: u64,
    pub(crate) rows:
        &'a mut dyn Iterator<Item = (&'a PersistedFileIdentity, &'a Path, &'a Descriptors)>,
}

impl PersistedFileIdentity {
    pub(crate) fn key(&self) -> [u8; 24] {
        let mut key = [0; 24];
        key[..8].copy_from_slice(&self.volume_serial_number.to_le_bytes());
        key[8..].copy_from_slice(&self.file_id);
        key
    }

    fn from_key(key: &[u8; 24]) -> Self {
        let (serial, id) = key.split_at(8);
        let mut volume = [0; 8];
        volume.copy_from_slice(serial);
        let mut file_id = [0; 16];
        file_id.copy_from_slice(id);
        Self {
            volume_serial_number: u64::from_le_bytes(volume),
            file_id,
        }
    }
}

impl ProtectedDatabase {
    pub(crate) fn connect(&self) -> Result<Connection> {
        let access = if self.read_only {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let db = Connection::open_with_flags(&self.path, access | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
        if !self.read_only {
            // SQLite can recover a hot rollback journal before journal_mode
            // takes effect. Keep its identity pinned even during that first
            // recovery. Exclusive mode invalidates the journal in place and
            // the zero limit truncates it. The outer range lock already
            // serializes access and no connection outlives that lock.
            db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_size_limit=0;")?;
            // Only unpublished staging files may use an in-memory rollback
            // journal. A live database has a pinned, protected sidecar.
            let mode = if self.staged { "MEMORY" } else { "TRUNCATE" };
            let actual: String =
                db.pragma_update_and_check(None, "journal_mode", mode, |row| row.get(0))?;
            if !actual.eq_ignore_ascii_case(mode) {
                return Err(DatabaseError::Invalid);
            }
            db.execute_batch("PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;")?;
        }
        Ok(db)
    }

    pub(crate) fn read(&self) -> Result<Image> {
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (mut image, count) = read_header(&tx, None)?;
        let objects = &mut image.state.acl_objects;
        visit_objects(
            &tx,
            count,
            None,
            |identity, path, _, (original, current, parent)| {
                let object = ManagedAclObject {
                    identity,
                    path: path.into(),
                    original: original.clone(),
                    current: current.clone(),
                    restore_parent: parent.clone(),
                };
                objects.insert_decoded(Arc::new(managed_acl_key(&object)), object)?;
                Ok(())
            },
        )?;
        image.state.validate_metadata()?;
        Ok(image)
    }

    /// Check a complete, reopened snapshot against the state validated before
    /// writing it. Keep only references while verifying the rows, so a large
    /// migration does not need a second tree of normalized Windows paths.
    pub(super) fn verify_checkpoint(
        &self,
        expected: &mut CapabilityState,
        migration: Option<&Migration>,
    ) -> Result<[u8; 32]> {
        self.verify_overlay(expected, migration, None)
    }

    fn verify_overlay(
        &self,
        expected: &mut CapabilityState,
        migration: Option<&Migration>,
        mut untouched: Option<UntouchedRows<'_>>,
    ) -> Result<[u8; 32]> {
        let retained = untouched.as_ref().map_or(0, |base| base.count);
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let mut proof = Sha256::new();
        let (image, count) = read_header(&tx, Some(&mut proof))?;
        if image.active.is_some()
            || image.migration.as_ref() != migration
            || !with_header(expected, |header, len| {
                count == len + retained && image.state == *header
            })
        {
            return Err(DatabaseError::Invalid);
        }
        let mut remaining = expected
            .acl_objects
            .paths
            .values()
            .map(|object| (&object.identity, object))
            .collect::<HashMap<_, _>>();
        if remaining.len() as u64 + retained != count {
            return Err(DatabaseError::Invalid);
        }
        visit_objects(
            &tx,
            count,
            Some(&mut proof),
            |identity, path, _, (original, current, parent)| {
                let (expected_path, before, after, dependency) = match remaining.remove(&identity) {
                    Some(row) => (
                        row.path.as_path(),
                        &row.original,
                        &row.current,
                        &row.restore_parent,
                    ),
                    None => {
                        let (id, path, (before, after, dependency)) = untouched
                            .as_mut()
                            .and_then(|base| base.rows.next())
                            .ok_or(DatabaseError::Invalid)?;
                        if id != &identity {
                            return Err(DatabaseError::Invalid);
                        }
                        (path, before, after, dependency)
                    }
                };
                if Path::new(path).as_os_str() != expected_path.as_os_str()
                    || original != before
                    || current != after
                    || parent != dependency
                {
                    return Err(DatabaseError::Invalid);
                }
                Ok(())
            },
        )?;
        if !remaining.is_empty() || untouched.is_some_and(|base| base.rows.next().is_some()) {
            return Err(DatabaseError::Invalid);
        }
        Ok(proof.finalize().into())
    }

    #[allow(dead_code)] // Only the runtime starts filesystem mutations.
    pub(crate) fn arm(&self, seed: &[u8; 32]) -> Result<()> {
        let db = self.connect()?;
        let marker = encode(&[ACTIVE_LOG], seed)?;
        if db.execute(
            "INSERT INTO installation VALUES(?1,?2)",
            params![ACTIVE_LOG, &marker],
        )? != 1
        {
            return Err(DatabaseError::Invalid);
        }
        drop(db);
        let confirmed: Vec<u8> = self.connect()?.query_row(
            "SELECT value FROM installation WHERE id=?1",
            [ACTIVE_LOG],
            |r| r.get(0),
        )?;
        if confirmed != marker {
            return Err(DatabaseError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn retire_source(&self) -> Result<()> {
        if self
            .connect()?
            .execute("DELETE FROM installation WHERE id=?1", [MIGRATION])?
            != 1
        {
            return Err(DatabaseError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn checkpoint(
        &self,
        state: &mut CapabilityState,
        migration: Option<&Migration>,
    ) -> Result<[u8; 32]> {
        self.checkpoint_overlay(state, migration, None)
    }

    pub(crate) fn checkpoint_overlay(
        &self,
        state: &mut CapabilityState,
        migration: Option<&Migration>,
        untouched: Option<UntouchedRows<'_>>,
    ) -> Result<[u8; 32]> {
        let retained = untouched.as_ref().map_or(0, |base| base.count);
        state.validate()?;
        let mut db = self.connect()?;
        if self.staged {
            // Only initialize a new, unpublished database. Let SQLite return
            // free pages in the same protected transaction as each cleanup.
            db.pragma_update(None, "auto_vacuum", "FULL")?;
        }
        let tx = db.transaction()?;
        if self.staged {
            for sql in [META, OBJECTS, DESCRIPTORS, DESCRIPTOR_INDEX] {
                tx.execute(sql, [])?;
            }
        } else if tx.execute("DELETE FROM installation WHERE id=?1", [ACTIVE_LOG])? != 1 {
            return Err(DatabaseError::Invalid);
        }
        let format = maintenance::checkpoint(&tx, state, self.staged, migration.is_some())?;
        let header = with_header(state, |header, count| {
            encode(&[STATE], (format, count + retained, header))
        })?;
        tx.execute("INSERT INTO installation VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET value=excluded.value WHERE value<>excluded.value", params![STATE, header])?;
        if let Some(source) = migration {
            tx.execute(
                "INSERT INTO installation VALUES(?1,?2)",
                params![MIGRATION, encode(&[MIGRATION], source)?],
            )?;
        }
        update_objects(&tx, state)?;
        tx.commit()?;
        drop(db);
        self.file.sync_all()?;
        self.verify_overlay(state, migration, untouched)
    }
}

// The installation row stores the metadata with an empty ACL collection.
// Restore the indexes even when serialization returns an error.
fn with_header<T>(state: &mut CapabilityState, f: impl FnOnce(&CapabilityState, u64) -> T) -> T {
    let objects = std::mem::take(&mut state.acl_objects);
    let result = f(state, objects.paths.len() as u64);
    state.acl_objects = objects;
    result
}

pub(crate) fn read_header(tx: &Connection, proof: Option<&mut Sha256>) -> Result<(Image, u64)> {
    // Report an unknown SQLite version before interpreting any future schema.
    let user_version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    // Released v1 databases use SQLite's default user_version of zero.
    let expected = match user_version {
        0 => LEGACY_FORMAT,
        version if version == i64::from(FORMAT) => FORMAT,
        _ => return Err(DatabaseError::UnsupportedSchema(user_version)),
    };
    let mut schema = tx.prepare("SELECT sql FROM sqlite_schema ORDER BY name")?;
    let tables = schema
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let expected_tables: &[&str] = if expected == LEGACY_FORMAT {
        &[OBJECTS, DESCRIPTOR_INDEX, DESCRIPTORS, META]
    } else {
        &[
            OBJECTS,
            DESCRIPTOR_INDEX,
            DESCRIPTORS,
            META,
            maintenance::TABLE,
        ]
    };
    if tables != expected_tables {
        return Err(DatabaseError::Invalid);
    }
    let mut meta = tx.prepare("SELECT id, value FROM installation ORDER BY id")?;
    let mut records = meta.query([])?;
    let header = records.next()?.ok_or(DatabaseError::Invalid)?;
    if header.get::<_, u8>(0)? != STATE {
        return Err(DatabaseError::Invalid);
    }
    let bytes = blob(header, 1)?;
    if let Some(digest) = proof {
        digest.update([STATE]);
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    let (format, count, state): (u8, u64, CapabilityState) = decode(checked_row(&[STATE], bytes)?)?;
    let mut active = None;
    let mut migration = None;
    if let Some(row) = records.next()? {
        let id = row.get::<_, u8>(0)?;
        let value = blob(row, 1)?;
        match id {
            ACTIVE_LOG => active = Some(decode(checked_row(&[id], value)?)?),
            MIGRATION => migration = Some(decode(checked_row(&[id], value)?)?),
            _ => return Err(DatabaseError::Invalid),
        }
    }
    if format != expected {
        return Err(DatabaseError::UnsupportedFormat {
            format,
            user_version,
        });
    }
    if !state.acl_objects.is_empty() || records.next()?.is_some() {
        return Err(DatabaseError::Invalid);
    }
    let maintenance = (format == FORMAT)
        .then(|| maintenance::read(tx, &state))
        .transpose()?;
    Ok((
        Image {
            state,
            active,
            migration,
            maintenance,
        },
        count,
    ))
}

// Both passes use the same typed columns, order and framing. Lengths delimit
// variable data so a change to row boundaries cannot preserve the digest.
pub(crate) fn scan_rows(
    tx: &Connection,
    mut proof: Option<&mut Sha256>,
    mut visit: impl FnMut(StoredRow<'_>) -> Result<()>,
) -> Result<()> {
    let mut descriptors = tx.prepare("SELECT id, digest, value FROM descriptors ORDER BY id")?;
    let mut rows = descriptors.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let hash: [u8; 32] = row.get(1)?;
        let data = blob(row, 2)?;
        if let Some(digest) = &mut proof {
            digest.update([1]);
            digest.update(id.to_le_bytes());
            digest.update(hash);
            digest.update((data.len() as u64).to_le_bytes());
            digest.update(data);
        }
        visit(StoredRow::Descriptor { id, hash, data })?;
    }
    let mut objects = tx.prepare("SELECT id, descriptor, value FROM acl ORDER BY id")?;
    let mut rows = objects.query([])?;
    let mut previous = None;
    while let Some(row) = rows.next()? {
        let key: [u8; 24] = row.get(0)?;
        let id: i64 = row.get(1)?;
        let data = blob(row, 2)?;
        if previous.is_some_and(|last| last >= key) {
            return Err(DatabaseError::Invalid);
        }
        previous = Some(key);
        if let Some(digest) = &mut proof {
            digest.update([2]);
            digest.update(key);
            digest.update(id.to_le_bytes());
            digest.update((data.len() as u64).to_le_bytes());
            digest.update(data);
        }
        visit(StoredRow::Object { key, id, data })?;
    }
    Ok(())
}

pub(crate) fn visit_objects(
    tx: &Connection,
    count: u64,
    proof: Option<&mut Sha256>,
    mut visit: impl FnMut(PersistedFileIdentity, &str, usize, &Descriptors) -> Result<()>,
) -> Result<Vec<Descriptors>> {
    let mut pairs = HashMap::new();
    let mut descriptors = Vec::new();
    let mut seen = 0u64;
    scan_rows(tx, proof, |row| {
        match row {
            StoredRow::Descriptor { id, hash, data } => {
                if id <= 0 || digest(data) != hash {
                    return Err(DatabaseError::Invalid);
                }
                let template = Template {
                    slot: descriptors.len(),
                    hash,
                    used: false,
                };
                if pairs.insert(id, template).is_some() {
                    return Err(DatabaseError::Invalid);
                }
                let pair: Descriptors = decode(data)?;
                pair.0.validate()?;
                pair.1.validate()?;
                if pair.0 == pair.1 {
                    return Err(CapabilityStateError::RedundantAclObject.into());
                }
                descriptors.push(pair);
            }
            StoredRow::Object { key, id, data } => {
                let template = pairs.get_mut(&id).ok_or(DatabaseError::Invalid)?;
                let bound = binding(&key, id, &template.hash);
                let path: &str = decode(checked_row(&bound, data)?)?;
                let identity = PersistedFileIdentity::from_key(&key);
                let pair = &descriptors[template.slot];
                super::validate_root(Path::new(path))?;
                if let Some(parent) = &pair.2 {
                    parent.validate(Path::new(path), &identity)?;
                }
                template.used = true;
                visit(identity, path, template.slot, pair)?;
                seen += 1;
            }
        }
        Ok(())
    })?;
    if seen != count || pairs.values().any(|template| !template.used) {
        return Err(DatabaseError::Invalid);
    }
    Ok(descriptors)
}

fn blob<'a>(row: &'a rusqlite::Row<'_>, index: usize) -> Result<&'a [u8]> {
    row.get_ref(index)?
        .as_blob()
        .map_err(|_| DatabaseError::Invalid)
}

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(DatabaseError::Invalid);
    }
    Ok(value)
}

fn checked_row<'a>(key: &[u8], bytes: &'a [u8]) -> Result<&'a [u8]> {
    let (tag, data) = bytes.split_at_checked(32).ok_or(DatabaseError::Invalid)?;
    if tag != checksum(key, data) {
        return Err(DatabaseError::Invalid);
    }
    Ok(data)
}

fn checksum(key: &[u8], data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(key)
        .chain_update(data)
        .finalize()
        .into()
}

fn encode(key: &[u8], value: impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    encode_into(&mut bytes, key, value)?;
    Ok(bytes)
}

fn encode_into(bytes: &mut Vec<u8>, key: &[u8], value: impl Serialize) -> Result<()> {
    bytes.clear();
    bytes.resize(32, 0);
    postcard::to_io(&value, &mut *bytes)?;
    let tag = checksum(key, &bytes[32..]);
    bytes[..32].copy_from_slice(&tag);
    Ok(())
}

// A short local row ID is only a lookup key. Bind the path to the complete
// digest as well, including when SQLite reuses a retired descriptor ID.
fn binding(key: &[u8; 24], id: i64, hash: &[u8; 32]) -> [u8; 64] {
    let mut binding = [0; 64];
    binding[..24].copy_from_slice(key);
    binding[24..56].copy_from_slice(hash);
    binding[56..].copy_from_slice(&id.to_le_bytes());
    binding
}

fn update_objects(tx: &Connection, state: &mut CapabilityState) -> Result<()> {
    let objects = &mut state.acl_objects;
    let changed = objects.changed.take();
    if changed.as_ref().is_some_and(|ids| ids.is_empty()) {
        return Ok(());
    }
    let mut pairs = HashMap::<[u8; 32], (i64, Vec<u8>)>::new();
    let mut insert = tx.prepare(
        "INSERT INTO descriptors(digest,value) VALUES(?1,?2) ON CONFLICT(digest) DO NOTHING",
    )?;
    let mut lookup = tx.prepare("SELECT id,value FROM descriptors WHERE digest=?1")?;
    let mut write = tx.prepare(
        "INSERT INTO acl VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET
         descriptor=excluded.descriptor, value=excluded.value WHERE value<>excluded.value",
    )?;
    let mut delete = tx.prepare("DELETE FROM acl WHERE id=?1")?;
    let mut pair = Vec::new();
    let mut row = Vec::new();
    let mut save = |object: &ManagedAclObject| -> Result<()> {
        pair.clear();
        postcard::to_io(
            &(&object.original, &object.current, &object.restore_parent),
            &mut pair,
        )?;
        let tag = digest(&pair);
        let descriptor = match pairs.entry(tag) {
            Entry::Occupied(entry) => {
                let (id, bytes) = entry.get();
                if *bytes != pair {
                    return Err(DatabaseError::Invalid);
                }
                *id
            }
            Entry::Vacant(entry) => {
                let id = if insert.execute(params![tag, &pair])? == 1 {
                    tx.last_insert_rowid()
                } else {
                    let (id, bytes): (i64, Vec<u8>) =
                        lookup.query_row([tag], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    if bytes != pair {
                        return Err(DatabaseError::Invalid);
                    }
                    id
                };
                entry.insert((id, std::mem::take(&mut pair)));
                id
            }
        };
        let key = object.identity.key();
        encode_into(&mut row, &binding(&key, descriptor, &tag), &object.path)?;
        write.execute(params![key, descriptor, &row])?;
        Ok(())
    };
    if let Some(ids) = changed {
        // The primary key is the little-endian identity blob. This affects
        // only the final SQL writes, never the order of native operations.
        let mut ids = ids.into_iter().collect::<Vec<_>>();
        ids.sort_unstable_by_key(PersistedFileIdentity::key);
        for id in ids {
            if let Some(key) = objects.identities.get(&id) {
                save(objects.paths.get(key).ok_or(DatabaseError::Invalid)?)?;
            } else {
                delete.execute([id.key()])?;
            }
        }
        tx.execute(
            "DELETE FROM descriptors WHERE id NOT IN (SELECT descriptor FROM acl)",
            [],
        )?;
    } else {
        // Only initial creation and migration have no prior checkpoint.
        let mut ordered = objects.paths.values().collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|object| object.identity.key());
        for object in ordered {
            save(object)?;
        }
    }
    Ok(())
}
