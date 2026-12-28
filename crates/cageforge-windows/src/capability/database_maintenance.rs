// SPDX-License-Identifier: Apache-2.0

//! Version two leaves every ACL and descriptor row intact. The single
//! checksummed maintenance row scales with distinct policies. It is bound
//! to the installation namespace and checked separately from ACL proofs.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use super::{
    CapabilityState, DatabaseError, FORMAT, LEGACY_FORMAT, ProtectedDatabase, Result, STATE, blob,
    checked_row, decode, encode, read_header, with_header,
};

pub(super) const TABLE: &str =
    "CREATE TABLE maintenance(id INTEGER PRIMARY KEY CHECK(id=0), value BLOB NOT NULL) STRICT";

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Maintenance {
    pub(crate) next_check: u64,
    pub(crate) last_cleanup: Option<u64>,
    pub(crate) deferred: u64,
    pub(crate) pressure: bool,
    pub(crate) last_activity: u64,
    pub(crate) used: BTreeMap<String, u64>,
    pub(crate) legacy: BTreeSet<String>,
}

impl Maintenance {
    fn seeded(state: &CapabilityState, imported: bool, timestamp: u64) -> Self {
        let mut result = Self {
            last_activity: timestamp,
            ..Self::default()
        };
        result.reconcile(state, timestamp);
        if imported {
            result.legacy.extend(result.used.keys().cloned());
        }
        result
    }

    fn reconcile(&mut self, state: &CapabilityState, timestamp: u64) {
        let profiles = profiles(state);
        self.used
            .retain(|profile, _| profiles.contains(profile.as_str()));
        self.legacy
            .retain(|profile| profiles.contains(profile.as_str()));
        for profile in profiles {
            if !self.used.contains_key(profile) {
                self.used.insert(profile.to_owned(), timestamp);
            }
        }
    }

    fn validate(&self, state: &CapabilityState) -> Result<()> {
        if !self.used.keys().map(String::as_str).eq(profiles(state))
            || !self.legacy.iter().all(|key| self.used.contains_key(key))
        {
            return Err(DatabaseError::Invalid);
        }
        Ok(())
    }
}

impl ProtectedDatabase {
    /// Only the owner-verified installer calls this after recovering the live
    /// journal under both exclusive leases. Retired journals keep their format.
    #[allow(dead_code)]
    pub(crate) fn upgrade_maintenance(&self, state: &mut CapabilityState) -> Result<()> {
        if self.read_only
            || self.staged
            || self.path.file_name()
                != Some(std::ffi::OsStr::new(super::super::CAPABILITY_STATE_NAME))
        {
            return Err(DatabaseError::Invalid);
        }
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (image, count) = read_header(&tx, None)?;
        if image.active.is_some()
            || image.migration.is_some()
            || !with_header(state, |header, len| image.state == *header && count == len)
        {
            return Err(DatabaseError::Invalid);
        }
        if image.maintenance.is_some() {
            return Ok(());
        }
        // The rollback journal covers both markers, the schema and the seed.
        // An interrupted upgrade either reopens v1 or verifies the same v2.
        let seeded = initialize(&tx, &image.state, true)?;
        let header = encode(&[STATE], (FORMAT, count, &image.state))?;
        if tx.execute(
            "UPDATE installation SET value=?1 WHERE id=?2",
            params![header, STATE],
        )? != 1
        {
            return Err(DatabaseError::Invalid);
        }
        tx.commit()?;
        drop(db);
        self.file.sync_all()?;
        self.verify_checkpoint(state, None)?;
        if self.maintenance()?.as_ref() != Some(&seeded) {
            return Err(DatabaseError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn maintenance(&self) -> Result<Option<Maintenance>> {
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (image, _) = read_header(&tx, None)?;
        Ok(image.maintenance)
    }

    #[allow(dead_code)] // Only runtime scheduling updates activity.
    pub(crate) fn save_maintenance(&self, maintenance: &Maintenance) -> Result<()> {
        if self.read_only || self.staged {
            return Err(DatabaseError::Invalid);
        }
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (image, _) = read_header(&tx, None)?;
        if image.active.is_some() || image.migration.is_some() || image.maintenance.is_none() {
            return Err(DatabaseError::Invalid);
        }
        if image.maintenance.as_ref() == Some(maintenance) {
            return Ok(());
        }
        write(&tx, &image.state, maintenance)?;
        tx.commit()?;
        drop(db);
        self.file.sync_all()?;
        if self.maintenance()?.as_ref() != Some(maintenance) {
            return Err(DatabaseError::Invalid);
        }
        Ok(())
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn profiles(state: &CapabilityState) -> BTreeSet<&str> {
    state
        .projects
        .iter()
        .map(|project| project.profile.as_str())
        .collect()
}

fn key(state: &CapabilityState) -> Vec<u8> {
    let mut key = b"maintenance-v2\0".to_vec();
    key.extend_from_slice(state.namespace_sid.as_bytes());
    key
}

pub(super) fn read(tx: &Connection, state: &CapabilityState) -> Result<Maintenance> {
    let mut query = tx.prepare("SELECT id,value FROM maintenance")?;
    let mut rows = query.query([])?;
    let row = rows.next()?.ok_or(DatabaseError::Invalid)?;
    if row.get::<_, i64>(0)? != 0 {
        return Err(DatabaseError::Invalid);
    }
    let bytes = checked_row(&key(state), blob(row, 1)?)?;
    let data: Maintenance = decode(bytes)?;
    data.validate(state)?;
    // Reject duplicate or noncanonical keys hidden by map/set decoding.
    if postcard::to_stdvec(&data)? != bytes || rows.next()?.is_some() {
        return Err(DatabaseError::Invalid);
    }
    Ok(data)
}

fn initialize(tx: &Connection, state: &CapabilityState, imported: bool) -> Result<Maintenance> {
    let seed = Maintenance::seeded(state, imported, super::now());
    tx.execute(TABLE, [])?;
    tx.pragma_update(None, "user_version", FORMAT)?;
    if tx.execute(
        "INSERT INTO maintenance VALUES(0,?1)",
        [encode(&key(state), &seed)?],
    )? != 1
    {
        return Err(DatabaseError::Invalid);
    }
    Ok(seed)
}

fn write(tx: &Connection, state: &CapabilityState, data: &Maintenance) -> Result<()> {
    data.validate(state)?;
    if tx.execute(
        "UPDATE maintenance SET value=?1 WHERE id=0",
        [encode(&key(state), data)?],
    )? != 1
    {
        return Err(DatabaseError::Invalid);
    }
    Ok(())
}

/// Keep project membership and activity consistent even during log replay.
/// Preserve legacy format during JSON import, archive recovery and teardown.
pub(super) fn checkpoint(
    tx: &Connection,
    state: &CapabilityState,
    staged: bool,
    importing: bool,
) -> Result<u8> {
    if staged {
        if importing {
            return Ok(LEGACY_FORMAT);
        }
        initialize(tx, state, false)?;
    } else {
        let (previous, _) = read_header(tx, None)?;
        let Some(mut data) = previous.maintenance else {
            return Ok(LEGACY_FORMAT);
        };
        if previous.state.namespace_sid != state.namespace_sid {
            return Err(DatabaseError::Invalid);
        }
        if profiles(&previous.state) != profiles(state) {
            data.reconcile(state, super::now());
            write(tx, state, &data)?;
        }
    }
    Ok(FORMAT)
}
