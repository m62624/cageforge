// SPDX-License-Identifier: Apache-2.0

//! Independent, read-only checks of the on-disk format. Decode the header
//! through the first pending mutation and the descriptors used in diagnostics.

use std::error::Error;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};

type Entry = (String, u32, PathBuf, String);
type Dacl = (Vec<u8>, bool);
type Pipe = (String, String, Dacl, Dacl);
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

fn open(path: &Path) -> Result<(Connection, Header), Box<dyn Error>> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let header: Vec<u8> = db.query_row("SELECT value FROM installation WHERE id=0", [], |row| {
        row.get(0)
    })?;
    let (data, _) =
        postcard::take_from_bytes::<Header>(header.get(32..).ok_or("truncated header")?)?;
    Ok((db, data))
}

pub(super) fn clean_object_count(path: &Path) -> u64 {
    let (db, (format, count, _, _, _, rows, _, pending)) = open(path).unwrap();
    assert_eq!(format, 1);
    assert!(pending.is_none());
    assert!(rows.is_empty());
    assert_eq!(
        db.query_row("SELECT count(*) FROM installation", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM acl", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        i64::try_from(count).unwrap()
    );
    count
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
        let key: [u8; 32] = record.get(0)?;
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
