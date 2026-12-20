// SPDX-License-Identifier: Apache-2.0

//! Bootstrap and cache invariants without executing a native process.

use super::*;
use std::fs;

fn manager(root: &Path) -> HelperManager {
    let target = "fixture";
    let bytes: &[u8] = if cfg!(target_os = "linux") {
        if cfg!(target_arch = "aarch64") {
            b"\x7fELF\x02\x01............\xb7\0"
        } else {
            b"\x7fELF\x02\x01............>\0"
        }
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            b"\xcf\xfa\xed\xfe\x0c\0\0\x01"
        } else {
            b"\xcf\xfa\xed\xfe\x07\0\0\x01"
        }
    } else {
        // Only read bytes. No attempt to run the fixture.
        if cfg!(target_arch = "aarch64") {
            b"MZPE\0\0\x64\xaa....................................................\x02\0\0\0"
        } else {
            b"MZPE\0\0\x64\x86....................................................\x02\0\0\0"
        }
    };
    let mut m = HelperManager::new(
        "1.0.0",
        "https://example.org",
        target,
        &["cageforge-fixture"],
        vec![bytes],
        None,
    )
    .directory(root.join("cache"));
    if cfg!(target_os = "linux") {
        m.resources.extend([bytes, digest(bytes).leak().as_bytes()]);
    }
    let manifest = Manifest {
        schema: 1,
        target: target.into(),
        version: m.version.into(),
        files: m
            .names()
            .into_iter()
            .zip(&m.resources)
            .map(|(name, data)| HelperFile {
                name: name.into(),
                sha256: digest(data),
            })
            .collect(),
        archive_sha256: None,
        source: HelperSource::Embedded,
        fingerprint: None,
    };
    m.official = Some(serde_json::to_vec(&manifest).unwrap().leak());
    m
}

#[test]
fn bootstrapping_and_thin_consumers_require_an_independent_pin() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let m = manager(&root);
    let mut thin = m.clone();
    thin.resources.clear();
    assert!(thin.automatic().unwrap().is_none());
    assert!(matches!(thin.prepare(), Err(HelperError::Missing(..))));
    assert!(!root.join("cache").exists());
    let installed = m.automatic().unwrap().unwrap();
    assert_eq!(thin.prepare().unwrap(), installed);
    assert!(!thin.has_embedded());
    assert!(thin.release_manifest().is_some());
    assert!(thin.embedded().is_err());
    thin.official = None;
    assert!(thin.resolve().is_err());
    let pins = root.join("pins.json");
    fs::write(&pins, installed.manifest().unwrap()).unwrap();
    let explicit = thin.trusted_manifest_file(pins).unwrap().resolve().unwrap();
    assert_eq!(explicit, installed);
    assert_eq!(explicit.source(), HelperSource::Embedded);
    assert_eq!(explicit.version(), "1.0.0");
    assert_eq!(explicit.target(), "fixture");
    let file = &explicit.files()[0];
    assert_eq!(
        explicit.verified_bytes(file.name()).unwrap(),
        m.resources[0]
    );
    explicit.check_digest(file.name(), file.sha256()).unwrap();
    assert!(explicit.check_digest(file.name(), "other").is_err());
    assert!(explicit.verified_bytes("../other").is_err());
    m.verify_release_file(file.name(), file.sha256()).unwrap();
    assert!(m.verify_release_file(file.name(), "other").is_err());
    m.validate(&installed).unwrap();
    fs::remove_file(installed.directory().join(RECORD)).unwrap();
    assert_eq!(m.resolve().unwrap().source(), HelperSource::Custom);
    assert!(m.remove().is_err());
}

#[test]
fn interrupted_or_stale_cache_fails_closed_until_explicit_repair() {
    let temp = tempfile::tempdir().unwrap();
    let m = manager(&temp.path().canonicalize().unwrap());
    let installed = m.prepare().unwrap();
    let dir = installed.directory();
    fs::write(dir.join("other"), b"other").unwrap();
    let record = dir.join(RECORD);
    for (field, bad) in [("target", "foreign"), ("version", "unknown")] {
        let mut json: serde_json::Value =
            serde_json::from_slice(&installed.manifest().unwrap()).unwrap();
        json[field] = serde_json::json!(bad);
        fs::write(&record, json.to_string()).unwrap();
        assert!(m.prepare().is_err());
        assert!(m.clone().replace().embedded().is_err());
    }
    fs::write(&record, installed.manifest().unwrap()).unwrap();
    let path = dir.join(installed.files()[0].name());
    fs::write(&path, b"changed").unwrap();
    assert!(matches!(m.verify(), Err(HelperError::Checksum(_))));
    fs::rename(&record, dir.join(NEXT)).unwrap();
    assert!(matches!(m.automatic(), Err(HelperError::Conflict(_))));
    assert_eq!(m.clone().replace().embedded().unwrap(), installed);
    assert_eq!(m.prepare().unwrap(), installed);
    m.remove().unwrap();
    m.remove().unwrap();
    assert!(matches!(m.status(), Ok(HelperStatus::Missing(_))));
    assert_eq!(fs::read(dir.join("other")).unwrap(), b"other");
}
