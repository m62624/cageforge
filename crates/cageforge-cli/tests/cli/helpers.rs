// SPDX-License-Identifier: Apache-2.0

//! Cache and CLI behavior with the native inputs built by the packaging job.

use cageforge::{Cageforge, HelperError, HelperSource, HelperStatus};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    cmd.args(["--diagnostic-format=json", "helpers", "--directory"])
        .arg(dir);
    cmd
}

#[test]
fn inspection_and_missing_verification_are_read_only() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap().join("unused");
    let manager = Cageforge::helpers().directory(&dir);
    assert!(matches!(manager.status(), Ok(HelperStatus::Missing(_))));
    assert!(matches!(manager.resolve(), Err(HelperError::Missing(..))));
    let status = cli(&dir).output().unwrap();
    assert!(status.status.success(), "{status:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout).unwrap()["installed"],
        false
    );
    let verify = cli(&dir).arg("verify").output().unwrap();
    assert!(!verify.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&verify.stderr).unwrap()["code"],
        "helper_not_found"
    );
    assert!(!dir.exists());
    assert!(Cageforge::helpers().directory("relative").status().is_err());
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn concurrent_extraction_reuse_and_scoped_removal() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap().join("custom directory");
    let manager = Cageforge::helpers().directory(&dir);
    assert!(manager.has_embedded());
    let children: Vec<_> = (0..4)
        .map(|_| {
            cli(&dir)
                .arg("embedded")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["verified"],
            true
        );
    }
    let set = manager.resolve().unwrap();
    assert_eq!(set.directory(), dir);
    assert_eq!(set.source(), HelperSource::Embedded);
    assert_eq!(set.version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(set, manager.embedded().unwrap());
    assert!(manager.release_url().starts_with(&format!(
        "{}/releases/download/v{}/cageforge-helpers-{}.",
        env!("CARGO_PKG_REPOSITORY"),
        set.version(),
        set.target()
    )));
    #[cfg(feature = "download-helpers")]
    assert_eq!(set, manager.download().unwrap());
    fs::write(dir.join("keep"), b"mine").unwrap();
    assert!(!cli(&dir).arg("remove").output().unwrap().status.success());
    manager.verify().unwrap();
    assert!(
        cli(&dir)
            .args(["remove", "--yes"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(dir.join("keep")).unwrap(), b"mine");
    assert!(matches!(manager.status(), Ok(HelperStatus::Missing(_))));
    assert!(set.verify().is_err());
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn cache_metadata_cannot_authorize_corruption_or_incomplete_updates() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap().join("resources");
    let manager = Cageforge::helpers().directory(&dir);
    let set = manager.embedded().unwrap();
    let record = dir.join("manifest.json");
    let binary = dir.join(set.files()[0].name());
    let original = fs::read(&record).unwrap();
    assert!(manager.clone().trusted_manifest_file(&record).is_err());
    for (field, bad) in [
        ("target", json!("other")),
        ("version", json!("1.2.3-wrong")),
        ("schema", json!(5)),
    ] {
        let mut value: Value = serde_json::from_slice(&original).unwrap();
        value[field] = bad;
        fs::write(&record, value.to_string()).unwrap();
        assert!(manager.resolve().is_err());
    }
    fs::write(&record, b"{").unwrap();
    assert!(manager.embedded().is_err());
    fs::write(&record, &original).unwrap();
    fs::write(&binary, b"abc").unwrap();
    assert!(matches!(manager.resolve(), Err(HelperError::Checksum(_))));
    let mut value: Value = serde_json::from_slice(&original).unwrap();
    value["files"][0]["sha256"] =
        json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    fs::write(&record, value.to_string()).unwrap();
    assert!(matches!(manager.resolve(), Err(HelperError::Untrusted)));
    assert!(manager.remove().is_err());
    assert!(manager.embedded().is_err());
    assert!(
        manager
            .clone()
            .trusted_manifest(value.to_string().as_bytes())
            .resolve()
            .is_err()
    );
    assert_eq!(manager.clone().replace().embedded().unwrap(), set);
    fs::remove_file(&binary).unwrap();
    assert!(manager.verify().is_err());
    fs::rename(&record, dir.join(".cageforge-pending.json")).unwrap();
    assert!(matches!(manager.resolve(), Err(HelperError::Conflict(_))));
    manager.clone().replace().embedded().unwrap();
    set.verify().unwrap();
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn redirected_or_writable_resources_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().canonicalize().unwrap();
    let dir = parent.join("resources");
    let manager = Cageforge::helpers().directory(&dir);
    let set = manager.embedded().unwrap();
    let binary = dir.join(set.files()[0].name());
    let other = parent.join("outside");
    fs::hard_link(&binary, &other).unwrap();
    assert!(set.verify().is_err());
    assert!(manager.clone().replace().embedded().is_err());
    fs::remove_file(&other).unwrap();
    set.verify().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for mode in [0o600, 0o777, 0o4700] {
            fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
            assert!(set.verify().is_err());
        }
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(&binary, &other).unwrap();
        symlink(&other, &binary).unwrap();
        assert!(manager.clone().replace().embedded().is_err());
        assert!(manager.resolve().is_err());
        fs::remove_file(&binary).unwrap();
        fs::rename(&other, &binary).unwrap();
        symlink(&dir, &other).unwrap();
    }
    #[cfg(windows)]
    assert!(
        Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&other)
            .arg(&dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(manager.clone().directory(&other).resolve().is_err());
    assert!(manager.directory(&other).remove().is_err());
    set.verify().unwrap();
}
