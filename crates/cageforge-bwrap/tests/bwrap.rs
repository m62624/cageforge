// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "linux")]

#[cfg(any(feature = "build-from-source", feature = "embedded"))]
use std::fs;
#[cfg(any(feature = "build-from-source", feature = "embedded"))]
use std::process::Command;
#[cfg(any(feature = "build-from-source", feature = "embedded"))]
use tempfile::tempdir;

#[cfg(feature = "build-from-source")]
#[test]
fn builder_stages_original_bwrap_binary() {
    let directory = tempdir().expect("temporary staging directory");
    let binary = directory.path().join("bwrap");
    let builder = std::env::var("CARGO_BIN_EXE_cageforge-bwrap")
        .expect("Cargo should expose the builder binary path");
    let output = Command::new(builder)
        .args(["--output", binary.to_str().expect("UTF-8 temporary path")])
        .output()
        .expect("run bwrap builder");
    assert!(output.status.success(), "bwrap staging failed: {output:?}");

    assert_upstream_version(&binary);
    assert!(
        fs::metadata(&binary)
            .expect("staged bwrap metadata")
            .is_file()
    );
    assert_eq!(
        fs::read(directory.path().join("bwrap.sha256")).expect("read staged digest"),
        digest(&fs::read(binary).expect("read staged executable")).as_bytes()
    );
}

#[cfg(all(feature = "embedded", target_os = "linux"))]
#[test]
fn embedded_bubblewrap_matches_its_digest_and_version() {
    use std::os::unix::fs::PermissionsExt;

    let actual = digest(cageforge_bwrap::bundled_bubblewrap());

    assert_eq!(actual, cageforge_bwrap::bundled_bubblewrap_sha256());
    assert_eq!(&cageforge_bwrap::bundled_bubblewrap()[..4], b"\x7fELF");
    let directory = tempdir().expect("temporary staging directory");
    let binary = directory.path().join("bwrap");
    fs::write(&binary, cageforge_bwrap::bundled_bubblewrap()).expect("stage embedded bwrap");
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).expect("make bwrap executable");
    assert_upstream_version(&binary);
}

#[cfg(any(feature = "build-from-source", feature = "embedded"))]
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(any(feature = "build-from-source", feature = "embedded"))]
fn assert_upstream_version(binary: &std::path::Path) {
    let version = Command::new(binary)
        .arg("--version")
        .output()
        .expect("run staged bwrap");
    assert!(
        version.status.success(),
        "bwrap --version failed: {version:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        "bubblewrap 0.13.1"
    );
}
