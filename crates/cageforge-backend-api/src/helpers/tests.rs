// SPDX-License-Identifier: Apache-2.0

//! Bootstrap, trust and cache invariants. Never launch the generated helper.

use super::*;
use std::{fs, io::Read, sync::OnceLock};

pub(super) fn private_directory() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.prefix("helpers-").tempdir().unwrap()
}

#[cfg(feature = "download-helpers")]
pub(super) fn release_manager(cache: &Path) -> HelperManager {
    static PINS: OnceLock<Vec<u8>> = OnceLock::new();
    static RELEASE: OnceLock<Manifest> = OnceLock::new();
    static BINARIES: OnceLock<Vec<&str>> = OnceLock::new();
    let pins = PINS.get_or_init(|| {
        let archive = PathBuf::from(std::env::var_os("CAGEFORGE_TEST_ARCHIVE").unwrap());
        fs::read(archive.with_file_name(RECORD)).unwrap()
    });
    let release = RELEASE.get_or_init(|| serde_json::from_slice(pins).unwrap());
    let binaries = BINARIES.get_or_init(|| {
        release
            .files
            .iter()
            .map(|file| file.name.as_str())
            .filter(|name| name.starts_with("cageforge-"))
            .collect()
    });
    HelperManager::new(
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_REPOSITORY"),
        &release.target,
        binaries,
        vec![],
        Some(pins),
    )
    .directory(cache)
}

fn manager(root: &Path) -> HelperManager {
    let target = "fixture";
    // Use the actual test binary's header for this host architecture.
    static HEADER: OnceLock<Vec<u8>> = OnceLock::new();
    static PINS: OnceLock<Vec<u8>> = OnceLock::new();
    static DIGEST: OnceLock<String> = OnceLock::new();
    let bytes = HEADER.get_or_init(|| {
        let mut header = vec![0; 4096];
        fs::File::open(std::env::current_exe().unwrap())
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
        header
    });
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
        m.resources.extend([
            bytes.as_slice(),
            DIGEST.get_or_init(|| digest(bytes)).as_bytes(),
        ]);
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
    m.official = Some(PINS.get_or_init(|| serde_json::to_vec(&manifest).unwrap()));
    m
}

#[cfg(feature = "download-helpers")]
#[test]
#[ignore = "uses the host target and binary names from the prepared release"]
fn source_build_checks_identity_and_reuses_the_verified_installation() {
    use std::process::Command;

    let home = private_directory();
    let root = home.path().canonicalize().unwrap();
    let cache = root.join("cache");
    let source = root.join("source");
    let manager = release_manager(&cache).source(&source);
    #[cfg(windows)]
    let elevated = windows::elevated().unwrap();
    #[cfg(not(windows))]
    let elevated = storage::uid() == 0;
    if elevated {
        assert!(matches!(
            manager.build_from_source(),
            Err(HelperError::Elevated)
        ));
        assert!(!cache.exists());
        return;
    }

    // Exercise cargo install with the real package layout and no dependencies.
    let package = format!("cageforge-{}", std::env::consts::OS);
    let crate_dir = source.join("crates").join(&package);
    let bin = crate_dir.join("src/bin");
    storage::directory(&bin, true).unwrap();
    fs::write(
        source.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n",
    )
    .unwrap();
    fs::write(
        crate_dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{package}\"\nversion = \"{}\"\nedition = \"2024\"\n",
            manager.version
        ),
    )
    .unwrap();
    for binary in manager.binaries {
        fs::write(
            bin.join(format!("{}.rs", binary.trim_end_matches(".exe"))),
            "fn main() {}",
        )
        .unwrap();
    }
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&source)
            .status()
            .unwrap()
            .success()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let inputs = [
            source.join("Cargo.toml"),
            source.join("Cargo.lock"),
            crate_dir.join("Cargo.toml"),
        ];
        for path in inputs.into_iter().chain(
            fs::read_dir(&bin)
                .unwrap()
                .map(|entry| entry.unwrap().path()),
        ) {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let built = manager.build_from_source().unwrap();
    assert_eq!(built.source(), HelperSource::Built);
    built.verify().unwrap();
    let record = cache.join(RECORD);
    let before = fs::metadata(&record).unwrap().modified().unwrap();
    assert_eq!(manager.build_from_source().unwrap(), built);
    assert_eq!(fs::metadata(&record).unwrap().modified().unwrap(), before);
    fs::write(
        bin.join(format!(
            "{}.rs",
            manager.binaries[0].trim_end_matches(".exe")
        )),
        "fn main() { std::process::exit(1) }",
    )
    .unwrap();
    assert!(matches!(
        manager.build_from_source(),
        Err(HelperError::Conflict(_))
    ));
    build::forget(&cache);
    assert!(manager.resolve().is_err());
    let pinned = manager.trusted_manifest(&built.manifest().unwrap());
    assert_eq!(pinned.resolve().unwrap(), built);
}

#[cfg(windows)]
#[test]
fn ordinary_windows_path_creates_private_cache_and_inheritable_file_permissions() {
    use cageforge_permissions::{OwnerDirectoryPolicy, open_owner_directory, verify_owner_file};

    let temp = private_directory();
    let manager = manager(&temp.path().join("first use"));
    let set = manager.embedded().unwrap();
    let policy = OwnerDirectoryPolicy::ExclusiveAccess;
    open_owner_directory(set.directory(), policy).unwrap();
    for file in set.files() {
        let file = fs::File::open(set.directory().join(file.name())).unwrap();
        verify_owner_file(&file, policy).unwrap();
    }
    for name in [RECORD, ".cageforge.lock"] {
        let path = set.directory().join(name);
        verify_owner_file(&fs::File::open(&path).unwrap(), policy).unwrap();
        assert_eq!(
            cageforge_permissions::create_owner_file(&path)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }
    assert_eq!(
        cageforge_permissions::create_owner_directory(set.directory())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(manager.resolve().unwrap(), set);
    assert_eq!(manager.embedded().unwrap(), set);
}

#[cfg(unix)]
#[test]
fn group_writable_parent_is_rejected_before_cache_creation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = private_directory();
    let root = temp.path().canonicalize().unwrap();
    let manager = manager(&root);
    assert!(matches!(manager.status(), Ok(HelperStatus::Missing(_))));
    fs::set_permissions(&root, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(manager.status(), Err(HelperError::Unsafe(path)) if path == root));
    assert!(matches!(manager.embedded(), Err(HelperError::Unsafe(path)) if path == root));
    assert!(!root.join("cache").exists());
}

#[test]
fn bootstrapping_and_thin_consumers_require_an_independent_pin() {
    let temp = private_directory();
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
    #[cfg(not(feature = "download-helpers"))]
    assert!(matches!(
        thin.download(),
        Err(HelperError::DownloadDisabled)
    ));
    assert!(thin.release_manifest().is_some());
    assert!(thin.embedded().is_err());
    thin.official = None;
    assert!(thin.resolve().is_err());
    let pins = tempfile::Builder::new()
        .suffix(".json")
        .tempfile_in(&root)
        .unwrap()
        .into_temp_path();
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
fn package_checks_never_use_cache_records_or_caller_pins() {
    let temp = private_directory();
    let root = temp.path().canonicalize().unwrap();
    let mut m = manager(&root);
    let installed = m.embedded().unwrap();
    let path = installed.directory();
    let pins = installed.manifest().unwrap();
    fs::remove_file(path.join(RECORD)).unwrap();
    assert!(matches!(
        m.clone().resolve_packaged(path),
        Err(HelperError::Untrusted)
    ));
    m.directory = None;
    let package = m.clone().resolve_packaged(path).unwrap();
    let component = package.files()[0].name();
    m.validate(&package).unwrap();
    let explicit = m.clone().directory(path).trusted_manifest(&pins);
    assert_eq!(explicit.resolve().unwrap().layout, Layout::Managed);
    assert!(matches!(
        m.clone().trusted_manifest(&pins).resolve_packaged(path),
        Err(HelperError::Untrusted)
    ));

    for record in [RECORD, NEXT] {
        fs::write(path.join(record), &pins).unwrap();
        assert!(matches!(
            m.clone().resolve_packaged(path),
            Err(HelperError::Conflict(_))
        ));
        assert!(matches!(package.verify(), Err(HelperError::Conflict(_))));
        assert!(matches!(
            package.verified_bytes(component),
            Err(HelperError::Conflict(_))
        ));
        fs::remove_file(path.join(record)).unwrap();
    }
    package.verify().unwrap();
    m.official = None;
    assert!(matches!(
        m.resolve_packaged(path),
        Err(HelperError::Unavailable(_))
    ));
}

#[cfg(unix)]
#[test]
fn only_release_inputs_accept_group_write_and_still_require_the_original_bytes() {
    use std::os::unix::fs::PermissionsExt;
    let temp = private_directory();
    let root = temp.path().canonicalize().unwrap();
    let mut m = manager(&root);
    let installed = m.embedded().unwrap();
    let path = installed.directory();
    let name = installed.files()[0].name();
    let file = path.join(name);
    let bytes = installed.verified_bytes(name).unwrap();
    let explicit = m.clone().trusted_manifest(&installed.manifest().unwrap());
    fs::remove_file(path.join(RECORD)).unwrap();
    m.directory = None;
    for item in [file.as_path(), path] {
        fs::set_permissions(item, fs::Permissions::from_mode(0o775)).unwrap();
        let package = m.clone().resolve_packaged(path).unwrap();
        assert_eq!(package.verified_bytes(name).unwrap(), bytes);
        assert!(explicit.resolve().is_err());
        assert!(installed.verify().is_err());
        fs::write(&file, b"changed").unwrap();
        assert!(matches!(
            package.verified_bytes(name),
            Err(HelperError::Checksum(_))
        ));
        fs::write(&file, &bytes).unwrap();
        fs::set_permissions(item, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            package.verify(),
            Err(HelperError::Permissions(_, _))
        ));
        fs::set_permissions(item, fs::Permissions::from_mode(0o700)).unwrap();
        explicit.resolve().unwrap();
    }
}

#[test]
fn replacement_rejects_linked_files_and_both_records_before_commit() {
    let temp = private_directory();
    let root = temp.path().canonicalize().unwrap();
    let manager = manager(&root);
    let installed = manager.prepare().unwrap();
    let dir = installed.directory();
    let record = dir.join(RECORD);
    let pending = dir.join(NEXT);
    let binary = dir.join(installed.files()[0].name());
    let outside = root.join("outside");
    let original = fs::read(&record).unwrap();

    for path in [&binary, &record] {
        fs::hard_link(path, &outside).unwrap();
        let result = manager.clone().replace().embedded();
        assert!(
            matches!(result, Err(HelperError::Unsafe(ref bad)) if bad == path),
            "{result:?}"
        );
        assert!(!pending.exists());
        assert_eq!(fs::read(&record).unwrap(), original);
        assert_eq!(fs::read(path).unwrap(), fs::read(&outside).unwrap());
        fs::remove_file(&outside).unwrap();
    }

    fs::copy(&record, &pending).unwrap();
    for path in [&pending, &record] {
        fs::hard_link(path, &outside).unwrap();
        let result = manager.clone().replace().embedded();
        assert!(
            matches!(result, Err(HelperError::Unsafe(ref bad)) if bad == path),
            "{result:?}"
        );
        assert_eq!(fs::read(&pending).unwrap(), original);
        assert_eq!(fs::read(&record).unwrap(), original);
        fs::remove_file(&outside).unwrap();
    }
    assert_eq!(manager.replace().embedded().unwrap(), installed);
}

#[test]
fn interrupted_or_stale_cache_fails_closed_until_explicit_repair() {
    let temp = private_directory();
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

#[test]
fn pe_machine_requires_a_complete_signature_after_the_dos_header() {
    let mut header = [0_u8; 128];
    header[..2].copy_from_slice(b"MZ");
    for offset in [2_u32, 64] {
        header[0x3c..0x40].copy_from_slice(&offset.to_le_bytes());
        let start = offset as usize;
        header[start..start + 4].copy_from_slice(b"PE\0\0");
        header[start + 4..start + 6].copy_from_slice(&0x8664_u16.to_le_bytes());
        let expected = (offset == 64).then_some(0x8664);
        assert_eq!(storage::pe_machine(&header), expected);
    }
    assert_eq!(storage::pe_machine(&header[..69]), None);
    header[64] = 0;
    assert_eq!(storage::pe_machine(&header), None);
}
