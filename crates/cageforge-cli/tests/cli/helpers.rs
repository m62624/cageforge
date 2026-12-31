// SPDX-License-Identifier: Apache-2.0

//! Cache and CLI behavior with the native inputs built by the packaging job.

use cageforge::{Cageforge, HelperError, HelperSource, HelperStatus};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

pub(super) fn private_directory() -> tempfile::Builder<'static, 'static> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("helpers-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder
}

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    cmd.args(["--diagnostic-format=json", "helpers", "--directory"])
        .arg(dir);
    cmd
}

#[test]
fn default_path_uses_the_native_data_directory_and_ignores_other_profiles() {
    let root = private_directory().tempdir().unwrap();
    let parent = root.path().canonicalize().unwrap();
    let home = parent.join("home");
    let data = parent.join("data");
    let local = parent.join("local");
    let status = |xdg: &Path| {
        let result = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env("HOME", &home)
            .env("LOCALAPPDATA", &local)
            .env("XDG_DATA_HOME", xdg)
            .env("XDG_CONFIG_HOME", parent.join("config"))
            .env("CAGEFORGE_CONFIG", parent.join("absent.toml"))
            .args(["--diagnostic-format=json", "helpers"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let json: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(json["installed"], false);
        std::path::PathBuf::from(json["directory"].as_str().unwrap())
    };
    let observed = status(&data);
    #[cfg(target_os = "linux")]
    let base = data.join("cageforge/helpers");
    #[cfg(target_os = "macos")]
    let base = home.join("Library/Application Support/Cageforge/helpers");
    #[cfg(windows)]
    let base = local.join("Cageforge").join("helpers");
    let target = observed.file_name().unwrap().to_str().unwrap();
    assert!(target.starts_with(std::env::consts::ARCH));
    assert!(
        Cageforge::helpers()
            .release_url()
            .contains(&format!("helpers-{target}."))
    );
    let suffix = Path::new(env!("CARGO_PKG_VERSION")).join(target);
    assert_eq!(observed, base.join(&suffix));
    #[cfg(target_os = "linux")]
    assert_eq!(
        status(Path::new("relative")),
        home.join(".local/share/cageforge/helpers").join(suffix)
    );
    assert!(!observed.exists());
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", windows)
))]
fn isolated_cli(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    cmd.current_dir(root)
        .env_remove("CAGEFORGE_CONFIG")
        .env("HOME", root)
        .env("XDG_DATA_HOME", root)
        .env("LOCALAPPDATA", root);
    cmd
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
#[test]
fn doctor_leaves_missing_cache_unprepared() {
    let root = private_directory().tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let result = isolated_cli(&path).arg("doctor").output().unwrap();
    // An installed Windows backend does not require a user cache.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(!result.status.success(), "{result:?}");
    #[cfg(target_os = "linux")]
    {
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(stdout.contains("Landlock ABI: "), "{stdout}");
        assert!(!stdout.contains("Offline networking"), "{stdout}");
    }
    let message = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    #[cfg(target_os = "windows")]
    {
        assert!(
            message.contains("Optional helper cache: missing"),
            "{message}"
        );
        assert!(
            !message.contains("cageforge-cli helpers embedded"),
            "{message}"
        );
        assert!(
            !message.contains("cageforge-cli helpers download"),
            "{message}"
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if Cageforge::helpers().has_embedded() {
        assert!(
            message.contains("cageforge-cli helpers embedded"),
            "{message}"
        );
    } else {
        assert!(
            message.contains("published CLI build")
                || message.contains("cageforge-cli helpers download"),
            "{message}"
        );
    }
    assert!(!message.contains("--replace"), "{message}");
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", windows)
))]
#[test]
#[ignore = "requires prepared native release inputs"]
fn damaged_cache_requires_explicit_replacement() {
    let root = private_directory().tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let run = |args: &[&str]| isolated_cli(&path).args(args).output().unwrap();
    let ready = run(&["--diagnostic-format=json", "helpers", "embedded"]);
    assert!(ready.status.success(), "{ready:?}");
    let json: Value = serde_json::from_slice(&ready.stdout).unwrap();
    let dir = Path::new(json["directory"].as_str().unwrap());
    assert!(dir.starts_with(&path));
    let set = Cageforge::helpers().directory(dir).resolve().unwrap();
    let file = dir.join(set.files()[0].name());
    fs::write(&file, "changed").unwrap();
    for args in [
        &["doctor"][..],
        &["helpers", "status"],
        &["--diagnostic-trace", "helpers", "verify"],
        &["--diagnostic-trace=full", "helpers", "verify"],
        #[cfg(unix)]
        &["check", "--", "/bin/true"],
        #[cfg(unix)]
        &["run", "--", "/bin/true"],
    ] {
        let result = run(args);
        let text = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{args:?}");
        assert!(
            text.contains("helper_checksum_mismatch"),
            "{args:?}: {text}"
        );
        let repair = "cageforge-cli helpers embedded --replace";
        assert_eq!(text.matches(repair).count(), 1, "{text}");
        assert!(text.trim_end().ends_with(repair), "{text}");
        assert_eq!(fs::read(&file).unwrap(), b"changed");
    }
    // Force an installation warning independently of the runner's PATH.
    let json = isolated_cli(&path)
        .env("CAGEFORGE_CLI_INSTALL_DIR", "relative-ci-install")
        .args(["--diagnostic-format=json", "--diagnostic-trace", "doctor"])
        .output()
        .unwrap();
    let reports = std::str::from_utf8(&json.stderr)
        .unwrap()
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (report, warnings) = reports.split_last().expect("missing doctor error");
    for warning in warnings {
        assert_eq!(warning["severity"], "warning", "{warning}");
        assert!(
            matches!(
                warning["code"].as_str(),
                Some(
                    "cli_scan_incomplete"
                        | "cli_stale_path"
                        | "cli_ownership_conflict"
                        | "cli_duplicate"
                        | "cli_shadowed"
                )
            ),
            "{warning}"
        );
    }
    assert!(
        warnings.iter().any(|warning| {
            warning["code"] == "cli_scan_incomplete"
                && warning["message"]
                    .as_str()
                    .unwrap()
                    .contains("relative-ci-install")
        }),
        "{reports:?}"
    );
    assert_eq!(report["severity"], "error");
    assert_eq!(report["code"], "helper_checksum_mismatch");
    let repair = "cageforge-cli helpers embedded --replace";
    assert_eq!(json.status.code(), Some(2));
    assert!(!json.stderr.contains(&0x1b));
    assert!(!report["message"].as_str().unwrap().contains("--replace"));
    assert_eq!(report["hint"].as_str().unwrap().matches(repair).count(), 1);
    let selected = cli(dir).arg("verify").output().unwrap();
    assert_eq!(selected.status.code(), Some(2));
    let selected: Value = serde_json::from_slice(&selected.stderr).unwrap();
    assert_eq!(selected["code"], report["code"]);
    assert!(!selected.to_string().contains("--replace"));
    assert!(
        selected["hint"]
            .as_str()
            .unwrap()
            .contains("selected directory")
    );
    let explicit = isolated_cli(&path)
        .args(["helpers", "--directory"])
        .arg(dir)
        .arg("verify")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&explicit.stderr);
    assert!(text.contains("helper_checksum_mismatch"), "{text}");
    assert!(!text.contains("--replace"), "{text}");
    assert_eq!(fs::read(&file).unwrap(), b"changed");
    fs::remove_file(&file).unwrap();
    let incomplete = run(&["helpers", "verify"]);
    let text = String::from_utf8_lossy(&incomplete.stderr);
    assert!(!incomplete.status.success());
    assert!(text.contains("helpers embedded --replace"), "{text}");
    assert!(!file.exists());
    let repaired = run(&["helpers", "embedded", "--replace"]);
    assert!(repaired.status.success(), "{repaired:?}");
    assert_eq!(Cageforge::helpers().directory(dir).resolve().unwrap(), set);
}

#[test]
fn inspection_and_missing_verification_are_read_only() {
    let root = private_directory().tempdir().unwrap();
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

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
#[test]
fn explicit_helpers_must_exist_for_launch_and_diagnostics() {
    let temp = private_directory().tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let missing = root.join("missing helpers");
    for action in ["run", "check", "doctor"] {
        let mut command = isolated_cli(&root);
        command.args([action, "--helpers-dir"]).arg(&missing);
        if action != "doctor" {
            command.args(["--", "unused"]);
        }
        let result = command.output().unwrap();
        let report = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(report.contains("helper_not_found"), "{report}");
        assert!(report.contains("Select a directory"), "{report}");
        assert!(!report.contains("helpers embedded"), "{report}");
    }
    for flag in ["--helpers-dir", "--trusted-manifest"] {
        let result = isolated_cli(&root)
            .args(["explain", flag])
            .arg(&missing)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("cli_invalid_options"));
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 0);
}

#[cfg(target_os = "windows")]
#[test]
fn setup_rejects_a_manifest_inside_the_selected_pair_before_elevation() {
    let temp = private_directory().tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let pair = root.join("pair");
    for operation in [
        "install",
        "uninstall",
        "stats",
        "status",
        "maintenance",
        "prune",
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        command
            .args(["setup", operation, "--helpers-dir"])
            .arg(&pair)
            .arg("--trusted-manifest")
            .arg(pair.join("manifest.json"));
        if operation == "prune" {
            command.args(["--all", "--dry-run"]);
        }
        let result = command.output().unwrap();
        let report = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(report.contains("helper_unsafe_path"), "{report}");
        assert!(!report.contains("--replace"), "{report}");
        assert!(result.stdout.is_empty());
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 0);
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn concurrent_extraction_reuse_and_scoped_removal() {
    let root = private_directory().tempdir().unwrap();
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
    {
        assert_eq!(set, manager.download().unwrap());
        let output = cli(&dir).arg("download").output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["verified"],
            true
        );
    }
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
    let root = private_directory().tempdir().unwrap();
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

pub(super) fn unpacked_helpers(root: &Path) -> (cageforge::NativeHelpers, std::path::PathBuf) {
    // Only use this build's embedded payload. Move its trusted record outside
    // the fixture, preserving the per-user owner under elevated Windows tokens.
    let trusted = root.join("trusted");
    let selected = Cageforge::helpers()
        .directory(trusted.join("selected"))
        .embedded()
        .unwrap();
    let pins = trusted.join("pins.json");
    fs::rename(selected.directory().join("manifest.json"), &pins).unwrap();
    fs::remove_file(selected.directory().join(".cageforge.lock")).unwrap();
    (selected, pins)
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn custom_files_are_verified_without_creating_managed_state() {
    let home = private_directory().tempdir().unwrap();
    let root = home.path().canonicalize().unwrap();
    let (original, pins) = unpacked_helpers(&root);
    let dir = original.directory();
    let manager = Cageforge::helpers().directory(dir);
    let set = manager.resolve().unwrap();
    assert_eq!(set.source(), HelperSource::Custom);
    assert_eq!(set.directory(), dir);
    assert_eq!(
        manager
            .clone()
            .trusted_manifest_file(&pins)
            .unwrap()
            .resolve()
            .unwrap(),
        set
    );
    let verify = || {
        cli(dir)
            .arg("verify")
            .arg("--trusted-manifest")
            .arg(&pins)
            .output()
            .unwrap()
    };
    let output = verify();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["source"],
        "custom"
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), original.files().len());
    fs::write(&pins, b"{}").unwrap();
    assert!(!verify().status.success());
    fs::write(&pins, original.manifest().unwrap()).unwrap();
    fs::remove_file(dir.join(set.files()[0].name())).unwrap();
    assert!(!verify().status.success());
    assert!(manager.resolve().is_err());
    assert!(!dir.join("manifest.json").exists());
    assert!(matches!(
        Cageforge::builder().helpers(&set).build(),
        Err(cageforge::RunError::Helpers(_))
    ));
    assert!(matches!(
        Cageforge::command("unused").helpers(&set).plan(),
        Err(cageforge::RunError::Helpers(_))
    ));
}

#[test]
#[ignore = "requires prepared native release inputs"]
fn redirected_or_writable_resources_are_rejected() {
    let root = private_directory().tempdir().unwrap();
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
