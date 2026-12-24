// SPDX-License-Identifier: Apache-2.0

//! Exercise the per-user CLI store without touching the runner's profiles.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use cageforge::Preset;

fn directory(home: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    return home.join("xdg/cageforge/profiles");
    #[cfg(target_os = "macos")]
    return home.join("Library/Application Support/Cageforge/profiles");
    #[cfg(windows)]
    return home.join("local").join("Cageforge").join("profiles");
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    home.join(".config/cageforge/profiles")
}

pub(super) fn cli(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    command
        .current_dir(home)
        .env_remove("CAGEFORGE_CONFIG")
        .env("XDG_CONFIG_HOME", home.join("xdg"))
        .env("LOCALAPPDATA", home.join("local"))
        .env("HOME", home);
    command
}

fn invoke(home: &Path, args: &[&str], code: i32) -> String {
    let result = cli(home).args(args).output().unwrap();
    assert_eq!(result.status.code(), Some(code), "{args:?}: {result:?}");
    let (output, empty) = if code == 0 {
        (result.stdout, result.stderr)
    } else {
        (result.stderr, result.stdout)
    };
    assert!(empty.is_empty(), "{args:?}: {empty:?}");
    String::from_utf8(output).unwrap()
}

#[test]
fn profile_locates_the_user_directory_without_creating_it_or_loading_local_files() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(base.join("work.toml"), Preset::Build.toml()).unwrap();
    let help = invoke(base, &["profile"], 0);
    assert!(
        help.lines()
            .next()
            .unwrap()
            .contains(&format!("{:?}", directory(base))),
        "{help}"
    );
    for name in Preset::ALL.map(Preset::name) {
        assert!(help.contains(name));
    }
    assert!(help.contains("profile list --saved") && help.contains("--replace"));
    assert_eq!(invoke(base, &["profile", "list", "--saved"], 0), "");
    assert!(invoke(base, &["explain", "--saved", "work"], 2).contains("cli_saved_config_missing"));
    assert!(!directory(base).exists());
    let relative = cli(base)
        .args(["profile", "save", "work.toml"])
        .env("HOME", "relative")
        .env("LOCALAPPDATA", "relative")
        .env("XDG_CONFIG_HOME", "relative")
        .output()
        .unwrap();
    assert_eq!(relative.status.code(), Some(2));
    assert!(!base.join("relative").exists());
}

#[test]
fn save_preserves_source_comments_and_inner_profiles_and_requires_explicit_replacement() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    let source = base.join("work.toml");
    let saved = directory(base).join("work.toml");
    let original = format!(
        "# keep me\n{}\n[profiles.tools]\ninherits = [\"build\"]\n",
        Preset::Build.toml()
    );
    fs::write(&source, &original).unwrap();
    invoke(base, &["profile", "save", "work.toml"], 0);
    assert_eq!(fs::read_to_string(&source).unwrap(), original);
    assert_eq!(fs::read_to_string(&saved).unwrap(), original);
    fs::write(&source, Preset::Minimal.toml()).unwrap();
    let error = invoke(base, &["profile", "save", "work.toml"], 2);
    assert!(
        error.contains("cli_saved_config_exists")
            && error.contains("--replace")
            && error.contains("--name")
    );
    assert_eq!(fs::read_to_string(&saved).unwrap(), original);
    for name in ["tools", "build"] {
        let preview = invoke(
            base,
            &[
                "explain",
                "--saved",
                "work",
                "--profile",
                name,
                "--",
                "tool",
                "private-value",
            ],
            0,
        );
        assert!(
            preview.contains(&format!("TOML profile \"{name}\""))
                && !preview.contains("private-value")
        );
        assert_eq!(
            preview,
            invoke(
                base,
                &[
                    "explain",
                    "--config",
                    saved.to_str().unwrap(),
                    "--profile",
                    name,
                    "--",
                    "tool",
                    "private-value"
                ],
                0
            )
        );
    }
    fs::write(&source, "[broken").unwrap();
    invoke(base, &["profile", "save", "work.toml", "--replace"], 2);
    assert_eq!(fs::read_to_string(&saved).unwrap(), original);
    fs::write(&source, Preset::Minimal.toml()).unwrap();
    invoke(base, &["profile", "save", "work.toml", "--replace"], 0);
    assert_eq!(fs::read_to_string(&saved).unwrap(), Preset::Minimal.toml());
    assert!(invoke(base, &["explain", "--saved", "work"], 0).contains("TOML profile \"minimal\""));
}

#[test]
fn reserved_names_require_an_alias_and_never_override_a_preset() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(base.join("build.toml"), Preset::Build.toml()).unwrap();
    let reserved = invoke(base, &["profile", "save", "build.toml"], 2);
    assert!(reserved.contains("reserved") && reserved.contains("--name work"));
    for name in [
        "minimal",
        "STANDARD",
        "standard-online",
        "workspace-online",
        "workspace",
        "build",
        "con",
        "LPT1",
        "com9",
    ] {
        let message = invoke(
            base,
            &["profile", "save", "build.toml", "--name", name, "--replace"],
            2,
        );
        assert!(message.contains("cli_saved_config_reserved"), "{message}");
        assert!(
            invoke(base, &["explain", "--saved", name], 2).contains("cli_saved_config_reserved")
        );
    }
    for name in [
        "../outside",
        "dir/file",
        r"dir\file",
        "x.toml",
        ".",
        "C:work",
        "name with spaces",
    ] {
        let message = invoke(base, &["profile", "save", "build.toml", "--name", name], 2);
        assert!(
            message.contains("cli_saved_config_invalid_name"),
            "{message}"
        );
        assert!(
            invoke(base, &["explain", "--saved", name], 2)
                .contains("cli_saved_config_invalid_name")
        );
    }
    assert!(!directory(base).exists());
    invoke(
        base,
        &["profile", "save", "build.toml", "--name", "work"],
        0,
    );
    invoke(base, &["explain", "--config", "build.toml"], 0);
    assert!(
        invoke(
            base,
            &["explain", "--saved", "work", "--profile", "build"],
            0
        )
        .contains("work.toml")
    );
}

#[test]
fn saved_files_never_merge_with_other_sources_or_additional_grants() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    for command in ["run", "check", "explain"] {
        for (option, value) in [
            ("--config", "other.toml"),
            ("--preset", "minimal"),
            ("--read", "."),
            ("--write", "."),
            ("--net", "example.org"),
            ("--env", "KEY=value"),
        ] {
            let message = invoke(base, &[command, "--saved", "work", option, value], 2);
            assert!(
                message.contains("cli_usage_error") && message.contains("--saved"),
                "{message}"
            );
        }
        let conflict = cli(base)
            .args([command, "--saved", "work"])
            .env("CAGEFORGE_CONFIG", "sensitive-file.toml")
            .output()
            .unwrap();
        assert_eq!(conflict.status.code(), Some(2));
        let text = String::from_utf8(conflict.stderr).unwrap();
        assert!(
            text.contains("cli_usage_error")
                && text.contains("CAGEFORGE_CONFIG")
                && !text.contains("sensitive-file")
        );
        assert!(
            invoke(base, &[command, "--saved", "missing"], 2).contains("cli_saved_config_missing")
        );
    }
}

#[test]
fn listing_pages_orders_only_valid_file_names_without_reading_their_contents() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(base.join("work.toml"), Preset::Standard.toml()).unwrap();
    invoke(base, &["profile", "save", "work.toml"], 0);
    let root = directory(base);
    for i in (0..31).rev() {
        fs::write(root.join(format!("name{i:02}.toml")), "[broken").unwrap();
    }
    for name in ["build.toml", "foo.bar.toml", "bad name.toml", "other.txt"] {
        fs::write(root.join(name), "").unwrap();
    }
    fs::create_dir(root.join("special.toml")).unwrap();
    let first = invoke(base, &["profile", "list", "--saved"], 0);
    assert_eq!(first.lines().count(), 25);
    assert_eq!(first.lines().next(), Some("name00"));
    assert_eq!(first.lines().next_back(), Some("name24"));
    let page = invoke(
        base,
        &[
            "profile", "list", "--saved", "--limit", "2", "--after", "name24",
        ],
        0,
    );
    assert_eq!(page.lines().collect::<Vec<_>>(), ["name25", "name26"]);
    let last = invoke(
        base,
        &["profile", "list", "--saved", "--after", "name30"],
        0,
    );
    assert_eq!(last.trim(), "work");
    for limit in ["0", "101"] {
        invoke(base, &["profile", "list", "--saved", "--limit", limit], 2);
    }
    invoke(base, &["profile", "list", "--limit", "1"], 2);
}

#[cfg(unix)]
#[test]
fn saved_file_and_directory_links_cannot_redirect_read_or_replacement() {
    use std::os::unix::fs::symlink;

    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    let root = directory(base);
    let source = base.join("work.toml");
    fs::write(&source, Preset::Build.toml()).unwrap();
    // Create the private directories through the CLI before testing a link.
    // Plain create_dir_all can grant group writes under umask 0002.
    invoke(base, &["profile", "save", "work.toml"], 0);
    let saved = root.join("work.toml");
    fs::remove_file(&saved).unwrap();
    symlink(&source, &saved).unwrap();
    let error = invoke(base, &["explain", "--saved", "work"], 2);
    assert!(error.contains("cli_saved_config_unsafe_file"), "{error}");
    assert_eq!(invoke(base, &["profile", "list", "--saved"], 0), "");
    let error = invoke(base, &["profile", "save", "work.toml", "--replace"], 2);
    assert!(error.contains("cli_saved_config_unsafe_file"), "{error}");
    assert_eq!(fs::read_to_string(&source).unwrap(), Preset::Build.toml());
    assert_eq!(fs::read_link(&saved).unwrap(), source);
    fs::remove_file(&saved).unwrap();
    fs::remove_dir(&root).unwrap();
    symlink(base, &root).unwrap();
    assert!(
        invoke(base, &["profile", "save", "work.toml", "--replace"], 2)
            .contains("cli_saved_config_directory")
    );
    assert!(
        invoke(base, &["explain", "--saved", "work"], 2).contains("cli_saved_config_directory")
    );
}

#[cfg(unix)]
#[test]
fn group_writable_saved_directory_blocks_read_and_replacement() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    let root = directory(base);
    let source = base.join("work.toml");
    fs::write(&source, Preset::Build.toml()).unwrap();
    invoke(base, &["profile", "save", "work.toml"], 0);
    fs::write(&source, Preset::Minimal.toml()).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o775)).unwrap();

    for args in [
        &["explain", "--saved", "work"][..],
        &["profile", "list", "--saved"],
        &["profile", "save", "work.toml", "--replace"],
    ] {
        let error = invoke(base, args, 2);
        assert!(error.contains("cli_saved_config_directory"), "{error}");
    }
    assert_eq!(
        fs::read_to_string(root.join("work.toml")).unwrap(),
        Preset::Build.toml()
    );
}
