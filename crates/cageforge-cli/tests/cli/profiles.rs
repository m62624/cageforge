// SPDX-License-Identifier: Apache-2.0

//! Template export, explicit file selection and profile descriptions.

use std::fs;
use std::path::Path;
use std::process::Command;

fn cli(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    command.current_dir(home).env_remove("CAGEFORGE_CONFIG");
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
fn templates_do_not_create_a_profile_store() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let list = invoke(base, &["profile", "list"], 0);
    assert_eq!(invoke(base, &["profile"], 0), list);
    for (name, source) in cageforge::CONFIG_TEMPLATES {
        assert!(list.contains(name));
        assert!(
            !source.contains('\r'),
            "{name} must use LF on every platform"
        );
        assert_eq!(invoke(base, &["profile", "export", name], 0), *source);
    }
    for args in [
        &["profile", "save", "work.toml"][..],
        &["profile", "list", "--saved"],
        &["profile", "list", "--limit", "10"],
        &["profile", "list", "--after", "work"],
        &["run", "--saved", "work"],
        &["check", "--saved", "work"],
        &["explain", "--saved", "work"],
    ] {
        invoke(base, args, 2);
    }
    assert!(fs::read_dir(base).unwrap().next().is_none());
}

#[test]
fn explicit_and_environment_paths_read_the_current_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("work.toml");
    for description in ["Original", "Updated"] {
        fs::write(
            &file,
            format!(
                "default_profile = \"review\"\n[profiles.review]\ndescription = \"{description}\"\n"
            ),
        )
        .unwrap();
        for explicit in [true, false] {
            let mut command = cli(dir.path());
            command.arg("explain");
            if explicit {
                command
                    .env("CAGEFORGE_CONFIG", "absent.toml")
                    .arg("--config")
                    .arg(&file);
            } else {
                command.env("CAGEFORGE_CONFIG", &file);
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains(description));
        }
    }
}

#[test]
fn explain_uses_only_the_selected_description() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(
        base.join("work.toml"),
        r#"default_profile = "app"
[profiles.app]
description = "Сборка проекта"
[profiles.app.command]
program = "tool"
environment.set.SECRET = "private-value"
[profiles.test]
description = "Run the tests"
[profiles.empty]
description = ""
[profiles.silent]
inherits = ["app"]
"#,
    )
    .unwrap();
    let mut lines = Vec::new();
    for (args, expected) in [
        (
            &["explain", "--config", "work.toml"][..],
            Some("Сборка проекта"),
        ),
        (
            &["explain", "--config", "work.toml", "--profile", "test"],
            Some("Run the tests"),
        ),
        (
            &["explain", "--config", "work.toml", "--profile", "empty"],
            None,
        ),
        (
            &["explain", "--config", "work.toml", "--profile", "silent"],
            None,
        ),
    ] {
        let preview = invoke(base, args, 0);
        assert!(!preview.contains("private-value"));
        if args.contains(&"--profile") {
            assert!(!preview.starts_with("Profiles"));
            assert!(!preview.contains("Сборка проекта"));
        } else {
            let overview = preview.split_once("\n\n").unwrap().0;
            insta::assert_snapshot!("profile_overview", overview);
            assert!(preview.contains("TOML profile \"app\""));
        }
        let descriptions: Vec<_> = preview
            .lines()
            .filter(|line| line.starts_with("Description"))
            .collect();
        assert_eq!(
            descriptions.len(),
            usize::from(expected.is_some()),
            "{preview}"
        );
        if let Some(text) = expected {
            assert!(descriptions[0].ends_with(text));
            lines.push(descriptions[0].to_owned());
        }
    }
    insta::assert_snapshot!("selected_descriptions", lines.join("\n"));
}

#[test]
fn description_limit_has_a_safe_diagnostic() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(
        base.join("too-long.toml"),
        format!("[profiles.test]\ndescription = \"{}\"\n", "я".repeat(161)),
    )
    .unwrap();
    let message = invoke(base, &["explain", "--config", "too-long.toml"], 2);
    assert!(message.contains("160"), "{message}");
    assert!(!message.contains('я'));
    insta::assert_snapshot!("description_limit", message);
}

#[test]
fn an_unnamed_launch_requires_a_default_even_with_one_profile() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    for text in ["[profiles.test]\n", "[profiles.test]\n[profiles.other]\n"] {
        fs::write(base.join("test.toml"), text).unwrap();
        for action in ["run", "check"] {
            let error = invoke(
                base,
                &[action, "--config", "test.toml", "--", "never-launch"],
                2,
            );
            assert!(error.contains("missing_default_profile"), "{error}");
            assert!(error.contains("default_profile"));
        }
        let list = invoke(base, &["explain", "--config", "test.toml"], 0);
        assert!(list.contains("  test\n"));
        assert!(list.contains("--profile NAME"));
        assert!(!list.contains("(default)"));
        let explicit = invoke(
            base,
            &["explain", "--config", "test.toml", "--profile", "test"],
            0,
        );
        assert!(explicit.contains("TOML profile \"test\""));
    }
}
