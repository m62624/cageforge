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
fn supplied_program_uses_the_same_profile_defaults_on_every_line_ending() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("defaults.toml");
    fs::create_dir(home.join("work")).unwrap();
    let args = [
        "explain",
        "--config",
        "defaults.toml",
        "--profile",
        "tool",
        "--",
        "reader",
    ];
    let source = "[profiles.tool.command]\nworking_directory = 'work'\nenvironment.set.KEY = 'private-value'\n";
    let mut previews = Vec::new();
    let mut diagnostics = Vec::new();
    for newline in ["\n", "\r\n", "\r"] {
        fs::write(&path, source.replace('\n', newline)).unwrap();
        previews.push(invoke(home, &args, 0));
        let broken = format!("{source}unknown_setting = true\n");
        fs::write(&path, broken.replace('\n', newline)).unwrap();
        let rejected = cli(home).args(args).output().unwrap();
        assert!(!rejected.status.success());
        diagnostics.push(String::from_utf8(rejected.stderr).unwrap());
    }
    assert!(previews.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(
        previews[0]
            .lines()
            .any(|line| line.contains("Directory") && line.contains("work"))
    );
    assert!(previews[0].contains("1 overrides"));
    assert!(diagnostics.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(diagnostics[0].contains("[invalid_toml]"));
    assert!(diagnostics[0].contains("defaults.toml:4:1"));
    assert!(!diagnostics[0].contains("unknown_setting"));
    assert!(
        previews
            .iter()
            .chain(&diagnostics)
            .all(|text| !text.contains("private-value"))
    );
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

#[test]
fn owner_limits_and_changes_use_the_file_directory() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(target_os = "macos")]
    let caller = dir.path().canonicalize().unwrap();
    #[cfg(not(target_os = "macos"))]
    let caller = dir.path().to_path_buf();
    let base = caller.join("review β");
    fs::create_dir_all(base.join("app/private")).unwrap();
    fs::create_dir_all(base.join("reports")).unwrap();
    fs::create_dir_all(base.join("private")).unwrap();
    let file = base.join("owner.toml");
    let name = file.strip_prefix(&caller).unwrap().to_str().unwrap();
    let normalize = |mut text: String| {
        for path in ["app/private", "app", "reports", "private", ""] {
            let selected = if path.is_empty() {
                base.clone()
            } else {
                base.join(path)
            };
            let label = if path.is_empty() {
                "BASE".into()
            } else {
                format!("BASE/{path}")
            };
            text = text.replace(&format!("{selected:?}"), &label);
        }
        text
    };
    fs::write(
        &file,
        include_str!("../../../cageforge-config/examples/permission-ceiling-shared.toml"),
    )
    .unwrap();
    let preview = invoke(
        &caller,
        &["explain", "--config", name, "--profile", "review"],
        0,
    );
    let view = normalize(preview)
        .lines()
        .filter(|line| {
            line.starts_with("Description")
                || line.starts_with("Path base")
                || line.starts_with("Requested policy")
                || line.starts_with("Ceiling") && !line.contains(".platforms.")
                || line.starts_with("Effective policy")
                || line.contains("BASE/app")
        })
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(view, @r#"
    Description   Review the project with a second read-only limit.
    Requested policy
    Path base     BASE
    Directory     BASE/app
      Write BASE/app
    Ceiling       "owner"
        ReadWrite BASE/app
        Deny BASE/app/private
    Ceiling       "review"
        Read BASE/app
    Effective policy (all ceilings apply)
      Write -> Read BASE/app
      Write -> Deny BASE/app/private
    "#);

    fs::write(
        &file,
        include_str!("../../../cageforge-config/examples/permission-ceiling.toml"),
    )
    .unwrap();
    let preview = invoke(
        &caller,
        &["explain", "--config", name, "--request-read", "reports"],
        0,
    );
    assert!(preview.starts_with("Profiles\n  agent (default)"));
    let view = normalize(preview)
        .lines()
        .filter(|line| {
            line.starts_with("Approval required")
                || line.starts_with("Change")
                || line.starts_with("Requested ") && !line.ends_with("policy")
                || line.contains("BASE/reports")
                || line.contains("github.com")
        })
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(view, @r#"
        Allow "github.com:443"
        Read BASE/reports
      Deny BASE/reports
        Deny "github.com:443"
    Approval required for this command.
    Change        Deny -> Read BASE/reports
    Requested     Read BASE/reports
    "#);

    let mut errors = Vec::new();
    for (action, flags) in [
        ("check", &["--request-read-write", "reports"][..]),
        ("explain", &["--request-read", "private"][..]),
        (
            "run",
            &[
                "--request-read",
                "reports",
                "--request-read-write",
                "reports",
            ][..],
        ),
    ] {
        let args = [&[action, "--config", name][..], flags].concat();
        let message = invoke(&caller, &args, 2);
        assert!(message.contains("owner.toml:"));
        assert!(message.contains("profile: agent"));
        let safe = message
            .lines()
            .filter(|line| {
                line.starts_with("cageforge-cli:") || line.trim_start().starts_with("hint:")
            })
            .collect::<Vec<_>>()
            .join("\n");
        errors.push(format!("{action}\n{safe}"));
    }
    insta::assert_snapshot!(errors.join("\n"), @r#"
    check
    cageforge-cli: [approval_ceiling_exceeded] requested access exceeds the owner limit for filesystem.paths
      hint: Use explain to review owner limits. Approval cannot override them.
    explain
    cageforge-cli: [approval_ceiling_exceeded] requested access exceeds the owner limit for filesystem.paths
      hint: Use explain to review owner limits. Approval cannot override them.
    run
    cageforge-cli: [approval_access_conflict] the requested access conflicts with the sandbox policy
      hint: Review the original denials with explain and request a compatible change.
    "#);
}

#[test]
fn unknown_ceiling_error_points_to_the_selection() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("unknown.toml"),
        "[profiles.bad]\nceiling=\"absent\"\n",
    )
    .unwrap();
    let message = invoke(dir.path(), &["explain", "--config", "unknown.toml"], 2);
    insta::assert_snapshot!(message, @r#"
    cageforge-cli: configuration error:
    [unknown_ceiling] Select a nonempty ceiling name defined in this document.
      stage: resolve profile
      --> unknown.toml:2:1
        |
      2 | ****************
        | ^^^^^^^
      Source values redacted.
      profile: bad
      field: ceiling
      hint: Set ceiling to a name defined in this file under [ceilings.NAME].
    "#);
}

#[test]
fn proxy_limits_show_the_stricter_value_for_each_field() {
    let dir = tempfile::tempdir().unwrap();
    let source = include_str!("../../../cageforge-config/examples/network-limits.toml")
        .replace("connections = 8", "connections = 2");
    fs::write(dir.path().join("limits.toml"), source).unwrap();
    let preview = invoke(dir.path(), &["explain", "--config", "limits.toml"], 0);
    let view = preview
        .lines()
        .filter(|line| {
            line.starts_with("Requested policy")
                || line.starts_with("Ceiling")
                || line.starts_with("Effective policy")
                || line.starts_with("  Proxy bytes")
                || line.starts_with("  Connections")
                || line.starts_with("Network route")
        })
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(view, @r#"
    Requested policy
      Proxy bytes 104857600
      Connections 4 at once
    Ceiling       "owner"
      Proxy bytes 1073741824
      Connections 2 at once
    Effective policy (all ceilings apply)
      Proxy bytes 104857600
      Connections 2 at once
    Network route Proxy
    "#);
}

#[test]
fn direct_traffic_with_a_limit_fails_before_launch() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("direct.toml"),
        r#"
        default_profile = "direct"
        [profiles.direct]
        network.mode = "enabled"
        network.local_network_access = "allow"
        network.unix_socket_mode = "enabled"
        network_limits.connections = 1
        command.program = "must-not-run"
    "#,
    )
    .unwrap();
    for action in ["explain", "check", "run"] {
        let error = invoke(
            dir.path(),
            &[
                action,
                "--config",
                "direct.toml",
                "--diagnostic-format",
                "json",
            ],
            2,
        );
        let report: serde_json::Value = serde_json::from_str(&error).unwrap();
        assert_eq!(report["code"], "composition_network_limits_require_proxy");
        assert_eq!(report["stage"], "compose");
        assert!(
            report["hint"]
                .as_str()
                .unwrap()
                .contains("restrict destinations")
        );
    }
}

#[test]
fn request_shows_route_change_without_opening_a_connection() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("app")).unwrap();
    let source = format!(
        "{}\n[profiles.agent.platforms.windows.network]\nunix_socket_mode = 'enabled'\n[ceilings.owner.platforms.windows.network]\nunix_socket_mode = 'enabled'\n",
        include_str!("../../../cageforge-config/examples/permission-ceiling.toml")
    );
    fs::write(dir.path().join("offline.toml"), source).unwrap();
    let preview = invoke(
        dir.path(),
        &[
            "explain",
            "--config",
            "offline.toml",
            "--request-net",
            "github.com:443",
        ],
        0,
    );
    assert!(!preview.contains("  Proxy bytes"));
    assert!(!preview.contains("  Connections"));
    let view = preview
        .lines()
        .filter(|line| {
            line.starts_with("Network route")
                || line.starts_with("Route ")
                || line.starts_with("Change")
        })
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(view, @r#"
    Network route Offline
    Route         Offline -> Proxy
    Change        Deny -> Allow "github.com:443"
    "#);
}

#[test]
fn builtin_and_file_names_are_resolved_in_one_catalog_only() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let file = "тест profile.toml";
    fs::write(base.join(file), "[profiles.read-only]\ndescription='Selected from file'\n[profiles.read-only.command]\nworking_directory='.'\n").unwrap();
    let export = invoke(base, &["profile", "export", "read-only"], 0);
    insta::assert_snapshot!("export_read_only", export);
    insta::assert_snapshot!(
        "show_read_only",
        invoke(base, &["profile", "show", "read-only"], 0)
    );
    insta::assert_snapshot!("list", invoke(base, &["profile", "list"], 0));
    let mut sources = vec![];
    for source in [
        vec!["--read", "."],
        vec!["--profile", "read-only"],
        vec!["--config", file, "--profile", "read-only"],
    ] {
        let mut args = vec!["explain"];
        args.extend(source);
        args.extend(["--", "reader", "--env", "secret-should-be-hidden"]);
        let text = invoke(base, &args, 0);
        assert!(!text.contains("secret-should-be-hidden"));
        let mut normalized = text;
        for path in [base.to_owned(), base.canonicalize().unwrap()] {
            let config = path.join(file);
            normalized = normalized
                .replace(&format!("{config:?}"), "<config>")
                .replace(&format!("{path:?}"), "<base>");
        }
        let preview = normalized
            .lines()
            .filter(|line| {
                [
                    "Source ",
                    "Description ",
                    "Program ",
                    "Path base ",
                    "Stdin ",
                    "Stdout ",
                    "Stderr ",
                    "Network ",
                    "Approval ",
                ]
                .iter()
                .any(|key| line.starts_with(key))
            })
            .collect::<Vec<_>>()
            .join("\n");
        sources.push(preview);
    }
    insta::assert_snapshot!("policy_sources", sources.join("\n\n"));
    for operation in ["explain", "doctor", "run", "check"] {
        let result = cli(base)
            .env("CAGEFORGE_CONFIG", file)
            .args([operation, "--profile", "proxy"])
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(2), "{operation}: {result:?}");
        assert!(message.contains("unknown_profile"), "{message}");
    }
    for action in ["run", "check", "explain"] {
        let result = cli(base)
            .env("CAGEFORGE_CONFIG", "missing")
            .args([action, "--profile", "read-only", "--", "does-not-run"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("config_file_unreadable"),
            "{result:?}"
        );
    }
}

#[test]
fn source_conflicts_and_owner_errors_hide_argument_and_environment_values() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    fs::write(
        base.join("external.toml"),
        "[profiles.tool.network]\nmode='external'",
    )
    .unwrap();
    let mut diagnostics = vec![];
    for (name, flags) in [
        (
            "inline and environment",
            &["--env", "KEY=never-print-me"][..],
        ),
        (
            "inline and file",
            &["--config", "input.toml", "--env", "KEY=never-print-me"],
        ),
        (
            "inline and builtin",
            &["--profile", "read-only", "--env", "KEY=never-print-me"],
        ),
        ("missing profile", &["--profile", "unknown"]),
        (
            "external",
            &["--config", "external.toml", "--profile", "tool"],
        ),
        (
            "owner",
            &[
                "--ceiling-network-mode",
                "disabled",
                "--approval-mode",
                "on-demand",
                "--request-net",
                "example.org:443",
            ],
        ),
    ] {
        diagnostics.push(name.to_owned());
        for format in ["human", "json"] {
            let mut cmd = cli(base);
            if name == "inline and environment" {
                cmd.env("CAGEFORGE_CONFIG", "never-print-me");
            }
            let result = cmd
                .args(["--diagnostic-format", format, "explain"])
                .args(flags)
                .args(["--", "reader", "never-print-me"])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2), "{result:?}");
            assert!(result.stdout.is_empty());
            let text = String::from_utf8(result.stderr).unwrap();
            assert!(!text.contains("never-print-me") && !text.contains('\x1b'));
            if format == "json" {
                let report: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert!(report["code"].is_string() && report["stage"].is_string());
                diagnostics.push(serde_json::to_string_pretty(&report).unwrap());
            } else {
                diagnostics.push(text);
            }
        }
    }
    insta::assert_snapshot!("selection_errors", diagnostics.join("\n"));
}
