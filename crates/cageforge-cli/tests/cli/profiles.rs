// SPDX-License-Identifier: Apache-2.0

//! File selection, profile resolution and descriptions.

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
fn removed_profile_commands_point_to_examples_without_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    for args in [
        &["profile"][..],
        &["profile", "list"],
        &["profile", "show", "read-only"],
        &["profile", "export", "read-only"],
    ] {
        let message = invoke(base, args, 2);
        assert!(message.contains("manual examples"), "{args:?}: {message}");
    }
    for args in [
        &["profile", "save", "work.toml"][..],
        &["profile", "list", "--saved"],
        &["profile", "list", "--limit", "10"],
        &["profile", "list", "--after", "work"],
        &["preset", "read-only"],
        &["run", "--preset", "read-only", "--", "never-run"],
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
fn explicit_profile_permissions_come_from_the_selected_file_only() {
    let home = tempfile::tempdir().unwrap();
    for (name, access) in [("env.toml", "read-write"), ("explicit.toml", "read")] {
        fs::write(
            home.path().join(name),
            format!(
                r#"default_profile = "build"
[profiles.build]
description = "default"
[profiles.read-only]
filesystem.paths = [{{ path = ".", access = "{access}" }}]
[profiles.profile]
description = "custom"
"#
            ),
        )
        .unwrap();
    }
    for (config, allowed) in [
        (&["--config", "explicit.toml"][..], "Read"),
        (&[][..], "Write"),
    ] {
        let result = cli(home.path())
            .env("CAGEFORGE_CONFIG", "env.toml")
            .arg("explain")
            .args(config)
            .args([
                "--profile",
                "read-only",
                "--",
                "reader",
                "--config",
                "never-disclose.toml",
            ])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let preview = String::from_utf8(result.stdout).unwrap();
        assert!(preview.contains("TOML profile \"read-only\""), "{preview}");
        let base = preview
            .lines()
            .find_map(|line| line.strip_prefix("Path base"))
            .unwrap()
            .trim();
        assert!(
            preview
                .lines()
                .any(|line| line == format!("  {allowed} {base}")),
            "{preview}"
        );
        assert!(!preview.contains("never-disclose.toml") && !preview.contains("Built-in"));
    }
    for name in ["build", "profile"] {
        let preview = invoke(
            home.path(),
            &["explain", "--config", "explicit.toml", "--profile", name],
            0,
        );
        assert!(preview.contains(&format!("TOML profile {name:?}")));
    }
}

#[test]
fn a_profile_name_requires_a_file_and_never_falls_back_to_an_example() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::write(
        base.join("sandbox.toml"),
        "default_profile='read-only'\n[profiles.read-only]",
    )
    .unwrap();
    fs::write(base.join("broken.toml"), "invalid").unwrap();
    fs::write(
        base.join("unknown.toml"),
        "default_profile='missing'\n[profiles.read-only]",
    )
    .unwrap();
    for action in ["run", "check", "explain"] {
        for (env, flags, code) in [
            (None, &["--profile", "read-only"][..], "cli_usage_error"),
            (
                Some("missing.toml"),
                &["--profile", "read-only"],
                "config_file_unreadable",
            ),
            (
                Some("broken.toml"),
                &["--profile", "read-only"],
                "invalid_toml",
            ),
            (
                Some("sandbox.toml"),
                &["--config", "broken.toml"],
                "invalid_toml",
            ),
            (
                Some("sandbox.toml"),
                &["--config", "missing.toml"],
                "config_file_unreadable",
            ),
            (
                Some("sandbox.toml"),
                &["--profile", "network"],
                "unknown_profile",
            ),
            (
                Some("sandbox.toml"),
                &["--profile", "proxy"],
                "unknown_profile",
            ),
            (
                Some("sandbox.toml"),
                &["--profile", "Read-Only"],
                "unknown_profile",
            ),
            (None, &["--config", "unknown.toml"], "unknown_profile"),
        ] {
            let mut command = cli(base);
            if let Some(file) = env {
                command.env("CAGEFORGE_CONFIG", file);
            }
            let result = command.arg(action).args(flags).output().unwrap();
            let message = String::from_utf8_lossy(&result.stderr);
            assert_eq!(
                result.status.code(),
                Some(2),
                "{action} {flags:?}: {result:?}"
            );
            assert!(message.contains(code), "{action} {flags:?}: {message}");
            if code == "cli_usage_error" {
                assert!(
                    message.contains("--config") && message.contains("CAGEFORGE_CONFIG"),
                    "{message}"
                );
            }
            if code == "unknown_profile" {
                assert!(message.contains("explain --config PATH"), "{message}");
            }
            assert!(result.stdout.is_empty(), "{result:?}");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn doctor_reports_installation_conflicts_and_profile_errors_together() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    let executable = Path::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .file_name()
        .unwrap();
    fs::write(base.join(executable), b"untrusted copy").unwrap();
    fs::write(base.join("sandbox.toml"), "[profiles.tool]").unwrap();
    // Keep toolchain DLLs available to the Windows test binary.
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let search = std::env::join_paths(
        std::iter::once(base.to_path_buf()).chain(std::env::split_paths(&inherited)),
    )
    .unwrap();
    let result = cli(base)
        .env("PATH", search)
        .env("CAGEFORGE_CONFIG", "sandbox.toml")
        .args(["doctor", "--profile", "network", "--diagnostic-format=json"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    let reports: Vec<_> = serde_json::Deserializer::from_slice(&result.stderr)
        .into_iter::<serde_json::Value>()
        .map(Result::unwrap)
        .collect();
    let (error, warnings) = reports.split_last().unwrap();
    assert_eq!(error["code"], "unknown_profile");
    assert!(
        warnings
            .iter()
            .any(|report| report["code"] == "cli_duplicate"),
        "{reports:?}"
    );
    assert!(
        warnings
            .iter()
            .all(|report| report["severity"] == "warning")
    );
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
fn one_review_covers_the_command_and_both_requested_permissions() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("reports")).unwrap();
    for (mode, preflight, additions) in [
        ("disabled", false, false),
        ("preflight", true, false),
        ("on-demand", false, true),
        ("preflight-and-on-demand", true, true),
    ] {
        fs::write(
            dir.path().join("review.toml"),
            format!(
                r#"default_profile = "review"
[profiles.review]
approval.mode = "{mode}"
network.mode = "disabled"
[profiles.review.platforms.windows]
network.unix_socket_mode = "enabled"
local_ipc.windows_named_pipe_mode = "os_policy"
"#
            ),
        )
        .unwrap();
        for request in [
            &[][..],
            &["--request-read", "reports"],
            &["--request-net", "example.org:443"],
            &[
                "--request-read",
                "reports",
                "--request-net",
                "example.org:443",
            ],
        ] {
            let args = [&["explain", "--config", "review.toml"][..], request].concat();
            if !request.is_empty() && !additions {
                let error = invoke(dir.path(), &args, 2);
                assert!(
                    error.contains("preflight_escalation_disabled"),
                    "{mode}: {error}"
                );
                continue;
            }
            let preview = invoke(dir.path(), &args, 0);
            assert_eq!(
                preview
                    .matches("Approval required for this command.")
                    .count(),
                usize::from(preflight || !request.is_empty()),
                "{mode}: {preview}"
            );
            assert_eq!(
                preview
                    .lines()
                    .filter(|line| line.starts_with("Change "))
                    .count(),
                request.len() / 2,
                "{mode}: {preview}"
            );
        }
    }
}

#[test]
fn network_requests_respect_the_selected_owner_and_initial_denials() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("reports")).unwrap();
    fs::write(
        dir.path().join("owner.toml"),
        r#"
[profiles.offline]
approval.mode = "on-demand"
network.mode = "disabled"
[profiles.offline.platforms.windows]
network.unix_socket_mode = "enabled"
local_ipc.windows_named_pipe_mode = "os_policy"

[profiles.paths]
inherits = ["offline"]
ceiling = "paths"
[ceilings.paths.filesystem]
paths = [{ path = "reports", access = "read" }]

[profiles.single]
inherits = ["offline"]
ceiling = "single"
[ceilings.single.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.org:443", access = "allow" }]
[ceilings.single.platforms.windows.network]
unix_socket_mode = "enabled"

[profiles.closed]
inherits = ["offline"]
ceiling = "closed"
[ceilings.closed.network]
mode = "disabled"

[profiles.denied]
inherits = ["offline"]
filesystem.paths = [{ path = "reports", access = "deny" }]
network.mode = "enabled"
network.domain_mode = "restricted"
network.domains = [{ pattern = "example.org:443", access = "deny" }]
"#,
    )
    .unwrap();
    for (profile, access) in [
        ("offline", [true, true, true]),
        ("paths", [true, true, true]),
        ("single", [true, false, false]),
        ("closed", [false, false, false]),
    ] {
        for (target, allowed) in ["example.org:443", "example.org:80", "other.example:443"]
            .into_iter()
            .zip(access)
        {
            let args = [
                "explain",
                "--config",
                "owner.toml",
                "--profile",
                profile,
                "--request-net",
                target,
            ];
            if allowed {
                let preview = invoke(dir.path(), &args, 0);
                assert!(
                    preview.contains(&format!("Deny -> Allow {target:?}")),
                    "{preview}"
                );
            } else {
                let error = invoke(dir.path(), &args, 2);
                assert!(error.contains("approval_ceiling_exceeded"), "{error}");
            }
        }
    }
    for (flag, target) in [
        ("--request-read", "reports"),
        ("--request-net", "example.org:443"),
    ] {
        let error = invoke(
            dir.path(),
            &[
                "explain",
                "--config",
                "owner.toml",
                "--profile",
                "denied",
                flag,
                target,
            ],
            2,
        );
        assert!(error.contains("approval_access_conflict"), "{error}");
    }
}

#[test]
fn cidr_preview_shows_prefixes_without_using_them_as_connection_targets() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let preview = invoke(
        home,
        &[
            "explain",
            "--net",
            "192.168.0.0/24:443",
            "--deny-net",
            "192.168.0.42/32:443",
            "--net",
            "[FD12:3456:0::/48]:8000-8099",
            "--ceiling-net",
            "192.168.0.0/16",
            "--ceiling-deny-net",
            "192.168.0.128/25",
        ],
        0,
    );
    for text in [
        r#"Allow "192.168.0.0/24:443" (explicit local IP exception)"#,
        r#"Deny "192.168.0.42/32:443""#,
        r#"Allow "[fd12:3456::/48]:8000-8099""#,
        r#"Deny "192.168.0.128/25""#,
        "Network route Proxy",
    ] {
        assert!(preview.contains(text), "{text} not found in {preview}");
    }
    let broad = invoke(home, &["explain", "--net", "0.0.0.0/0"], 0);
    assert!(!broad.contains("explicit local IP exception"));
    for (target, allowed) in [
        ("192.168.0.16/28:443", true),
        ("192.168.0.0/16:443", false),
        ("192.168.0.0/24:443", false),
        ("192.168.0.16/28:442-443", false),
    ] {
        let args = [
            "explain",
            "--approval-mode",
            "on-demand",
            "--ceiling-net",
            "192.168.0.0/24:443",
            "--ceiling-deny-net",
            "192.168.0.42/32:443",
            "--request-net",
            target,
        ];
        if allowed {
            let output = invoke(home, &args, 0);
            assert!(
                output.contains(&format!("Deny -> Allow {target:?}")),
                "{output}"
            );
        } else {
            let output = invoke(home, &args, 2);
            assert!(output.contains("approval_ceiling_exceeded"), "{output}");
        }
    }
    let partial = invoke(
        home,
        &[
            "explain",
            "--approval-mode",
            "on-demand",
            "--net",
            "192.168.0.0/25:443",
            "--request-net",
            "192.168.0.0/24:443",
        ],
        0,
    );
    assert!(
        partial.contains(r#"Request flag  --request-net "192.168.0.0/24:443""#)
            && partial.contains(r#"Change        Deny -> Allow "192.168.0.128/25:443""#),
        "{partial}"
    );
    for flag in [
        "--net",
        "--deny-net",
        "--ceiling-net",
        "--ceiling-deny-net",
        "--request-net",
    ] {
        let error = invoke(
            home,
            &[
                "explain",
                "--approval-mode",
                "on-demand",
                "--net",
                "example.org:443",
                flag,
                "10.42.3.9/16:443",
            ],
            2,
        );
        assert!(error.contains("policy_cidr_host_bits"), "{error}");
        assert!(
            error.contains("192.168.0.104") && error.contains("192.168.0.0/24"),
            "{error}"
        );
        assert!(!error.contains("10.42.3.9"));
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
fn explain_identifies_the_file_or_inline_rules_without_exposing_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let file = "тест profile.toml";
    fs::write(base.join(file), "[profiles.read-only]\ndescription='Selected from file'\n[profiles.read-only.command]\nworking_directory='.'\n").unwrap();
    let mut sources = vec![];
    for source in [
        vec!["--read", "."],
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
            "inline and profile without a file",
            &["--profile", "read-only", "--env", "KEY=never-print-me"],
        ),
        ("profile without a file", &["--profile", "unknown"]),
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

#[cfg(target_os = "linux")]
#[test]
fn private_display_preview_uses_one_source_and_never_opens_a_window() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let source =
        "[profiles.base.platforms.linux.gui]\nmode='x11'\n[profiles.child]\ninherits=['base']";
    fs::write(base.join("desktop.toml"), source).unwrap();
    for (mode, expected) in [
        ("disabled", "disabled"),
        ("auto", "auto (Wayland and X11 where available)"),
        ("wayland", "wayland (Wayland only)"),
        ("x11", "x11 (X11 only)"),
    ] {
        let result = cli(base)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .args(["explain", "--gui", mode, "--", "never-run"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains("Source        Command line"));
        assert!(text.contains(&format!("Private display  {expected}")));
        assert!(text.contains("Network route Offline"));
        for action in ["run", "check", "explain"] {
            let failure = cli(base)
                .env("CAGEFORGE_CONFIG", "untrusted-name.toml")
                .args([action, "--gui", mode, "--", "never-run"])
                .output()
                .unwrap();
            assert!(!failure.status.success());
            let message = String::from_utf8(failure.stderr).unwrap();
            assert!(
                message.contains("env -u CAGEFORGE_CONFIG")
                    && message.contains("platforms.linux.gui.mode"),
                "{message}"
            );
            assert!(!message.contains("untrusted-name"));
        }
    }
    let text = invoke(
        base,
        &["explain", "--config", "desktop.toml", "--profile", "child"],
        0,
    );
    assert!(text.contains("TOML profile \"child\""));
    assert!(text.contains("Private display  x11 (X11 only)"));
    assert!(text.contains("No host clipboard"));
    let proxy = invoke(
        base,
        &["explain", "--gui", "x11", "--net", "example.org:443"],
        0,
    );
    assert!(proxy.contains("Private display  x11 (X11 only)"));
    assert!(proxy.contains("Network route Proxy"));
    assert!(proxy.contains(r#"Allow "example.org:443""#));
    assert!(!proxy.contains("Offline, software rendering"));

    let request = invoke(
        base,
        &[
            "explain",
            "--gui",
            "wayland",
            "--approval-mode",
            "on-demand",
            "--request-net",
            "example.org:443",
            "--",
            "never-run",
        ],
        0,
    );
    assert!(request.contains("Private display  wayland (Wayland only)"));
    assert!(request.contains("Route         Offline -> Proxy"));
    for (options, code) in [
        (
            &[
                "--network-mode",
                "enabled",
                "--local-network-access",
                "allow",
            ][..],
            "linux_gui_network_conflict",
        ),
        (
            &["--ipc-unix-socket", "/run/demo.sock"],
            "linux_gui_ipc_conflict",
        ),
        (
            &[
                "--net",
                "example.org:443",
                "--ipc-unix-socket",
                "/run/demo.sock",
            ],
            "linux_gui_ipc_conflict",
        ),
    ] {
        let result = cli(base)
            .args(["explain", "--gui", "auto"])
            .args(options)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8(result.stderr).unwrap().contains(code));
    }
}
