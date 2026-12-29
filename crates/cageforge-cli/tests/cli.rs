// SPDX-License-Identifier: Apache-2.0

#[path = "cli/guidance.rs"]
mod guidance;
#[path = "cli/helpers.rs"]
mod helpers;

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
#[path = "cli/native_launch.rs"]
mod native_launch;

#[cfg(feature = "config")]
#[path = "cli/profiles.rs"]
mod profiles;

use std::ffi::OsString;
use std::process::Command as ProcessCommand;

#[cfg(feature = "config")]
use cageforge::{Config, ConfigDiagnostic};
use cageforge::{GrantAuthority, PermissionRequest, PermissionScope, PermissionSet, PlatformId};
use cageforge_cli::{Cli, Command, RunArgs};
#[cfg(target_os = "windows")]
use cageforge_cli::{HelperArgs, MaintenanceArgs, SetupCommand};
use clap::Parser;
// This is a native Bubblewrap smoke test. Keep it out of common portable
// component checks; the Linux bundled/native lane owns execution tests.
#[cfg(all(feature = "linux-bundled-bubblewrap", target_os = "linux"))]
use tempfile::TempDir;

#[test]
fn parses_explicit_argv_without_shell_interpretation() {
    let cli = Cli::try_parse_from([
        "cageforge-cli",
        "run",
        "--config",
        "sandbox.toml",
        "--profile",
        "isolated",
        "--",
        "untrusted-program",
        "--script",
        "$(touch escaped)",
    ])
    .expect("valid CLI");

    let Command::Run(RunArgs { command, .. }) = cli.command else {
        panic!("expected run command");
    };
    assert_eq!(
        command,
        vec![
            OsString::from("untrusted-program"),
            OsString::from("--script"),
            OsString::from("$(touch escaped)"),
        ]
    );
}

#[cfg(feature = "config")]
#[test]
fn root_is_not_an_implicit_grant_and_cannot_be_enabled_with_dot() {
    let current = std::env::current_dir().unwrap();
    let root = current.ancestors().last().unwrap();
    let preview = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .current_dir(root)
        .env_remove("CAGEFORGE_CONFIG")
        .args(["explain", "--", "tool"])
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .current_dir(root)
        .env_remove("CAGEFORGE_CONFIG")
        .args(["explain", "--read", "."])
        .args(["--diagnostic-format", "json", "--", "tool"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(report["code"], "filesystem_root_grant");
    assert_eq!(report["field"], "filesystem.paths");
}

#[test]
fn requires_a_config_path_for_run() {
    assert!(Cli::try_parse_from(["cageforge-cli", "run", "true"]).is_err());
    // A profile name selects a section within a file.
    let result = Cli::try_parse_from([
        "cageforge-cli",
        "run",
        "--profile",
        "isolated",
        "--",
        "true",
    ]);
    assert!(result.is_err());
    let cli = Cli::try_parse_from(["cageforge-cli", "run", "--", "true"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Run(RunArgs {
            config: None,
            system: None,
            ..
        })
    ));
}

#[test]
fn help_and_version_succeed() {
    let help = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("--help")
        .output()
        .expect("run cageforge-cli --help");
    assert!(help.status.success(), "--help should exit successfully");
    let help_text = String::from_utf8_lossy(&help.stdout);
    for expected in [
        "cageforge-cli explain --config sandbox.toml",
        "cageforge-cli profile list",
        "cageforge-cli manual",
    ] {
        assert!(help_text.contains(expected), "help is missing {expected:?}");
    }
    let permissions = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["permissions", "--help"])
        .output()
        .unwrap();
    assert!(permissions.status.success());
    let permissions = String::from_utf8_lossy(&permissions.stdout);
    assert!(permissions.contains("persistent approval"));
    assert!(permissions.contains("permissions revoke-all --yes"));
    #[cfg(target_os = "windows")]
    assert!(help_text.contains("cageforge-cli setup status"));

    let run_help = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["run", "--help"])
        .output()
        .expect("run cageforge-cli run --help");
    assert!(
        run_help.status.success(),
        "run --help should exit successfully"
    );
    let run_help_text = String::from_utf8_lossy(&run_help.stdout);
    for expected in [
        "--approve",
        "--permission-store <PATH>",
        "approval.mode = \"preflight\"",
    ] {
        assert!(
            run_help_text.contains(expected),
            "run help is missing {expected:?}"
        );
    }

    let version = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("--version")
        .output()
        .expect("run cageforge-cli --version");
    assert!(
        version.status.success(),
        "--version should exit successfully"
    );
}

#[cfg(not(target_os = "windows"))]
#[test]
fn setup_is_absent_from_non_windows_help_and_parser() {
    let help = Cli::try_parse_from(["cageforge-cli", "--help"]).unwrap_err();
    assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
    assert!(!help.to_string().contains("setup"));
    for operation in [
        "install",
        "status",
        "stats",
        "maintenance",
        "prune",
        "uninstall",
    ] {
        let error = Cli::try_parse_from(["cageforge-cli", "setup", operation]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }
}

#[test]
fn manual_covers_the_compiled_commands_without_loading_a_profile() {
    use clap::CommandFactory;

    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("manual")
        .env("CAGEFORGE_CONFIG", "never-echo-this-missing-profile.toml")
        .output()
        .expect("read offline manual");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("never-echo-this-missing-profile"));
    assert!(!text.contains("{cli}"));
    assert!(!text.contains("--saved") && !text.contains("profile save"));
    // Only the Windows manual links to the optional compatibility matrix.
    let links = text
        .lines()
        .filter(|line| line.contains("github.com"))
        .collect::<Vec<_>>();
    if cfg!(windows) {
        assert_eq!(
            links,
            [
                "https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility"
            ]
        );
    } else {
        assert!(links.is_empty());
    }
    for section in [
        "PROFILES",
        "BUILT-IN PROFILES",
        "NATIVE HELPERS",
        "CUSTOM HELPERS",
        "SOURCE BUILDS",
        "REPAIR AND REMOVAL",
        "HELPER DIRECTORY",
        "INSPECTION",
        "ARGUMENTS",
        "ACCESS",
        "APPROVAL",
        "PERSISTENT GRANTS",
        "FILES",
        "DIAGNOSTICS",
        "TROUBLESHOOTING",
        "LIMITS",
        "EXIT STATUS",
        "COMMANDS",
        "GLOBAL OPTIONS",
    ] {
        assert_eq!(
            text.lines().filter(|line| *line == section).count(),
            1,
            "{section}"
        );
    }
    let mut cli = Cli::command();
    cli.build();
    assert_manual_commands(&cli, "", &text);
    assert_eq!(
        text.split_whitespace()
            .filter(|word| *word == "--help")
            .count(),
        1
    );
    // Run, check and doctor accept both flags. Windows also has six setup
    // operations. The helpers subcommand has its own directory flag.
    let selections = if cfg!(windows) { 9 } else { 3 };
    for (option, count) in [
        ("--helpers-dir", selections),
        ("--trusted-manifest", selections + 1),
    ] {
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with(&format!("  {option} ")))
                .count(),
            count
        );
    }
    let hint = cageforge::TraceBackend::current().unwrap().coverage_hint();
    assert!(text.contains(hint));
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(text.contains("setup install"), cfg!(target_os = "windows"));
    assert_eq!(text.contains("LOCALAPPDATA"), cfg!(target_os = "windows"));
    assert_eq!(text.contains("named pipes"), cfg!(target_os = "windows"));
    for term in [
        "ACL MAINTENANCE",
        "setup maintenance --unused-days 14",
        "maintenance.toml",
        "WINDOWS AUDITING",
        "FILE AUDITING",
        "BLOCKED CONNECTIONS",
        "AUDIT RESULTS",
        "secpol.msc",
        r"Advanced Audit Policy Configuration\System Audit Policies\Object Access",
        "Configure the following audit events",
        "4656 Denied file open File System + Handle Manipulation Failure",
        "4663 File read File System Success",
        "5157 Blocked connection Filtering Platform Connection Failure",
        "Properties / Security / Advanced / Auditing / Add / Select a principal",
        "Windows Logs / Security",
        "Failure in both Audit File System and Audit Handle Manipulation",
        "Success in Audit File System",
        "Audit Filtering Platform Connection, select Failure",
        "4656",
        "4663",
        "5157",
        "delivery_timed_out",
    ] {
        assert_eq!(text.contains(term), cfg!(target_os = "windows"), "{term}");
    }

    assert_eq!(text.contains("Bubblewrap"), cfg!(target_os = "linux"));
    assert_eq!(text.contains("XDG_DATA_HOME"), cfg!(target_os = "linux"));
    assert_eq!(text.contains("XDG_STATE_HOME"), cfg!(target_os = "linux"));
    assert_eq!(text.contains("Landlock"), cfg!(target_os = "linux"));
    assert_eq!(text.contains("Seatbelt"), cfg!(target_os = "macos"));
    assert_eq!(
        text.contains("Library/Application Support"),
        cfg!(target_os = "macos")
    );
    assert_eq!(text.contains("executable_roots"), cfg!(target_os = "macos"));
    assert_eq!(text.contains("This build lacks"), !cfg!(feature = "config"));
}

fn assert_manual_commands(command: &clap::Command, prefix: &str, text: &str) {
    for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
        if let Some(flag) = arg.get_long() {
            assert!(text.contains(&format!("  --{flag}")), "missing --{flag}");
        }
    }
    for child in command.get_subcommands() {
        if child.get_name() != "help" && !child.is_hide_set() {
            let name = format!("{prefix}{}", child.get_name());
            assert!(text.contains(&format!("\n{name} - ")), "missing {name}");
            assert_manual_commands(child, &format!("{name} "), text);
        }
    }
}

#[test]
fn manual_exports_a_section_one_page_with_literal_option_names() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["manual", "--format", "man"])
        .output()
        .expect("export man page");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let page = String::from_utf8(output.stdout).unwrap();
    assert!(page.starts_with(".TH CAGEFORGE-CLI 1 "));
    assert!(page.contains(".SH SYNOPSIS\n"));
    assert!(page.contains(".SS permissions list\n"));
    let helpers = page
        .split_once(".SS helpers\n")
        .unwrap()
        .1
        .split(".SS ")
        .next()
        .unwrap();
    assert!(helpers.contains(r"\-\-directory"));
    assert!(helpers.contains(r"\-\-trusted\-manifest"));
    let selections = if cfg!(windows) { 9 } else { 3 };
    for (option, count) in [
        (r"\-\-directory", 1),
        (r"\-\-helpers\-dir", selections),
        (r"\-\-trusted\-manifest", selections + 1),
    ] {
        assert_eq!(page.matches(&format!("\n.B \\&{option}")).count(), count);
    }
    assert!(page.contains(r"\-\-permission\-store"));
    assert!(!page.contains('\x1b'));
    assert_eq!(
        page.contains(".SS setup install\n"),
        cfg!(target_os = "windows")
    );
    assert_eq!(
        page.contains(".SS setup maintenance\n"),
        cfg!(target_os = "windows")
    );
    let table = page.split_once(".nf\n");
    assert_eq!(table.is_some(), cfg!(target_os = "windows"));
    if let Some((_, body)) = table {
        let (rows, rest) = body.split_once("\n.fi\n").expect("end of audit table");
        let mut lines = rows.lines();
        let header = lines.next().expect("audit table header");
        let column = header.find("Enable").expect("setting column");
        lines.next().expect("header separator");
        for (id, setting) in [
            ("4656", "Failure"),
            ("4663", "Success"),
            ("5157", "Failure"),
        ] {
            let row = lines.next().expect("audit event");
            assert!(row.starts_with(&format!("\\&  {id}  ")), "{row}");
            assert_eq!(row.get(column..), Some(setting), "{row}");
            assert!(rest.contains(&format!(".IP * 2\n\\&{id} ")), "{id}");
        }
    }
    for section in [
        "WINDOWS AUDITING",
        "FILE AUDITING",
        "BLOCKED CONNECTIONS",
        "AUDIT RESULTS",
    ] {
        let heading = format!(".SH {section}\n");
        assert_eq!(
            page.matches(&heading).count(),
            usize::from(cfg!(target_os = "windows")),
            "{section}"
        );
    }
}

#[test]
fn help_output_is_snapshotted() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("--help")
        .output()
        .expect("run cageforge-cli --help");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout)
        .replace("\r\n", "\n")
        .replace("cageforge-cli.exe", "cageforge-cli")
        .replace(
            "  setup        Manage the protected Windows sandbox installation\n",
            "",
        )
        .replace("  cageforge-cli setup status\n", "")
        .replace(
            "Run `cageforge-cli doctor` to check the Windows backend. ACL and the MXC proxy require `cageforge-cli setup install`.\n\n",
            "",
        );
    assert!(!help.contains(cageforge::TraceBackend::current().unwrap().coverage_hint()));
    let help = help.replace(
        r"cageforge-cli run --windows-os-pipes -- C:\Windows\System32\cmd.exe /d /c echo hello",
        "cageforge-cli run -- echo hello",
    );
    let help = help
        .lines()
        .filter(|line| !line.trim_start().starts_with("--acl-warning "))
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(help);
}

fn assert_config_required(output: &std::process::Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim_end(),
        "cageforge-cli: [cli_config_feature_required] This command requires the config build feature.\n  stage: load configuration"
    );
}

#[test]
fn usage_error_is_snapshotted() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["permissions", "revoke-all"])
        .output()
        .expect("run cageforge-cli permissions revoke-all");
    assert_eq!(output.status.code(), Some(2));
    if cfg!(feature = "config") {
        insta::assert_snapshot!(String::from_utf8_lossy(&output.stderr));
    } else {
        assert_config_required(&output);
    }
}

#[test]
fn permission_list_output_is_snapshotted() {
    let workspace = tempfile::tempdir().expect("temporary permission store");
    let store_path = workspace.path().join("permissions.json");
    let request = PermissionRequest::new(
        "snapshot-tool",
        "1.0.0",
        "a".repeat(64),
        "b".repeat(64),
        PlatformId::Linux,
        "x86_64",
        PermissionSet::new(),
    )
    .expect("valid snapshot request");
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .expect("valid persistent grant");
    cageforge::HostPermissionStore::open(&store_path)
        .expect("open store")
        .put(&grant, &request)
        .expect("persist grant");

    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args([
            "permissions",
            "list",
            "--permission-store",
            store_path.to_str().expect("UTF-8 store path"),
        ])
        .output()
        .expect("run permission list");
    if !cfg!(feature = "config") {
        assert_config_required(&output);
        assert_eq!(
            cageforge::HostPermissionStore::open(&store_path)
                .unwrap()
                .get(&request)
                .unwrap()
                .as_ref(),
            Some(&grant)
        );
        return;
    }
    assert!(output.status.success());
    let normalized = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| {
            if line.starts_with("next-cursor\t") {
                "next-cursor\t<opaque-cursor>".to_owned()
            } else {
                let mut fields = line.splitn(2, '\t');
                let _id = fields.next().unwrap_or_default();
                format!("<grant-id>\t{}", fields.next().unwrap_or_default())
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!(normalized);
}

#[test]
fn permission_revoke_validation_error_is_snapshotted() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["permissions", "revoke", "--id", "not-a-grant-id"])
        .output()
        .expect("run permission revoke");
    assert_eq!(output.status.code(), Some(2));
    if cfg!(feature = "config") {
        insta::assert_snapshot!(String::from_utf8_lossy(&output.stderr));
    } else {
        assert_config_required(&output);
    }
}

#[test]
fn configuration_error_is_rendered_with_source_context() {
    let workspace = tempfile::tempdir().expect("temporary configuration directory");
    let config = workspace.path().join("config.toml");
    std::fs::write(
        &config,
        "default_profile = \"broken\"\n\n[profiles.broken.filesystem]\npaths = [{ path = \"../outside\", access = \"read\" }]\n",
    )
    .expect("write invalid configuration");

    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args([
            "run",
            "--config",
            config.to_str().expect("UTF-8 config path"),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run cageforge-cli with invalid configuration");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr)
        .replace(&config.display().to_string(), "<config.toml>");
    if cfg!(feature = "config") {
        let platform = format!("  platform: {}", std::env::consts::OS);
        assert!(stderr.lines().any(|line| line == platform), "{stderr}");
        let stderr = stderr.replace(&platform, "  platform: <host>");
        insta::assert_snapshot!(stderr);
    } else {
        assert_config_required(&output);
    }
    let json = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["--diagnostic-format", "json", "run", "--config"])
        .arg(&config)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(2));
    let diagnostic: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap();
    assert!(stderr.contains(diagnostic["code"].as_str().unwrap()));
}

#[cfg(feature = "config")]
#[test]
fn native_diagnostic_variants_are_snapshotted_with_source_context() {
    let workspace = tempfile::tempdir().expect("temporary diagnostic configuration");
    let config_path = workspace.path().join("tool.toml");
    std::fs::write(
        &config_path,
        r#"default_profile = "tool"

[profiles.tool.platforms.macos.command]
program = "/opt/tool/bin/runner"
args = ["--worker", "one"]

[profiles.tool.platforms.macos.runtime]
executable_roots = ["/opt/tool/runtime"]
"#,
    )
    .expect("write diagnostic fixture");
    let config = Config::from_file(&config_path).expect("valid diagnostic fixture");
    let profile = config
        .resolve_for_platform("tool", PlatformId::Macos)
        .expect("diagnostic fixture resolves");
    let source = profile
        .source_context()
        .clone()
        .with_command("/opt/tool/bin/runner --worker one");

    for (name, code, message, field) in [
        (
            "native_generic_failure",
            "macos_native_error",
            "sandbox preparation failed: native setup failed",
            None,
        ),
        (
            "native_program_requires_read",
            "macos_program_requires_read",
            "macOS program requires a filesystem read rule: \"/opt/tool/bin/runner\"",
            Some("command.program"),
        ),
        (
            "native_program_requires_executable_root",
            "macos_program_requires_executable_root",
            "macOS program requires runtime.executable_roots: \"/opt/tool/bin/runner\"",
            Some("runtime.executable_roots"),
        ),
        (
            "native_executable_root_missing",
            "macos_invalid_executable_root",
            "configured executable runtime root is missing: \"/opt/tool/runtime\"",
            Some("runtime.executable_roots"),
        ),
        (
            "native_executable_root_not_directory",
            "macos_invalid_executable_root",
            "configured executable runtime root is not a directory: \"/opt/tool/runtime\"",
            Some("runtime.executable_roots"),
        ),
        (
            "native_executable_root_not_readable",
            "macos_invalid_executable_root",
            "configured executable runtime root is not readable: \"/opt/tool/runtime\"",
            Some("runtime.executable_roots"),
        ),
        (
            "native_invalid_executable_root",
            "macos_invalid_executable_root",
            "configured executable runtime root is not an absolute safe path: \"relative/runtime\"",
            Some("runtime.executable_roots"),
        ),
    ] {
        let diagnostic = ConfigDiagnostic::for_runtime_failure(&source, code, message, field);
        let rendered = diagnostic
            .render_human()
            .replace(&config_path.display().to_string(), "<config.toml>");
        insta::assert_snapshot!(name, rendered);
    }
}

#[cfg(feature = "config")]
#[test]
fn native_platform_diagnostics_are_snapshotted() {
    let workspace = tempfile::tempdir().expect("temporary platform diagnostic configuration");
    let config_path = workspace.path().join("platforms.toml");
    std::fs::write(
        &config_path,
        r#"default_profile = "tool"

[profiles.tool.platforms.macos.command]
program = "/opt/tool/bin/macos-runner"
args = ["--macos"]

[profiles.tool.command]
program = "/opt/tool/bin/runner"
args = ["--worker", "one"]
"#,
    )
    .expect("write platform diagnostic fixture");
    let config = Config::from_file(&config_path).expect("valid platform diagnostic fixture");

    for (name, platform, code) in [
        (
            "native_linux_failure",
            PlatformId::Linux,
            "linux_native_error",
        ),
        (
            "native_windows_failure",
            PlatformId::Windows,
            "windows_native_error",
        ),
    ] {
        let profile = config
            .resolve_for_platform("tool", platform)
            .expect("platform diagnostic fixture resolves");
        let source = profile
            .source_context()
            .clone()
            .with_command("/opt/tool/bin/runner --worker one");
        let diagnostic = ConfigDiagnostic::for_runtime_failure(
            &source,
            code,
            "sandbox preparation failed: native setup failed",
            None,
        );
        let rendered = diagnostic
            .render_human()
            .replace(&config_path.display().to_string(), "<config.toml>");
        insta::assert_snapshot!(name, rendered);
    }
}

#[test]
fn no_command_is_a_usage_error() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .output()
        .expect("run cageforge-cli");
    assert_eq!(output.status.code(), Some(2));
    let help = String::from_utf8_lossy(&output.stderr);
    assert!(help.contains("Usage:"));
    assert!(help.contains("cageforge-cli profile list"));
}

#[cfg(target_os = "windows")]
#[test]
fn windows_cleanup_help_is_snapshotted() {
    for (name, action) in [
        ("setup_status", "status"),
        ("setup_stats", "stats"),
        ("setup_maintenance", "maintenance"),
        ("setup_prune", "prune"),
        ("setup_uninstall", "uninstall"),
    ] {
        let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(["setup", action, "--help"])
            .output()
            .expect("show setup help");
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout)
            .unwrap()
            .replace("cageforge-cli.exe", "cageforge-cli")
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n");
        insta::assert_snapshot!(name, help);
    }
}

#[cfg(target_os = "windows")]
#[test]
fn windows_maintenance_only_updates_explicit_settings() {
    let parse = |options: &[&str]| {
        Cli::try_parse_from(
            ["cageforge-cli", "setup", "maintenance"]
                .into_iter()
                .chain(options.iter().copied()),
        )
        .map(|cli| match cli.command {
            Command::Setup(SetupCommand::Maintenance { edits, .. }) => edits,
            _ => panic!("expected Windows maintenance command"),
        })
    };
    assert_eq!(parse(&[]).unwrap(), MaintenanceArgs::default());
    assert_eq!(
        parse(&["--state-dir", r"D:\Cageforge"]).unwrap(),
        MaintenanceArgs::default()
    );
    assert_eq!(
        parse(&["--enabled", "false"]).unwrap(),
        MaintenanceArgs {
            enabled: Some(false),
            ..MaintenanceArgs::default()
        }
    );
    assert_eq!(
        parse(&[
            "--enabled",
            "true",
            "--check-interval-hours",
            "6",
            "--unused-days",
            "14",
            "--max-database-mib",
            "1024",
            "--target-database-mib",
            "768",
            "--idle-seconds",
            "0",
        ])
        .unwrap(),
        MaintenanceArgs {
            enabled: Some(true),
            check_interval_hours: Some(6),
            unused_days: Some(14),
            max_database_mib: Some(1024),
            target_database_mib: Some(768),
            idle_seconds: Some(0),
        }
    );
    for invalid in [
        &["--enabled"][..],
        &["--enabled", "maybe"],
        &["--unused-days", "-1"],
        &["--idle-seconds", "4294967296"],
        &["--target-database-mib", "384MB"],
        &["--enabled", "true", "--enabled", "false"],
        &["--config", "project.toml"],
        &["--all"],
    ] {
        assert!(parse(invalid).is_err(), "{invalid:?}");
    }
}

#[cfg(target_os = "windows")]
#[test]
fn a_relative_state_directory_fails_before_any_setup_access() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args([
            "--diagnostic-format",
            "json",
            "setup",
            "maintenance",
            "--state-dir",
            "private-fixture-value",
            "--enabled",
            "true",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(report["code"], "windows_config_relative_state_directory");
    assert!(!report.to_string().contains("private-fixture-value"));
}

#[cfg(target_os = "windows")]
#[test]
fn parses_windows_setup_commands() {
    let choices: [&[&str]; 4] = [
        &["--project", "id"],
        &["--all"],
        &["--recovery"],
        &["--discard-recovery"],
    ];
    for dry_run in [false, true] {
        let mut base = vec!["cageforge-cli", "setup", "prune"];
        if dry_run {
            base.push("--dry-run");
        }
        assert!(Cli::try_parse_from(&base).is_err());
        for choice in choices {
            let mut args = base.clone();
            args.extend_from_slice(choice);
            let parsed = Cli::try_parse_from(&args).unwrap();
            let Command::Setup(actual) = parsed.command else {
                panic!("expected Windows setup command");
            };
            assert_eq!(
                actual,
                SetupCommand::Prune {
                    project: choice.get(1).map(|id| id.to_string()),
                    all: choice[0] == "--all",
                    recovery: choice[0] == "--recovery",
                    discard_recovery: choice[0] == "--discard-recovery",
                    dry_run,
                    helpers: HelperArgs::default(),
                },
            );
            for option in ["--helpers-dir", "--trusted-manifest"] {
                let mut selected = args.clone();
                selected.extend([option, "some path"]);
                assert_eq!(
                    Cli::try_parse_from(&selected).is_ok(),
                    matches!(choice[0], "--project" | "--all"),
                    "{selected:?}"
                );
            }
            for other in choices {
                let mut conflict = args.clone();
                conflict.extend_from_slice(other);
                assert!(Cli::try_parse_from(&conflict).is_err(), "{conflict:?}");
            }
        }
    }
    for (arguments, expected) in [
        (
            ["cageforge-cli", "setup", "install"],
            SetupCommand::Install {
                helpers: HelperArgs::default(),
                windows_backend: None,
            },
        ),
        (
            ["cageforge-cli", "setup", "stats"],
            SetupCommand::Stats {
                state_dir: None,
                helpers: HelperArgs::default(),
            },
        ),
        (
            ["cageforge-cli", "setup", "status"],
            SetupCommand::Status {
                state_dir: None,
                helpers: HelperArgs::default(),
            },
        ),
        (
            ["cageforge-cli", "setup", "uninstall"],
            SetupCommand::Uninstall {
                helpers: HelperArgs::default(),
            },
        ),
    ] {
        let cli = Cli::try_parse_from(arguments).expect("valid Windows setup command");
        let Command::Setup(actual) = cli.command else {
            panic!("expected Windows setup command");
        };
        assert_eq!(actual, expected);
    }

    for backend in ["acl", "mxc", "both"] {
        let cli = Cli::try_parse_from([
            "cageforge-cli",
            "setup",
            "install",
            "--windows-backend",
            backend,
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Setup(SetupCommand::Install {
            windows_backend: Some(name), helpers
        }) if name == backend && helpers == HelperArgs::default()));
    }
    for mode in ["auto", "unknown"] {
        assert!(
            Cli::try_parse_from([
                "cageforge-cli",
                "setup",
                "install",
                "--windows-backend",
                mode
            ])
            .is_err()
        );
    }
    assert!(
        Cli::try_parse_from([
            "cageforge-cli",
            "setup",
            "uninstall",
            "--windows-backend",
            "acl"
        ])
        .is_err()
    );

    let directory = r"C:\Program Files\Cageforge\bin";
    let pins = r"C:\Program Files\Cageforge\trusted.json";
    for (operation, expected) in [
        (
            "install",
            SetupCommand::Install {
                windows_backend: None,
                helpers: HelperArgs {
                    helpers_dir: Some(directory.into()),
                    trusted_manifest: Some(pins.into()),
                },
            },
        ),
        (
            "uninstall",
            SetupCommand::Uninstall {
                helpers: HelperArgs {
                    helpers_dir: Some(directory.into()),
                    trusted_manifest: Some(pins.into()),
                },
            },
        ),
    ] {
        let cli = Cli::try_parse_from([
            "cageforge-cli",
            "setup",
            operation,
            "--helpers-dir",
            directory,
            "--trusted-manifest",
            pins,
        ])
        .expect("valid Windows helper directory");
        assert!(matches!(cli.command, Command::Setup(actual) if actual == expected));
    }
}

#[cfg(all(feature = "linux-bundled-bubblewrap", target_os = "linux"))]
#[test]
fn service_startup_trace_preserves_config_read_outcomes() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../ci/cli/service-startup-trace.py");
    let status = ProcessCommand::new("python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_cageforge-cli"))
        .status()
        .expect("run the native service startup suite");
    assert!(status.success(), "service startup suite returned {status}");
}

#[cfg(all(feature = "linux-bundled-bubblewrap", target_os = "linux"))]
#[test]
fn configuration_examples_launch_native_commands() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cli/config-examples.py");
    let status = ProcessCommand::new("python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["offline", "network"])
        .status()
        .expect("run the configuration examples");
    assert!(status.success(), "configuration examples returned {status}");
}

#[cfg(all(feature = "linux-bundled-bubblewrap", target_os = "linux"))]
#[test]
fn build_profile_clones_and_builds_with_a_cold_cache() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cli/build-profile.py");
    let status = ProcessCommand::new("python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_cageforge-cli"))
        .status()
        .expect("run the native build profile fixture");
    assert!(status.success(), "build profile fixture returned {status}");
}

#[cfg(all(feature = "linux-bundled-bubblewrap", target_os = "linux"))]
#[test]
fn linux_cli_starts_a_sandbox_with_its_embedded_native_helper() {
    let workspace = TempDir::new().expect("temporary workspace");
    let config = workspace.path().join("sandbox.toml");
    let workspace_path = workspace.path().to_str().expect("UTF-8 workspace path");
    std::fs::write(
        &config,
        format!(
            "default_profile = \"test\"\n\n[profiles.test]\n\n[profiles.test.approval]\nmode = \"preflight\"\npersistence = \"session\"\n\n[profiles.test.filesystem]\nmode = \"restricted\"\npaths = [\n  {{ path = '{workspace_path}', access = \"read-write\" }},\n]\n\n[profiles.test.network]\nmode = \"disabled\"\n"
        ),
    )
    .expect("sandbox configuration");

    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .current_dir(workspace.path())
        .args([
            "run",
            "--config",
            config.to_str().expect("UTF-8 config path"),
            "--approve",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run cageforge-cli");

    assert!(
        output.status.success(),
        "sandboxed CLI failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Ordinary child output and a nonzero exit are results, not diagnostics.
    // Run the same workload in the existing native CI smoke profile in all
    // three modes; no additional permissions or enforcement probes are used.
    let run = |format: Option<&str>| {
        let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        command.current_dir(workspace.path());
        if let Some(format) = format {
            command.args(["--diagnostic-trace", "--diagnostic-format", format]);
        }
        command
            .args(["run", "--config"])
            .arg(&config)
            .args(["--approve", "--permission-store"])
            .arg(workspace.path().join("permissions.json"))
            .args([
                "--",
                "/bin/sh",
                "-c",
                "printf 'workload stdout\\n'; printf 'workload stderr\\n' >&2; exit 7",
            ])
            .output()
            .unwrap()
    };
    let plain = run(None);
    assert_eq!(plain.status.code(), Some(7));
    assert_eq!(plain.stdout, b"workload stdout\n");
    assert_eq!(plain.stderr, b"workload stderr\n");
    for format in ["human", "json"] {
        let traced = run(Some(format));
        assert_eq!(traced.status, plain.status);
        assert_eq!(traced.stdout, plain.stdout);
        let trace = traced
            .stderr
            .strip_prefix(&plain.stderr[..])
            .expect("preserved child stderr");
        if format == "json" {
            let json: serde_json::Value = serde_json::from_slice(trace).unwrap();
            assert_eq!(json["kind"], "diagnostic_trace");
            for operation in ["prepare_backend", "spawn_workload"] {
                assert!(json["events"].as_array().unwrap().iter().any(|event| {
                    event["operation"] == operation && event["outcome"] == "completed"
                }));
            }
            let event = json["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["operation"] == "workload_exit")
                .unwrap();
            assert_eq!(event["outcome"], "completed");
            assert_eq!(event["attribution"], "observation");
            assert_eq!(event["exit_code"], 7);
        } else {
            let trace = std::str::from_utf8(trace).unwrap();
            assert!(trace.is_empty(), "{trace}");
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn schema_is_valid_json() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("schema")
        .output()
        .expect("run cageforge-cli schema");
    assert!(output.status.success());
    let _: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("schema output should be JSON");
}

#[cfg(feature = "config")]
#[test]
fn malformed_toml_json_matches_rust_report() {
    let directory = tempfile::tempdir().expect("configuration fixture");
    let file = directory.path().join("invalid.toml");
    std::fs::write(&file, "default_profile = [").expect("malformed fixture");
    let error = Config::from_file_reported(&file).expect_err("configuration must fail");
    let expected: serde_json::Value =
        serde_json::from_str(&error.report().to_json().unwrap()).unwrap();
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["--diagnostic-format", "json", "run", "--config"])
        .arg(&file)
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let actual: serde_json::Value = serde_json::from_slice(&output.stderr).expect("single report");
    assert_eq!(actual, expected);
    let mut normalized = actual;
    normalized["config_path"] = serde_json::Value::String("<config.toml>".to_owned());
    insta::assert_snapshot!(
        "malformed_toml_json_stderr",
        serde_json::to_string_pretty(&normalized).unwrap()
    );
    insta::assert_snapshot!("malformed_toml_json_stdout", format!("{:?}", output.stdout));
    insta::assert_snapshot!(
        "malformed_toml_json_status",
        output.status.code().unwrap().to_string()
    );
}

#[cfg(feature = "config")]
#[test]
fn unknown_toml_field_suggestion_matches_in_human_and_json() {
    let directory = tempfile::tempdir().expect("configuration fixture");
    let file = directory.path().join("invalid.toml");
    std::fs::write(
        &file,
        "[profiles.demo.filesystem]\npahts = [{ path = \"private-path\" }]",
    )
    .expect("fixture with a typo");
    let error = Config::from_file_reported(&file).expect_err("configuration must fail");
    for format in ["human", "json"] {
        let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(["--diagnostic-format", format, "run", "--config"])
            .arg(&file)
            .output()
            .expect("run CLI");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("private-path"));
        assert!(!stderr.contains("pahts"));
        if format == "json" {
            let actual: serde_json::Value = serde_json::from_str(&stderr).unwrap();
            let expected: serde_json::Value =
                serde_json::from_str(&error.report().to_json().unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual["suggestion"], "paths");
        } else {
            assert!(stderr.contains("Did you mean `paths`?"));
        }
    }
}

#[test]
fn usage_json_does_not_echo_raw_arguments() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["--diagnostic-format=json", "not-a-command-secret"])
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(!text.contains("not-a-command-secret"));
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["code"], "cli_usage_error");
    insta::assert_snapshot!("usage_json_stderr", text);
}

#[test]
fn usage_human_does_not_echo_raw_arguments() {
    for (name, arguments) in [
        ("unknown_command", vec!["private-fixture-value"]),
        (
            "unknown_argument",
            vec!["schema", "--private-fixture-value"],
        ),
        (
            "invalid_value",
            vec![
                "permissions",
                "list",
                "--page-size",
                "private-fixture-value",
            ],
        ),
        ("missing_required_argument", vec!["run"]),
    ] {
        let plain = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(&arguments)
            .output()
            .unwrap();
        let explicit = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .arg("--diagnostic-format=human")
            .args(&arguments)
            .output()
            .unwrap();
        assert_eq!(plain.status.code(), Some(2));
        assert_eq!(explicit.status, plain.status);
        assert!(plain.stdout.is_empty());
        assert_eq!(explicit.stdout, plain.stdout);
        assert_eq!(explicit.stderr, plain.stderr);
        let text = String::from_utf8(plain.stderr).unwrap();
        assert!(!text.contains("private-fixture-value"));
        assert!(text.contains("cli_usage_error"));
        let json = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .arg("--diagnostic-format=json")
            .args(&arguments)
            .output()
            .unwrap();
        assert_eq!(json.status, plain.status);
        assert_eq!(json.stdout, plain.stdout);
        let report: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap();
        assert_eq!(report["code"], "cli_usage_error");
        assert_eq!(report["operation"], "parse_arguments");
        assert!(text.contains(report["message"].as_str().unwrap()));
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!json.contains("private-fixture-value"));
        insta::assert_snapshot!(format!("usage_human_{name}"), text);
        insta::assert_snapshot!(format!("usage_json_{name}"), json);
    }
}

#[cfg(feature = "config")]
#[test]
fn permission_store_validation_json_matches_rust_without_toml() {
    let error = cageforge::GrantPageRequest::new(0, None).expect_err("invalid page size");
    let expected = serde_json::to_value(cageforge::store_diagnostic_report(&error)).unwrap();
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args([
            "--diagnostic-format=json",
            "permissions",
            "list",
            "--page-size",
            "0",
        ])
        .output()
        .expect("run CLI");
    let actual: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(actual, expected);
    insta::assert_snapshot!(
        "permission_store_invalid_page_size_stderr",
        serde_json::to_string_pretty(&actual).unwrap()
    );
    insta::assert_snapshot!(
        "permission_store_invalid_page_size_stdout",
        format!("{:?}", output.stdout)
    );
    insta::assert_snapshot!(
        "permission_store_invalid_page_size_status",
        output.status.code().unwrap().to_string()
    );
}

#[cfg(feature = "config")]
#[test]
fn noninteractive_preflight_reports_missing_approval_not_owner_denial() {
    let workspace = tempfile::tempdir().unwrap();
    let config = workspace.path().join("config.toml");
    let store = workspace.path().join("permissions.json");
    std::fs::write(
        &config,
        r#"default_profile = "test"

[profiles.test]

[profiles.test.approval]
mode = "preflight"
persistence = "session"

[profiles.test.filesystem]
mode = "restricted"
system = "standard"

[profiles.test.network]
mode = "disabled"
"#,
    )
    .unwrap();
    // The invocation must stop before creating a workload. No owner has
    // answered the approval prompt and no stored grant exists.
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .current_dir(workspace.path())
        .args([
            "--diagnostic-format=json",
            "--diagnostic-trace",
            "run",
            "--config",
        ])
        .arg(&config)
        .arg("--permission-store")
        .arg(&store)
        .args(["--", "ordinary-missing-program"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let mut actual: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let trace = actual.as_object_mut().unwrap().remove("trace").unwrap();
    assert_eq!(
        actual,
        serde_json::to_value(
            cageforge_cli::CliError::PermissionApprovalUnavailable.diagnostic_report()
        )
        .unwrap()
    );
    let events = trace["events"].as_array().unwrap();
    let failure = events.last().unwrap();
    assert_eq!(failure["attribution"], "unknown");
    assert_eq!(failure["failure"]["category"], "permission");
    insta::assert_snapshot!(
        "approval_unavailable_stderr",
        serde_json::to_string_pretty(&actual).unwrap()
    );
    insta::assert_snapshot!(
        "approval_unavailable_stdout",
        format!("{:?}", output.stdout)
    );
    insta::assert_snapshot!(
        "approval_unavailable_status",
        output.status.code().unwrap().to_string()
    );
}

#[cfg(feature = "config")]
#[test]
fn trace_success_preserves_schema_output_and_status() {
    let plain = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("schema")
        .output()
        .unwrap();
    let traced = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["--diagnostic-trace", "--diagnostic-format=json", "schema"])
        .output()
        .unwrap();
    let compact = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["--diagnostic-trace", "schema"])
        .output()
        .unwrap();
    assert_eq!(compact.status, plain.status);
    assert_eq!(compact.stdout, plain.stdout);
    assert!(compact.stderr.is_empty());
    assert_eq!(plain.status, traced.status);
    assert!(traced.status.success());
    assert_eq!(plain.stdout, traced.stdout);
    assert!(plain.stderr.is_empty());
    let trace: serde_json::Value = serde_json::from_slice(&traced.stderr).unwrap();
    assert_eq!(trace["kind"], "diagnostic_trace");
    assert_eq!(trace["collectors"]["native_operations"], "unavailable");
    assert_eq!(trace["dropped_events"], 0);
    insta::assert_snapshot!(
        "schema_trace_stderr",
        serde_json::to_string_pretty(&trace).unwrap()
    );
}

#[cfg(feature = "config")]
#[test]
fn unwritable_trace_stderr_preserves_cli_result() {
    use std::fs::File;
    use std::io::Write;
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("read-only-handle.txt");
    let sentinel = b"unchanged diagnostic sink";
    std::fs::write(&path, sentinel).unwrap();

    for (arguments, expected_status) in [(["schema"], 0), (["--unknown-option"], 2)] {
        let plain = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(plain.status.code(), Some(expected_status));
        for format in ["human", "json"] {
            // Give the child a real OS handle without write access, rather
            // than simulating a failed recorder or changing file permissions.
            let mut sink = File::open(&path).unwrap();
            assert!(sink.write_all(b"would fail").is_err());
            let traced = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
                .args(["--diagnostic-trace", "--diagnostic-format", format])
                .args(arguments)
                .stderr(Stdio::from(sink))
                .output()
                .unwrap();
            assert_eq!(traced.status, plain.status, "{format}: {arguments:?}");
            assert_eq!(traced.stdout, plain.stdout, "{format}: {arguments:?}");
            assert_eq!(std::fs::read(&path).unwrap(), sentinel);
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn trace_failure_attaches_without_changing_primary_report() {
    let args = [
        "--diagnostic-format=json",
        "permissions",
        "list",
        "--page-size",
        "0",
    ];
    let plain = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(args)
        .output()
        .unwrap();
    let traced = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("--diagnostic-trace")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(plain.status, traced.status);
    assert_eq!(plain.stdout, traced.stdout);
    let mut actual: serde_json::Value = serde_json::from_slice(&traced.stderr).unwrap();
    let trace = actual.as_object_mut().unwrap().remove("trace").unwrap();
    assert_eq!(
        actual,
        serde_json::from_slice::<serde_json::Value>(&plain.stderr).unwrap()
    );
    assert_eq!(trace["events"][3]["outcome"], "failed");
    assert_eq!(
        trace["events"][4]["failure"]["category"],
        actual["category"]
    );
    assert_eq!(trace["events"][4]["failure"]["stage"], actual["stage"]);
    actual["trace"] = trace;
    insta::assert_snapshot!(
        "permission_store_failure_trace_stderr",
        serde_json::to_string_pretty(&actual).unwrap()
    );
}

#[cfg(feature = "config")]
#[test]
fn compact_failure_shows_one_cause_and_stops_at_the_failing_stage() {
    let directory = tempfile::tempdir().unwrap();
    let run = |mode| {
        ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .current_dir(directory.path())
            .args([
                mode,
                "--color",
                "never",
                "run",
                "--config",
                "absent.toml",
                "--",
                "app",
            ])
            .output()
            .unwrap()
    };
    let compact = run("--diagnostic-trace");
    let full = run("--diagnostic-trace=full");
    assert!(!compact.status.success());
    assert_eq!(compact.status, full.status);
    assert!(compact.stdout.is_empty() && full.stdout.is_empty());
    let compact = String::from_utf8(compact.stderr).unwrap();
    let full = String::from_utf8(full.stderr).unwrap();
    insta::assert_snapshot!("human_trace_compact_failure", compact);
    insta::assert_snapshot!("human_trace_full_failure", full);
}

#[test]
fn trace_usage_error_hides_raw_arguments() {
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args([
            "--diagnostic-trace",
            "--diagnostic-format=json",
            "private-argument",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(!text.contains("private-argument"));
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["code"], "cli_usage_error");
    assert_eq!(report["trace"]["events"][1]["outcome"], "failed");
    insta::assert_snapshot!(
        "usage_failure_trace_stderr",
        serde_json::to_string_pretty(&report).unwrap()
    );
}

#[test]
fn trace_flag_after_child_separator_is_not_a_cli_option() {
    let cli = Cli::try_parse_from([
        "cageforge-cli",
        "run",
        "--config",
        "sandbox.toml",
        "--",
        "tool",
        "--diagnostic-trace",
    ])
    .unwrap();
    assert!(cli.diagnostic_trace.is_none());
    let Command::Run(args) = cli.command else {
        panic!("expected run")
    };
    assert_eq!(
        args.command,
        [OsString::from("tool"), OsString::from("--diagnostic-trace")]
    );
}

#[test]
fn presentation_flags_stop_at_child_argv() {
    let cli = Cli::try_parse_from([
        "cageforge-cli",
        "run",
        "--config",
        "sandbox.toml",
        "--",
        "tool",
        "--diagnostic-file",
        "child.txt",
        "--color",
        "always",
    ])
    .unwrap();
    assert!(cli.diagnostic_file.is_none());
    assert_eq!(cli.color, cageforge_cli::ColorMode::Auto);
    let Command::Run(args) = cli.command else {
        panic!("expected run");
    };
    assert_eq!(
        args.command,
        [
            "tool",
            "--diagnostic-file",
            "child.txt",
            "--color",
            "always"
        ]
        .map(OsString::from)
    );
}

#[test]
fn usage_report_uses_selected_file_even_when_parsing_fails() {
    let directory = tempfile::tempdir().unwrap();
    for format in ["human", "json"] {
        let path = directory.path().join(format);
        let args = [
            "--color",
            "always",
            "--diagnostic-trace",
            "--diagnostic-format",
            format,
        ];
        let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(args)
            .arg("--diagnostic-file")
            .arg(&path)
            .arg("--unknown-option")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.contains(&0x1b));
        if format == "json" {
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(report["code"], "cli_usage_error");
            assert!(report["trace"]["events"].is_array());
        } else {
            let text = String::from_utf8(bytes).unwrap();
            assert_eq!(text.matches("[cli_usage_error]").count(), 1);
            assert!(text.contains("stages: parse arguments failed"));
            assert!(!text.contains("reported failure"));
        }
    }
}

#[test]
fn color_modes_change_only_human_presentation() {
    let run = |mode: &str, format: &str, no_color: bool| {
        let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        command.env_remove("NO_COLOR").env_remove("CLICOLOR_FORCE");
        if no_color {
            command.env("NO_COLOR", "1");
        }
        command
            .args([
                "--diagnostic-trace=full",
                "--color",
                mode,
                "--diagnostic-format",
                format,
                "--unknown-option",
            ])
            .output()
            .unwrap()
    };
    let plain = run("never", "human", false);
    assert_eq!(plain.status.code(), Some(2));
    let colored = run("always", "human", false);
    assert_eq!(colored.status, plain.status);
    assert_eq!(colored.stdout, plain.stdout);
    let text = String::from_utf8(colored.stderr).unwrap();
    assert!(text.contains("\x1b[31mcageforge-cli:\x1b[0m"));
    assert!(text.contains("\x1b[36mstarted\x1b[0m"));
    assert!(text.contains("\x1b[31mfailed\x1b[0m"));
    assert_eq!(
        anstream::adapter::strip_str(&text).to_string().as_bytes(),
        plain.stderr
    );
    assert_eq!(run("auto", "human", false).stderr, plain.stderr);
    assert_eq!(run("auto", "human", true).stderr, plain.stderr);
    assert!(!plain.stderr.contains(&0x1b));
    let json = run("always", "json", false);
    assert_eq!(json.status, plain.status);
    assert!(!json.stderr.contains(&0x1b));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&json.stderr).unwrap()["code"],
        "cli_usage_error"
    );
}

#[cfg(feature = "config")]
#[test]
fn trace_file_preserves_schema_output_and_never_overwrites() {
    let directory = tempfile::tempdir().unwrap();
    let plain = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("schema")
        .output()
        .unwrap();
    for format in ["human", "json"] {
        let path = directory.path().join(format);
        let run = || {
            ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
                .args([
                    "--diagnostic-trace=full",
                    "--color",
                    "always",
                    "--diagnostic-format",
                    format,
                    "--diagnostic-file",
                ])
                .arg(&path)
                .arg("schema")
                .output()
                .unwrap()
        };
        let output = run();
        assert_eq!(output.status, plain.status);
        assert_eq!(output.stdout, plain.stdout);
        assert!(output.stderr.is_empty());
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.contains(&0x1b));
        if format == "json" {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["kind"],
                "diagnostic_trace"
            );
        } else {
            assert!(String::from_utf8_lossy(&bytes).contains("configuration schema: completed"));
        }
        let repeated = run();
        assert_eq!(repeated.status, plain.status);
        assert_eq!(repeated.stdout, plain.stdout);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(
            String::from_utf8_lossy(&repeated.stderr).contains("could not write diagnostic file")
        );
    }
}

#[cfg(feature = "config")]
#[test]
fn human_trace_colors_success_without_changing_schema() {
    let run = |mode| {
        ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(["--color", mode, "--diagnostic-trace=full", "schema"])
            .output()
            .unwrap()
    };
    let plain = run("never");
    let colored = run("always");
    assert!(plain.status.success());
    assert_eq!(colored.status, plain.status);
    assert_eq!(colored.stdout, plain.stdout);
    assert!(String::from_utf8_lossy(&colored.stderr).contains("\x1b[32mcompleted\x1b[0m"));
    assert!(!plain.stderr.contains(&0x1b));
    let full = String::from_utf8(plain.stderr).unwrap();
    insta::assert_snapshot!("human_trace_full_success", full);
}

#[test]
fn diagnostic_file_does_not_require_tracing_and_preserves_failure_status() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("diagnostic.json");
    let run = || {
        ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .args(["--diagnostic-format=json", "--diagnostic-file"])
            .arg(&path)
            .arg("--unknown-option")
            .output()
            .unwrap()
    };
    let output = run();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let bytes = std::fs::read(&path).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["code"], "cli_usage_error");
    assert!(report.get("trace").is_none());
    let repeated = run();
    assert_eq!(repeated.status, output.status);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(String::from_utf8_lossy(&repeated.stderr).contains("could not write diagnostic file"));
}

#[cfg(feature = "config")]
#[test]
fn successful_untraced_command_does_not_create_a_diagnostic_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unused.txt");
    let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("--diagnostic-file")
        .arg(&path)
        .arg("schema")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert!(!path.exists());
    assert!(serde_json::from_slice::<serde_json::Value>(&output.stdout).is_ok());
}

#[test]
fn live_log_appends_independent_runs_and_preserves_terminal_output() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    let prefix = b"{\"existing\":true}\n";
    std::fs::write(&path, prefix).unwrap();
    let invoke = |full: bool| {
        let mut cmd = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        if full {
            cmd.arg("--diagnostic-trace=full");
        }
        cmd.args(["--diagnostic-log"])
            .arg(&path)
            .arg("schema")
            .output()
            .unwrap()
    };
    let quiet = invoke(false);
    if !cfg!(feature = "config") {
        assert_config_required(&quiet);
        let first = std::fs::read(&path).unwrap();
        assert!(first.starts_with(prefix));
        let full = invoke(true);
        assert_eq!(full.status.code(), Some(2));
        assert!(full.stdout.is_empty());
        assert!(String::from_utf8_lossy(&full.stderr).contains("[cli_config_feature_required]"));
        let both = std::fs::read(&path).unwrap();
        assert!(both.starts_with(&first));
        let run_id = |bytes: &[u8]| {
            let event: serde_json::Value =
                serde_json::from_slice(bytes.split(|&b| b == b'\n').next().unwrap()).unwrap();
            event["run_id"].as_str().unwrap().to_owned()
        };
        assert_ne!(run_id(&first[prefix.len()..]), run_id(&both[first.len()..]));
        return;
    }
    assert!(quiet.status.success());
    assert!(quiet.stderr.is_empty());
    let first = std::fs::read(&path).unwrap();
    assert!(first.starts_with(prefix));
    let full = invoke(true);
    assert!(full.status.success());
    assert_eq!(quiet.stdout, full.stdout);
    let text = String::from_utf8(full.stderr).unwrap();
    insta::assert_snapshot!("live_trace_terminal", text);
    let mut file = std::fs::File::open(path).unwrap();
    let mut preserved = vec![0; first.len()];
    file.read_exact(&mut preserved).unwrap();
    assert_eq!(preserved, first);
    file.seek(SeekFrom::Start(first.len() as u64)).unwrap();
    let mut added = String::new();
    file.read_to_string(&mut added).unwrap();
    let first_event: serde_json::Value =
        serde_json::from_slice(first[prefix.len()..].split(|&b| b == b'\n').next().unwrap())
            .unwrap();
    let mut events: Vec<serde_json::Value> = added
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(!events.is_empty());
    let second_id = events[0]["run_id"].clone();
    assert_ne!(first_event["run_id"], second_id);
    for (i, event) in events.iter_mut().enumerate() {
        assert_eq!(event["run_id"], second_id);
        assert_eq!(event["sequence"], i + 1);
        event["run_id"] = "RUN".into();
    }
    let lines = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!("live_trace_jsonl", lines);
}

#[cfg(feature = "config")]
#[test]
fn profiles_export_the_exact_document_used_by_the_resolver() {
    let profile = |args: &[&str]| {
        let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env("CAGEFORGE_CONFIG", "absent.toml")
            .arg("profile")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let list = profile(&["list"]);
    insta::assert_snapshot!("builtin_profiles", list);
    for &(name, source) in cageforge::CONFIG_TEMPLATES {
        let exported = profile(&["export", name]);
        assert_eq!(exported, source);
        let parsed = Config::from_toml(&exported)
            .unwrap()
            .resolve_default_for_platform(PlatformId::current().unwrap())
            .unwrap();
        assert_eq!(
            parsed.policy(),
            Config::from_toml(source)
                .unwrap()
                .resolve_default_for_platform(PlatformId::current().unwrap())
                .unwrap()
                .policy()
        );
        let shown = profile(&["show", name]);
        assert!(shown.contains(parsed.description().unwrap()));
        assert!(shown.contains(&exported));
        if name == "build" {
            insta::assert_snapshot!("export_build", exported);
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn inspection_ignores_project_files_and_hides_arguments_and_values() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sandbox.toml");
    std::fs::write(&path, "invalid").unwrap();
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .current_dir(temp.path())
        .env_remove("CAGEFORGE_CONFIG")
        .args([
            "explain",
            "--read",
            "assets",
            "--read-write",
            "dist",
            "--net",
            "example.org",
            "--env",
            "MODE=private-value",
            "--",
            "tool",
            "private-arg",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    for fragment in [
        "tool",
        "1 argument hidden",
        "assets",
        "dist",
        "example.org",
        "Restricted",
        "Protected",
        "Core",
    ] {
        assert!(text.contains(fragment), "{text}");
    }
    assert!(!text.contains("private-"));
    assert!(result.stderr.is_empty());
    let failing = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .arg("check")
        .arg("--config")
        .arg(path)
        .output()
        .unwrap();
    assert!(!failing.status.success());
}

#[cfg(feature = "config")]
#[test]
fn explain_adds_read_only_system_paths_and_rejects_relative_ones() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("system one");
    let second = root.path().join("system two");
    let explain = |path: &std::path::Path| {
        ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(["--color", "never", "explain", "--system-path"])
            .arg(path)
            .arg("--system-path")
            .arg(&second)
            .output()
            .unwrap()
    };
    let result = explain(&first);
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("System files  Custom"), "{text}");
    for path in [first, second.clone()] {
        assert!(text.contains(&format!("Read {path:?}")), "{text}");
    }
    assert!(!explain(std::path::Path::new("relative")).status.success());
}

#[cfg(feature = "config")]
#[test]
fn explicit_and_environment_selected_files_reject_inline_permissions() {
    for operation in ["check", "run", "explain"] {
        for pair in [
            ["--read", "."],
            ["--read-write", "out"],
            ["--net", "example.org"],
            ["--env", "TOKEN=private-value"],
            ["--system", "minimal"],
            ["--temp", "private"],
            ["--system-path", "tools"],
        ] {
            for environment in [true, false] {
                let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
                command.env_remove("CAGEFORGE_CONFIG").arg(operation);
                if environment {
                    command.env("CAGEFORGE_CONFIG", "absent.toml");
                } else {
                    command.args(["--config", "absent.toml"]);
                }
                let result = command
                    .args(pair)
                    .args(["--", "never-run"])
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(2), "{result:?}");
                let text = String::from_utf8(result.stderr).unwrap();
                assert!(text.contains("cli_usage_error"), "{text}");
                assert!(!text.contains("private-value"));
            }
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn malformed_system_paths_and_environment_inputs_return_safe_diagnostics() {
    for (pair, code) in [
        (["--system", "private-value"], "cli_usage_error"),
        (["--env", "private-value"], "cli_invalid_options"),
    ] {
        let output = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(["--diagnostic-format=json", "explain"])
            .args(pair)
            .args(["--", "tool"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let report: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(report["code"], code);
        assert!(!report.to_string().contains("private-value"));
    }
}

#[cfg(feature = "config")]
#[test]
fn inspection_cannot_approve_or_open_a_store() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("policy.toml");
    let store = temp.path().join("grants.json");
    std::fs::write(
        &path,
        r#"
        default_profile = "private"
        [profiles.private.approval]
        mode = "preflight"
        [profiles.private.command]
        program = "template"
        [profiles.private.command.stdio]
        stdin = "null"
    "#,
    )
    .unwrap();
    let mut cmd = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    cmd.arg("explain").arg("--config").arg(&path);
    let result = cmd.args(["--", "override"]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    for keyword in ["override", "Preflight", "Null"] {
        assert!(text.contains(keyword), "{text}");
    }
    assert!(!text.contains("template"));
    for operation in ["check", "explain"] {
        for flag in ["--approve", "--permission-store"] {
            let mut cmd = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
            cmd.arg(operation).arg("--config").arg(&path).arg(flag);
            if flag == "--permission-store" {
                cmd.arg(&store);
            }
            assert!(!cmd.output().unwrap().status.success());
            assert!(!store.exists());
        }
    }
}
