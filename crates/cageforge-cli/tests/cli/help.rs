// SPDX-License-Identifier: Apache-2.0

//! Check real process output, including the help available with an invalid
//! configuration path. Snapshots include the complete target-specific text.

use std::process::Command;

use cageforge_cli::{Cli, ColorMode, DiagnosticFormat, TraceDetail};
use clap::{CommandFactory, Parser};

fn capture(command: &str, long: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .env("CAGEFORGE_CONFIG", "never-show-this-file.toml")
        .env_remove("CAGEFORGE_ACL_WARNING")
        .args(command.split_ascii_whitespace())
        .arg(if long { "--help" } else { "-h" })
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("never-show-this-file") && !text.contains('\x1b'));
    assert!(!text.contains(cageforge::TraceBackend::current().unwrap().coverage_hint()));
    text.replace("cageforge-cli.exe", "cageforge-cli")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

fn check_options(command: &clap::Command, text: &str, long: bool) {
    // Only declarations count. Examples and descriptions may repeat flags.
    let mut printed = text
        .lines()
        .filter_map(|line| {
            let name = line
                .strip_prefix("      --")
                .or_else(|| line.strip_prefix("  -h, --"))
                .or_else(|| line.strip_prefix("  -V, --"))?;
            name.split([' ', '[', '=']).next()
        })
        .collect::<Vec<_>>();
    let mut expected = Vec::new();
    for arg in command.get_arguments() {
        let Some(name) = arg.get_long() else {
            continue;
        };
        if arg.is_hide_set()
            || (long && arg.is_hide_long_help_set())
            || (!long && arg.is_hide_short_help_set())
        {
            continue;
        }
        expected.push(name);
        if arg.get_action().takes_values() && !arg.is_hide_default_value_set() {
            for value in arg.get_default_values() {
                let marker = format!("[default: {}]", value.to_string_lossy());
                assert!(text.contains(&marker), "--{name} missing {marker}");
            }
        }
    }
    printed.sort_unstable();
    expected.sort_unstable();
    assert_eq!(
        printed,
        expected,
        "wrong option list in {}",
        command.get_name()
    );
}

fn share_launch_sections(text: &mut String, run: &str) {
    // Compare the full common sections byte for byte with the run snapshot.
    // Keep command-specific approval and helper options in their own pages.
    for (start, end) in [
        ("Arguments:", "Approval:"),
        ("Local IPC:", "Native helpers:"),
    ] {
        let shared = &run[run.find(start).unwrap()..run.find(end).unwrap()];
        assert_eq!(
            text.matches(shared).count(),
            1,
            "{start} differs from run --help"
        );
        *text = text.replacen(
            shared,
            &format!("{start} [same section group as run --help]\n\n"),
            1,
        );
    }
}

#[test]
fn help_output_is_snapshotted() {
    let mut cli = Cli::command();
    cli.build();
    for long in [false, true] {
        let mut run = String::new();
        for name in [
            "root",
            "run",
            "check",
            "explain",
            "doctor",
            "schema",
            "manual",
            "manual examples",
        ] {
            let (command, args) = if name == "root" {
                (&cli, "")
            } else {
                (
                    name.split_ascii_whitespace()
                        .fold(&cli, |parent, sub| parent.find_subcommand(sub).unwrap()),
                    name,
                )
            };
            let mut text = capture(args, long);
            check_options(command, &text, long);
            assert_eq!(
                text.contains("Diagnostics:"),
                name == "root" && long,
                "{name}"
            );
            if name == "root" {
                assert!(!text.contains("--read-write") && !text.contains("--gateway-"));
                assert!(text.contains("manual for the full offline guide"));
                assert!(text.contains("manual examples"));
                assert!(text.contains("run --help"));
            }
            if matches!(name, "run" | "check" | "explain") {
                assert!(
                    text.contains("--read-write") && text.contains("IP access is off by default")
                );
                assert_eq!(text.contains("--gateway-"), long);
                #[cfg(target_os = "linux")]
                assert_eq!(text.contains("--gui"), long);
                #[cfg(not(target_os = "linux"))]
                assert!(!text.contains("--gui"));
                if long && name == "run" {
                    run.clone_from(&text);
                } else if long {
                    share_launch_sections(&mut text, &run);
                }
            }
            let platform = if cfg!(windows) && name != "schema" {
                "windows_"
            } else {
                ""
            };
            #[cfg(target_os = "linux")]
            let platform = if long && name == "run" {
                "linux_"
            } else {
                platform
            };
            let name = name.replace(' ', "_");
            let form = if long { "long" } else { "short" };
            insta::assert_snapshot!(format!("{platform}{name}_{form}"), text);
        }
    }
}

#[test]
fn nested_help_omits_only_the_roots_diagnostics() {
    fn visit(command: &clap::Command, path: &str) {
        for child in command
            .get_subcommands()
            .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        {
            let path = format!("{path} {}", child.get_name());
            for long in [false, true] {
                let text = capture(path.trim(), long);
                check_options(child, &text, long);
                assert!(
                    !text.contains("Diagnostics:") && !text.contains("--diagnostic-"),
                    "{path}"
                );
                assert!(
                    !text.contains("Try:") && !text.contains("profile list"),
                    "{path}"
                );
            }
            let help = Cli::try_parse_from(
                ["cageforge-cli", "help"]
                    .into_iter()
                    .chain(path.split_whitespace()),
            )
            .unwrap_err();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp, "{path}");
            let help = help.to_string();
            assert!(
                !help.contains("Diagnostics:") && !help.contains("--diagnostic-"),
                "{path}"
            );
            if path.starts_with(" helpers ") {
                assert!(
                    help.contains("--directory") && help.contains("--trusted-manifest"),
                    "{path}"
                );
            }
            visit(child, &path);
        }
    }
    let mut root = Cli::command();
    root.build();
    let mut flags = vec![
        "diagnostic-format",
        "diagnostic-trace",
        "diagnostic-file",
        "diagnostic-log",
        "color",
    ];
    #[cfg(target_os = "windows")]
    flags.push("acl-warning");
    let mut actual: Vec<_> = root
        .get_arguments()
        .filter(|arg| arg.is_global_set())
        .filter_map(|arg| arg.get_long())
        .collect();
    flags.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, flags);
    let help = capture("", true);
    assert_eq!(help.matches("Diagnostics:").count(), 1);
    for name in flags {
        assert_eq!(help.matches(&format!("--{name}")).count(), 1);
    }
    visit(&root, "");
}

#[test]
fn global_options_still_parse_before_and_after_nested_commands() {
    let flags = [
        "--color=never",
        "--diagnostic-format=json",
        "--diagnostic-trace=full",
        "--diagnostic-file",
        "report.json",
        "--diagnostic-log",
        "events.jsonl",
        #[cfg(target_os = "windows")]
        "--acl-warning=never",
    ];
    for position in 0..=2 {
        let mut args = vec!["manual", "examples", "read-only"];
        args.splice(position..position, flags);
        let cli = Cli::try_parse_from(std::iter::once("cageforge-cli").chain(args)).unwrap();
        assert_eq!(cli.color, ColorMode::Never);
        assert_eq!(cli.diagnostic_format, DiagnosticFormat::Json);
        assert_eq!(cli.diagnostic_trace, Some(TraceDetail::Full));
        assert_eq!(
            cli.diagnostic_file.unwrap(),
            std::path::Path::new("report.json")
        );
        assert_eq!(
            cli.diagnostic_log.unwrap(),
            std::path::Path::new("events.jsonl")
        );
        #[cfg(target_os = "windows")]
        assert_eq!(cli.acl_warning, cageforge_cli::AclWarning::Never);
    }
}

#[test]
fn private_display_is_a_linux_launch_option_and_never_consumes_child_arguments() {
    use cageforge_cli::Command::{Check, Explain, Run};
    use clap::error::ErrorKind;
    use std::ffi::OsString;
    for action in ["run", "check", "explain"] {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["cageforge-cli", action]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        let (Run(plain) | Check(plain) | Explain(plain)) =
            parse(&["--", "program", "--gui", "foreign"])
                .unwrap()
                .command
        else {
            unreachable!()
        };
        assert_eq!(
            plain.command,
            ["program", "--gui", "foreign"].map(OsString::from)
        );
        #[cfg(target_os = "linux")]
        {
            assert_eq!(plain.policy.display.gui, None);
            for mode in ["disabled", "auto", "wayland", "x11"] {
                let (Run(args) | Check(args) | Explain(args)) =
                    parse(&["--gui", mode, "--", "program"]).unwrap().command
                else {
                    unreachable!()
                };
                assert_eq!(args.policy.display.gui.as_deref(), Some(mode));
                assert_eq!(
                    parse(&["--config", "test.toml", "--gui", mode, "--", "program"])
                        .unwrap_err()
                        .kind(),
                    ErrorKind::ArgumentConflict
                );
            }
            assert_eq!(
                parse(&["--gui", "host", "--", "program"])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidValue
            );
            assert_eq!(
                parse(&["--gui", "auto", "--gui", "x11", "--", "program"])
                    .unwrap_err()
                    .kind(),
                ErrorKind::ArgumentConflict
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            parse(&["--gui", "auto", "--", "program"])
                .unwrap_err()
                .kind(),
            ErrorKind::UnknownArgument
        );
    }
    assert_eq!(
        Cli::try_parse_from(["cli", "doctor", "--gui", "auto"])
            .unwrap_err()
            .kind(),
        ErrorKind::UnknownArgument
    );
}
