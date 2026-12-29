// SPDX-License-Identifier: Apache-2.0

//! Check real process output, including the help available with an invalid
//! configuration path. Snapshots include the complete target-specific text.

use std::process::Command;

use cageforge_cli::Cli;
use clap::CommandFactory;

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
            "root", "run", "check", "explain", "doctor", "profile", "manual",
        ] {
            let (command, args) = if name == "root" {
                (&cli, "")
            } else {
                (cli.find_subcommand(name).unwrap(), name)
            };
            let mut text = capture(args, long);
            check_options(command, &text, long);
            if name == "root" {
                assert!(!text.contains("--read-write") && !text.contains("--gateway-"));
            }
            if matches!(name, "run" | "check" | "explain") {
                assert!(
                    text.contains("--read-write") && text.contains("IP access is off by default")
                );
                assert_eq!(text.contains("--gateway-"), long);
                if long && name == "run" {
                    run.clone_from(&text);
                } else if long {
                    share_launch_sections(&mut text, &run);
                }
            }
            let platform = if cfg!(windows) && (long || !matches!(name, "manual" | "profile")) {
                "windows_"
            } else if cfg!(target_os = "macos") && long && name == "run" {
                "macos_"
            } else {
                ""
            };
            let form = if long { "long" } else { "short" };
            insta::assert_snapshot!(format!("{platform}{name}_{form}"), text);
        }
    }
}
