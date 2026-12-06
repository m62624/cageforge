// SPDX-License-Identifier: Apache-2.0

//! Thin command-line adapter for the public Cageforge facade.
//!
//! [`run`] loads an explicit TOML profile, accepts one explicit argv command,
//! and sends it through the matching OS-native Cageforge backend. The crate
//! owns CLI parsing and presentation only; policy, composition, and native
//! enforcement remain in the existing Cageforge crates.

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod cli;
mod error;
mod execution;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;

use cageforge::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};

#[cfg(target_os = "windows")]
pub use cli::SetupCommand;
pub use cli::{
    Cli, Command, DiagnosticFormat, PermissionsCommand, PermissionsListArgs,
    PermissionsRevokeAllArgs, PermissionsRevokeArgs, RunArgs,
};
pub use error::CliError;
pub use execution::execute;

/// Parses the process arguments, executes the selected command, and renders
/// a concise diagnostic on failure.
pub fn run() -> ExitCode {
    #[cfg(target_os = "macos")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == cageforge::MACOS_HELPER_ARGUMENT)
    {
        return cageforge::run_macos_helper();
    }
    #[cfg(target_os = "linux")]
    {
        let mut arguments = std::env::args_os();
        arguments.next();
        if arguments
            .next()
            .is_some_and(|argument| argument == "--apply-hardening")
        {
            return cageforge::run_hardening_helper(std::env::args_os().skip(1));
        }
    }
    let arguments: Vec<_> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&arguments) {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() && requested_json(&arguments) {
                write_json(&DiagnosticReport::new(
                    DiagnosticCategory::Configuration,
                    "cli_usage_error",
                    DiagnosticStage::ConfigLoad,
                    "Invalid command-line arguments. Consult the command help for accepted arguments.",
                ));
                return ExitCode::from(2);
            }
            let _ = error.print();
            return ExitCode::from(error.exit_code() as u8);
        }
    };
    let format = cli.diagnostic_format;
    match execute(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            match format {
                DiagnosticFormat::Human => {
                    let _ = writeln!(io::stderr().lock(), "cageforge-cli: {}", error.render());
                }
                DiagnosticFormat::Json => write_json(&error.diagnostic_report()),
            }
            ExitCode::from(error.exit_code())
        }
    }
}

// Only the CLI side of the explicit argv separator may select the format.
fn requested_json(arguments: &[std::ffi::OsString]) -> bool {
    let mut json = false;
    let mut arguments = arguments.iter().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--" {
            break;
        }
        if argument == "--diagnostic-format=json" {
            json = true;
        } else if argument == "--diagnostic-format=human" {
            json = false;
        } else if argument == "--diagnostic-format" {
            match arguments.next().and_then(|value| value.to_str()) {
                Some("human") => json = false,
                Some("json") => json = true,
                _ => break,
            }
        }
    }
    json
}

fn write_json(report: &DiagnosticReport) {
    if let Ok(json) = report.to_json() {
        let _ = writeln!(io::stderr().lock(), "{json}");
    }
}
