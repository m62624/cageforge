// SPDX-License-Identifier: Apache-2.0

//! Thin command-line adapter for the public Cageforge facade.
//!
//! [`run`] selects a built-in or explicit TOML profile and dispatches the
//! command to the native backend. The CLI handles arguments and reporting.
//! The Rust facade binds host paths, policy and approval to the command.

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod cli;
mod error;
mod execution;
#[cfg(feature = "config")]
mod inspection;
mod manual;
mod presentation;
#[cfg(feature = "config")]
mod saved;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};

use cageforge::{TraceOperation, TraceOutcome};

#[cfg(target_os = "windows")]
pub use cli::SetupCommand;
pub use cli::{
    Cli, ColorMode, Command, DiagnosticFormat, ManualFormat, PermissionsCommand,
    PermissionsListArgs, PermissionsRevokeAllArgs, PermissionsRevokeArgs, ProfileCommand, RunArgs,
    TraceDetail,
};
pub use error::CliError;
#[cfg(feature = "config")]
pub use error::SavedConfigError;
pub use execution::{execute, execute_with_trace};

use presentation::{Presentation, PresentationOptions};

// Cargo derives the default binary name from this package. Never trust argv[0] for examples.
const CLI_NAME: &str = env!("CARGO_PKG_NAME");

enum CliRunOutcome {
    Status(i32),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    NativeHelper(ExitCode),
}

/// Parses the process arguments, executes the selected command, and renders
/// a concise diagnostic on failure. This embedding API retains its historical
/// eight-bit `ExitCode` return value.
pub fn run() -> ExitCode {
    match run_outcome() {
        CliRunOutcome::Status(code) => ExitCode::from(code as u8),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        CliRunOutcome::NativeHelper(code) => code,
    }
}

/// Binary entry point. Preserves the full native exit code on Windows rather
/// than narrowing a completed workload's status to eight bits.
///
/// May terminate the process directly after execution and rendering have
/// finished when the native status cannot be represented by `ExitCode`.
pub fn run_process() -> ExitCode {
    match run_outcome() {
        CliRunOutcome::Status(code) => finish_process(code),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        CliRunOutcome::NativeHelper(code) => code,
    }
}

fn finish_process(code: i32) -> ExitCode {
    match u8::try_from(code) {
        Ok(code) => ExitCode::from(code),
        Err(_) => std::process::exit(code),
    }
}

fn run_outcome() -> CliRunOutcome {
    #[cfg(target_os = "macos")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == cageforge::MACOS_HELPER_ARGUMENT)
    {
        return CliRunOutcome::NativeHelper(cageforge::run_macos_helper());
    }
    #[cfg(target_os = "linux")]
    {
        let mut arguments = std::env::args_os();
        arguments.next();
        if arguments
            .next()
            .is_some_and(|argument| argument == "--apply-hardening")
        {
            return CliRunOutcome::NativeHelper(cageforge::run_hardening_helper(
                std::env::args_os().skip(1),
            ));
        }
    }
    let arguments: Vec<_> = std::env::args_os().collect();
    let requested = PresentationOptions::requested(&arguments);
    let help_color = if requested.format == DiagnosticFormat::Json {
        clap::ColorChoice::Never
    } else {
        match requested.color {
            ColorMode::Auto
                if io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() =>
            {
                clap::ColorChoice::Auto
            }
            ColorMode::Auto => clap::ColorChoice::Never,
            ColorMode::Always => clap::ColorChoice::Always,
            ColorMode::Never => clap::ColorChoice::Never,
        }
    };
    let parsed = Cli::command()
        .color(help_color)
        .try_get_matches_from(&arguments)
        .and_then(|matches| Cli::from_arg_matches(&matches));
    let cli = match parsed {
        Ok(cli) => cli,
        Err(error) => {
            if arguments.len() == 1 {
                // With no input clap has only static help to display.
                let _ = error.print();
                return CliRunOutcome::Status(error.exit_code());
            }
            if error.use_stderr() {
                let mut presentation = Presentation::new(requested);
                let mut report = error::usage_report(error.kind());
                if let Some(mut recorder) = presentation.recorder() {
                    recorder.record(TraceOperation::ParseArguments, TraceOutcome::Started);
                    recorder.record(TraceOperation::ParseArguments, TraceOutcome::Failed);
                    recorder.record_failure(&report);
                    if presentation.trace_enabled() {
                        report = report.with_trace(recorder.finish());
                    }
                }
                let human = (report.trace.is_none() && presentation.is_human())
                    .then(|| cli::usage_text(&report, &arguments));
                presentation.report(report, human);
                return CliRunOutcome::Status(error.exit_code());
            }
            let _ = error.print();
            return CliRunOutcome::Status(error.exit_code());
        }
    };
    let mut presentation = Presentation::for_cli(&cli);
    let mut recorder = presentation.recorder().map(|mut recorder| {
        recorder.record(TraceOperation::ParseArguments, TraceOutcome::Started);
        recorder.record(TraceOperation::ParseArguments, TraceOutcome::Completed);
        recorder
    });
    match execution::execute_inner(cli, recorder.as_mut(), &mut presentation) {
        Ok(code) => {
            if let Some(recorder) = recorder
                && presentation.trace_enabled()
            {
                presentation.trace(&recorder.finish());
            }
            CliRunOutcome::Status(code)
        }
        Err(error) => {
            let mut report = error.diagnostic_report();
            if let Some(mut recorder) = recorder {
                recorder.record_failure(&report);
                if presentation.trace_enabled() {
                    report = report.with_trace(recorder.finish());
                }
            }
            let human = (report.trace.is_none() && presentation.is_human()).then(|| match error {
                CliError::MissingCommand
                | CliError::InvalidOptions
                | CliError::PermissionStoreConfirmationRequired => {
                    cli::usage_text(&report, &arguments)
                }
                _ => error.render(),
            });
            presentation.report(report, human);
            CliRunOutcome::Status(i32::from(error.exit_code()))
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::finish_process;

    #[test]
    fn binary_exit_preserves_windows_status_beyond_eight_bits() {
        const CHILD_MARKER: &str = "CAGEFORGE_TEST_WIDE_EXIT_CHILD";
        const STATUS: i32 = 0x8000_0201u32 as i32;
        if std::env::var_os(CHILD_MARKER).is_some() {
            // The test harness child verifies the actual OS exit boundary,
            // without invoking a sandbox or adding a production test hook.
            let _ = finish_process(STATUS);
            panic!("wide status should terminate the test child");
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::binary_exit_preserves_windows_status_beyond_eight_bits",
            ])
            .env(CHILD_MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(STATUS));
    }
}
