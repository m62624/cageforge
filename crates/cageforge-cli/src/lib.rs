// SPDX-License-Identifier: Apache-2.0

//! Thin command-line adapter for the public Cageforge facade.
//!
//! [`run`] uses command-line settings or a trusted TOML file.
//! The CLI handles arguments and reporting.
//! The Rust facade binds host paths, policy and approval to the command.

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod cli;
mod error;
mod execution;
mod helper_advice;
mod helpers;
#[cfg(feature = "config")]
mod inline;
#[cfg(feature = "config")]
mod inspection;
#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod installation;
#[cfg(target_os = "windows")]
mod maintenance;
mod manual;
mod presentation;
#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod streams;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};

use cageforge::{TraceOperation, TraceOutcome};

#[cfg(target_os = "linux")]
pub use cli::DisplayArgs;
#[cfg(target_os = "windows")]
pub use cli::{AclWarning, MaintenanceArgs, SetupCommand};
pub use cli::{
    ApprovalArgs, Cli, ColorMode, Command, CommandArgs, DiagnosticFormat, FileArgs, GatewayArgs,
    HelperArgs, IpcArgs, ManualFormat, ManualTopic, NetworkArgs, OwnerEnvironmentArgs,
    OwnerFileArgs, OwnerIpcArgs, OwnerNetworkArgs, PermissionsCommand, PermissionsListArgs,
    PermissionsRevokeAllArgs, PermissionsRevokeArgs, PolicyArgs, RunArgs, TraceDetail,
};
pub use error::CliError;
pub use execution::{execute, execute_with_trace};
pub use helpers::HelpersCommand;

use presentation::{Presentation, PresentationOptions};

// Cargo derives the default binary name from this package. Never trust argv[0] for examples.
const CLI_NAME: &str = env!("CARGO_PKG_NAME");

/// Parses the process arguments, executes the selected command, and renders
/// a concise diagnostic on failure. This embedding API retains its historical
/// eight-bit `ExitCode` return value.
pub fn run() -> ExitCode {
    ExitCode::from(run_outcome() as u8)
}

/// Binary entry point. Preserves the full native exit code on Windows rather
/// than narrowing a completed workload's status to eight bits.
///
/// May terminate the process directly after execution and rendering have
/// finished when the native status cannot be represented by `ExitCode`.
pub fn run_process() -> ExitCode {
    #[cfg(all(
        feature = "config",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    if let Some(code) = installation::from_installer() {
        return finish_process(code);
    }
    finish_process(run_outcome())
}

fn finish_process(code: i32) -> ExitCode {
    match u8::try_from(code) {
        Ok(code) => ExitCode::from(code),
        Err(_) => std::process::exit(code),
    }
}

fn run_outcome() -> i32 {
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
                return error.exit_code();
            }
            if error.use_stderr() {
                let mut presentation = Presentation::new(requested);
                let mut report = error::usage_report(&error, &arguments);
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
                presentation.report(report, human, false);
                return error.exit_code();
            }
            let _ = error.print();
            return error.exit_code();
        }
    };
    let mut presentation = Presentation::for_cli(&cli);
    let mut recorder = presentation.recorder().map(|mut recorder| {
        recorder.record(TraceOperation::ParseArguments, TraceOutcome::Started);
        recorder.record(TraceOperation::ParseArguments, TraceOutcome::Completed);
        recorder
    });
    let action = helper_advice::Action::for_command(&cli.command);
    match execution::execute_inner(cli, recorder.as_mut(), &mut presentation) {
        Ok(code) => {
            if let Some(recorder) = recorder
                && presentation.trace_enabled()
            {
                presentation.trace(&recorder.finish());
            }
            code
        }
        Err(error) => {
            let mut report = error.diagnostic_report();
            if let Some(mut recorder) = recorder {
                recorder.record_failure(&report);
                if presentation.trace_enabled() {
                    report = report.with_trace(recorder.finish());
                }
            }
            let action_hint = action.advise(
                &error,
                &mut report,
                helper_advice::preparation_command().as_deref(),
            );
            let human =
                (!action_hint && report.trace.is_none() && presentation.is_human()).then(|| {
                    match error {
                        CliError::MissingCommand
                        | CliError::ProfileRequiresConfig
                        | CliError::UnknownManualExample
                        | CliError::ManualExampleFormat
                        | CliError::InvalidOptions
                        | CliError::PermissionStoreConfirmationRequired => {
                            cli::usage_text(&report, &arguments)
                        }
                        _ => error.render(&report),
                    }
                });
            presentation.report(report, human, action_hint);
            i32::from(error.exit_code())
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
