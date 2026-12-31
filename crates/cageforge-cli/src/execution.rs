// SPDX-License-Identifier: Apache-2.0

//! Translation from CLI values to the existing Cageforge execution API.

#[cfg(feature = "config")]
mod launch;
#[cfg(feature = "config")]
mod permissions;
#[cfg(target_os = "windows")]
mod setup;
#[cfg(target_os = "windows")]
mod uninstall;

use crate::cli::{Cli, Command};
use crate::error::CliError;
use crate::presentation::Presentation;
use cageforge::{DiagnosticTraceRecorder, TraceOperation, TraceOutcome};
#[cfg(feature = "config")]
use launch::Action;

/// Executes a parsed CLI request and returns the historical eight-bit
/// embedding result. The executable preserves wider native status values.
///
/// Invocations share the host process's standard streams. Finish an interactive
/// approval before letting another invocation read stdin. For independent
/// concurrent input and output, use [cageforge::Sandbox] and per-child pipes.
pub fn execute(cli: Cli) -> Result<u8, CliError> {
    let mut presentation = Presentation::for_cli(&cli);
    execute_inner(cli, None, &mut presentation).map(|code| code as u8)
}

/// Executes a parsed request with a caller-owned lifecycle recorder and the
/// same historical eight-bit embedding result as [`execute`]. The recorder
/// is per invocation. Standard streams are shared as described in [`execute`].
pub fn execute_with_trace(
    cli: Cli,
    recorder: &mut DiagnosticTraceRecorder,
) -> Result<u8, CliError> {
    let mut presentation = Presentation::for_cli(&cli);
    execute_inner(cli, Some(recorder), &mut presentation).map(|code| code as u8)
}

pub(crate) fn execute_inner(
    cli: Cli,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    let operation = match &cli.command {
        Command::Run(_) => Some(TraceOperation::RunCommand),
        Command::Schema => Some(TraceOperation::Schema),
        Command::Permissions(_) => Some(TraceOperation::PermissionStore),
        #[cfg(target_os = "windows")]
        Command::Setup(_) => Some(TraceOperation::Setup),
        Command::Helpers { .. }
        | Command::Manual { .. }
        | Command::Check(_)
        | Command::Explain(_)
        | Command::Doctor(_) => None,
    };
    if let (Some(recorder), Some(operation)) = (trace.as_deref_mut(), &operation) {
        recorder.record(operation.clone(), TraceOutcome::Started);
    }
    let result = match cli.command {
        #[cfg(feature = "config")]
        Command::Run(args) => {
            launch::execute(args, Action::Run, trace.as_deref_mut(), presentation)
        }
        #[cfg(feature = "config")]
        Command::Explain(args) => {
            launch::execute(args, Action::Explain, trace.as_deref_mut(), presentation)
        }
        #[cfg(feature = "config")]
        Command::Check(args) => {
            launch::execute(args, Action::Check, trace.as_deref_mut(), presentation)
        }
        #[cfg(feature = "config")]
        Command::Doctor(args) => {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            crate::installation::diagnose(presentation)?;
            crate::inspection::doctor(presentation, &args)
        }
        #[cfg(not(feature = "config"))]
        Command::Run(_)
        | Command::Check(_)
        | Command::Explain(_)
        | Command::Doctor(_)
        | Command::Permissions(_) => Err(CliError::ConfigFeatureRequired),
        Command::Helpers {
            command,
            directory,
            trusted_manifest,
        } => crate::helpers::execute(
            command.unwrap_or_default(),
            directory,
            trusted_manifest,
            presentation,
        ),
        Command::Schema => execute_schema(),
        Command::Manual { topic, format } => {
            if format == crate::ManualFormat::Man
                && matches!(topic, Some(crate::ManualTopic::Examples { name: Some(_) }))
            {
                return Err(CliError::ManualExampleFormat);
            }
            crate::manual::write(std::io::stdout().lock(), format, topic)?;
            Ok(0)
        }
        #[cfg(feature = "config")]
        Command::Permissions(command) => permissions::execute(command, presentation),
        #[cfg(target_os = "windows")]
        Command::Setup(operation) => setup::execute(operation, presentation),
    };
    if let (Some(recorder), Some(operation)) = (trace, operation) {
        recorder.record(
            operation,
            if result.is_ok() {
                TraceOutcome::Completed
            } else {
                TraceOutcome::Failed
            },
        );
    }
    result
}

#[cfg(feature = "config")]
fn execute_schema() -> Result<i32, CliError> {
    println!("{}", cageforge::config_schema_json()?);
    Ok(0)
}

#[cfg(not(feature = "config"))]
fn execute_schema() -> Result<i32, CliError> {
    Err(CliError::ConfigFeatureRequired)
}
