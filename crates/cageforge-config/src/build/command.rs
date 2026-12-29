// SPDX-License-Identifier: Apache-2.0

//! Converts the TOML command section into [`cageforge_command::CommandRequest`].

use super::super::error::{ConfigError, invalid_value};
use super::super::model::{
    RawCommand, RawEnvironment, RawEnvironmentBase, RawEnvironmentFilterAction, RawStdio,
    RawStdioMode, RawTimeout, RawTimeoutMode,
};
use cageforge_command::{
    CommandRequest, CommandSpec, EnvironmentFilterAction, EnvironmentSpec, StdioMode, StdioSpec,
    TimeoutPolicy,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Defaults can be applied to host-supplied argv without creating a runnable template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProfileCommand {
    Template(CommandRequest),
    Defaults {
        directory: Option<PathBuf>,
        environment: EnvironmentSpec,
    },
}

impl ProfileCommand {
    pub(crate) fn template(&self) -> Option<&CommandRequest> {
        match self {
            Self::Template(command) => Some(command),
            Self::Defaults { .. } => None,
        }
    }
}

pub(crate) fn build_command(
    raw: Option<&RawCommand>,
    profile: &str,
) -> Result<ProfileCommand, ConfigError> {
    let Some(raw) = raw else {
        return Ok(ProfileCommand::Defaults {
            directory: None,
            environment: EnvironmentSpec::default(),
        });
    };
    if raw.program.is_none()
        && (raw.working_directory.is_some() || raw.environment.is_some())
        && raw.args.is_none()
        && raw.timeout.is_none()
        && raw.stdio.is_none()
    {
        let directory = raw.working_directory.as_ref().map(PathBuf::from);
        if let Some(path) = directory.as_deref() {
            // Validate the declaration here. Its base is supplied later by the host.
            cageforge_path::resolve_lexical_path(Path::new(""), path).map_err(|error| {
                use cageforge_command::CommandError;
                use cageforge_path::PathResolutionError;
                ConfigError::Command {
                    profile: profile.to_owned(),
                    source: match error {
                        PathResolutionError::Empty => CommandError::EmptyWorkingDirectory,
                        PathResolutionError::ContainsNul => {
                            CommandError::WorkingDirectoryContainsNul
                        }
                        PathResolutionError::ParentTraversal => {
                            CommandError::WorkingDirectoryParentTraversal {
                                path: path.to_owned(),
                            }
                        }
                    },
                    context: None,
                }
            })?;
        }
        let environment = raw
            .environment
            .as_ref()
            .map(|e| build_environment(e, profile))
            .transpose()?
            .unwrap_or_default();
        return Ok(ProfileCommand::Defaults {
            directory,
            environment,
        });
    }
    let program = raw
        .program
        .as_deref()
        .ok_or_else(|| ConfigError::MissingCommandProgram {
            profile: profile.to_owned(),
            context: None,
        })?;
    let mut command = CommandSpec::new(program).map_err(|source| ConfigError::Command {
        profile: profile.to_owned(),
        source,
        context: None,
    })?;
    if let Some(args) = &raw.args {
        command = command
            .with_args(args.iter().map(OsString::from))
            .map_err(|source| ConfigError::Command {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    let mut request = CommandRequest::new(command);
    if let Some(working_directory) = &raw.working_directory {
        request = request
            .with_working_directory(PathBuf::from(working_directory))
            .map_err(|source| ConfigError::Command {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    if let Some(environment) = &raw.environment {
        request = request.with_environment(build_environment(environment, profile)?);
    }
    if let Some(stdio) = &raw.stdio {
        request = request.with_stdio(build_stdio(stdio));
    }
    if let Some(timeout) = &raw.timeout {
        request = request.with_timeout_policy(build_timeout(timeout, profile)?);
    }
    Ok(ProfileCommand::Template(request))
}

pub(crate) fn build_environment(
    raw: &RawEnvironment,
    profile: &str,
) -> Result<EnvironmentSpec, ConfigError> {
    let mut environment = match raw.inherit.unwrap_or(RawEnvironmentBase::Core) {
        RawEnvironmentBase::All => EnvironmentSpec::inherit_all(),
        RawEnvironmentBase::Core => EnvironmentSpec::inherit_core(),
        RawEnvironmentBase::None => EnvironmentSpec::empty(),
    };
    for (pattern, action) in &raw.filters {
        let action = match action {
            RawEnvironmentFilterAction::Include => EnvironmentFilterAction::Include,
            RawEnvironmentFilterAction::Exclude => EnvironmentFilterAction::Exclude,
        };
        environment =
            environment
                .with_filter(pattern, action)
                .map_err(|source| ConfigError::Command {
                    profile: profile.to_owned(),
                    source,
                    context: None,
                })?;
    }
    for (name, value) in &raw.set {
        environment = environment
            .with_var(name, value)
            .map_err(|source| ConfigError::Command {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    for name in &raw.remove {
        environment = environment
            .without_var(name)
            .map_err(|source| ConfigError::Command {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    Ok(environment)
}

fn build_stdio(raw: &RawStdio) -> StdioSpec {
    let mut stdio = StdioSpec::default();
    if let Some(mode) = &raw.stdin {
        stdio = stdio.with_stdin(stdio_mode(*mode));
    }
    if let Some(mode) = &raw.stdout {
        stdio = stdio.with_stdout(stdio_mode(*mode));
    }
    if let Some(mode) = &raw.stderr {
        stdio = stdio.with_stderr(stdio_mode(*mode));
    }
    stdio
}

fn stdio_mode(value: RawStdioMode) -> StdioMode {
    match value {
        RawStdioMode::Inherit => StdioMode::Inherit,
        RawStdioMode::Null => StdioMode::Null,
        RawStdioMode::Pipe => StdioMode::Pipe,
    }
}

fn build_timeout(raw: &RawTimeout, profile: &str) -> Result<TimeoutPolicy, ConfigError> {
    let mode = raw
        .mode
        .ok_or_else(|| invalid_value(profile, "command.timeout.mode", "value is required"))?;
    match mode {
        RawTimeoutMode::BackendDefault => {
            reject_timeout_milliseconds(raw, profile)?;
            Ok(TimeoutPolicy::BackendDefault)
        }
        RawTimeoutMode::Disabled => {
            reject_timeout_milliseconds(raw, profile)?;
            Ok(TimeoutPolicy::Disabled)
        }
        RawTimeoutMode::Limit => match raw.milliseconds {
            None => Err(invalid_value(
                profile,
                "command.timeout.milliseconds",
                "value is required for limit",
            )),
            Some(0) => Err(invalid_value(
                profile,
                "command.timeout.milliseconds",
                "must be greater than zero",
            )),
            Some(ms) => Ok(TimeoutPolicy::Limit(Duration::from_millis(ms))),
        },
    }
}

fn reject_timeout_milliseconds(raw: &RawTimeout, profile: &str) -> Result<(), ConfigError> {
    if raw.milliseconds.is_some() {
        Err(invalid_value(
            profile,
            "command.timeout.milliseconds",
            "only valid with mode = \"limit\"",
        ))
    } else {
        Ok(())
    }
}
