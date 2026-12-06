// SPDX-License-Identifier: Apache-2.0

//! Typed construction errors shared by [`crate::CommandSpec`],
//! [`crate::EnvironmentSpec`], and [`crate::CommandRequest`].

use std::path::PathBuf;

use crate::EnvironmentBase;
use thiserror::Error;

/// Errors raised while constructing a portable command request.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CommandError {
    /// The command program was empty.
    #[error("command program must not be empty")]
    EmptyProgram,
    /// The command program contained a NUL character.
    #[error("command program must not contain a NUL character")]
    ProgramContainsNul,
    /// A command argument contained a NUL character.
    #[error("command argument must not contain a NUL character")]
    ArgumentContainsNul,
    /// The working-directory path was empty.
    #[error("working directory must not be empty")]
    EmptyWorkingDirectory,
    /// The working-directory path contained a NUL character.
    #[error("working directory must not contain a NUL character")]
    WorkingDirectoryContainsNul,
    /// The working-directory path contained a parent traversal component.
    #[error(
        "working directory must not contain parent traversal: {}",
        path.display()
    )]
    WorkingDirectoryParentTraversal {
        /// The working-directory path that attempted parent traversal.
        path: PathBuf,
    },
    /// An environment variable name was empty.
    #[error("environment variable name must not be empty")]
    EmptyEnvironmentName,
    /// An environment variable name contained `=`.
    #[error("environment variable name must not contain '='")]
    EnvironmentNameContainsEquals,
    /// An environment variable name contained a NUL character.
    #[error("environment variable name must not contain a NUL character")]
    EnvironmentNameContainsNul,
    /// An environment variable value contained a NUL character.
    #[error("environment variable value must not contain a NUL character")]
    EnvironmentValueContainsNul,
    /// An environment-variable filter pattern was empty.
    #[error("environment variable pattern must not be empty")]
    EmptyEnvironmentPattern,
    /// An environment-variable filter pattern contained a NUL character.
    #[error("environment variable pattern must not contain a NUL character")]
    EnvironmentPatternContainsNul,
    /// An environment-variable filter pattern contained `=`.
    #[error("environment variable pattern must not contain '='")]
    EnvironmentPatternContainsEquals,
    /// The supplied environment snapshot is broader than this specification's base.
    #[error("environment input base {supplied:?} is broader than required base {required:?}")]
    EnvironmentBaseTooPermissive {
        /// The base requested by this specification.
        required: EnvironmentBase,
        /// The base represented by the supplied variables.
        supplied: EnvironmentBase,
    },
}

/// Stable presentation metadata for a typed command error.
/// The original typed error remains the failure contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandDiagnosticMetadata {
    /// Stable detailed code.
    pub code: &'static str,
    /// Known operation or validation step.
    pub operation: &'static str,
    /// Safe English explanation, without arbitrary input values.
    pub summary: &'static str,
    /// Logical command field, not its arbitrary value.
    pub field: Option<&'static str>,
}

impl CommandError {
    /// Classifies the error without copying arbitrary input values.
    pub fn diagnostic_metadata(&self) -> CommandDiagnosticMetadata {
        match self {
            Self::EmptyProgram => CommandDiagnosticMetadata {
                code: "command_empty_program",
                operation: "validate_command",
                summary: "The command program must not be empty.",
                field: Some("command.program"),
            },
            Self::ProgramContainsNul => CommandDiagnosticMetadata {
                code: "command_program_contains_nul",
                operation: "validate_command",
                summary: "The command program contains an invalid NUL character.",
                field: Some("command.program"),
            },
            Self::ArgumentContainsNul => CommandDiagnosticMetadata {
                code: "command_argument_contains_nul",
                operation: "validate_command",
                summary: "A command argument contains an invalid NUL character.",
                field: Some("command.args"),
            },
            Self::EmptyWorkingDirectory => CommandDiagnosticMetadata {
                code: "command_empty_working_directory",
                operation: "validate_working_directory",
                summary: "The working directory must not be empty.",
                field: Some("command.working_directory"),
            },
            Self::WorkingDirectoryContainsNul => CommandDiagnosticMetadata {
                code: "command_working_directory_contains_nul",
                operation: "validate_working_directory",
                summary: "The working directory contains an invalid NUL character.",
                field: Some("command.working_directory"),
            },
            Self::WorkingDirectoryParentTraversal { .. } => CommandDiagnosticMetadata {
                code: "command_working_directory_parent_traversal",
                operation: "validate_working_directory",
                summary: "The working directory contains a parent traversal component.",
                field: Some("command.working_directory"),
            },
            Self::EmptyEnvironmentName => CommandDiagnosticMetadata {
                code: "command_empty_environment_name",
                operation: "validate_environment",
                summary: "An environment variable name is empty.",
                field: Some("command.environment"),
            },
            Self::EnvironmentNameContainsEquals => CommandDiagnosticMetadata {
                code: "command_environment_name_contains_equals",
                operation: "validate_environment",
                summary: "An environment variable name contains an equals sign.",
                field: Some("command.environment"),
            },
            Self::EnvironmentNameContainsNul => CommandDiagnosticMetadata {
                code: "command_environment_name_contains_nul",
                operation: "validate_environment",
                summary: "An environment variable name contains an invalid NUL character.",
                field: Some("command.environment"),
            },
            Self::EnvironmentValueContainsNul => CommandDiagnosticMetadata {
                code: "command_environment_value_contains_nul",
                operation: "validate_environment",
                summary: "An environment variable value contains an invalid NUL character.",
                field: Some("command.environment"),
            },
            Self::EmptyEnvironmentPattern => CommandDiagnosticMetadata {
                code: "command_empty_environment_pattern",
                operation: "validate_environment",
                summary: "An environment filter pattern is empty.",
                field: Some("command.environment"),
            },
            Self::EnvironmentPatternContainsNul => CommandDiagnosticMetadata {
                code: "command_environment_pattern_contains_nul",
                operation: "validate_environment",
                summary: "An environment filter pattern contains an invalid NUL character.",
                field: Some("command.environment"),
            },
            Self::EnvironmentPatternContainsEquals => CommandDiagnosticMetadata {
                code: "command_environment_pattern_contains_equals",
                operation: "validate_environment",
                summary: "An environment filter pattern contains an equals sign.",
                field: Some("command.environment"),
            },
            Self::EnvironmentBaseTooPermissive { .. } => CommandDiagnosticMetadata {
                code: "command_environment_base_too_permissive",
                operation: "prepare_environment",
                summary: "The supplied environment base is broader than the requested environment permits.",
                field: Some("command.environment"),
            },
        }
    }
}
