// SPDX-License-Identifier: Apache-2.0

//! Typed failures at the CLI adapter boundary.

use std::io;
use std::path::PathBuf;

#[cfg(feature = "config")]
use cageforge::DiagnosticLocation;
use cageforge::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};
use thiserror::Error;

/// Failure while parsing, preparing, or running a CLI request.
#[derive(Debug, Error)]
pub enum CliError {
    /// The selected native backend could not be initialized.
    #[error(transparent)]
    NativeSandbox(#[from] cageforge::NativeSandboxError),
    /// Preparation, launch, or lifecycle failed through the shared execution API.
    #[error(transparent)]
    Execution(#[from] cageforge::SandboxExecutionError),
    /// The config feature is required for `run`.
    #[error("the CLI was built without the `config` feature; rebuild with `--features config`")]
    ConfigFeatureRequired,
    /// The selected profile did not contain a command and argv was empty.
    #[error(
        "no command was supplied; provide a program after `--` or configure one in the profile"
    )]
    MissingCommand,
    /// The command cannot be safely assembled from the supplied argv.
    #[error("command arguments must contain a program")]
    InvalidCommand,
    /// A workspace root contains lexical parent traversal.
    #[error("workspace root contains parent traversal: {path:?}")]
    InvalidWorkspaceRoot {
        /// Rejected workspace-root declaration.
        path: PathBuf,
    },
    /// The public config resolver rejected the document or profile.
    #[cfg(feature = "config")]
    #[error("configuration: {0}")]
    Config(#[from] cageforge::ConfigError),
    /// A typed configuration failure with a safe excerpt from its source.
    #[cfg(feature = "config")]
    #[error(transparent)]
    ReportedConfig(#[from] cageforge::ReportedConfigError),
    /// A native failure enriched with the selected profile's source context.
    #[cfg(feature = "config")]
    #[error("{diagnostic}")]
    NativeDiagnostic {
        /// Stable source-aware presentation metadata.
        diagnostic: Box<cageforge::ConfigDiagnostic>,
        /// The original typed CLI/native failure.
        #[source]
        source: Box<Self>,
    },
    /// The portable command model rejected a value.
    #[error("command: {0}")]
    Command(#[from] cageforge::CommandError),
    /// The portable policy context rejected a runtime path.
    #[error("policy context: {0}")]
    Policy(#[from] cageforge::PolicyError),
    /// Policy composition rejected the requested and outer values.
    #[error("policy composition: {0}")]
    Composition(#[from] cageforge::CompositionError),
    /// Preflight request or grant validation failed.
    #[error("preflight: {0}")]
    Preflight(#[from] cageforge::PreflightError),
    /// The host-owned permission store could not be read or written.
    #[error("permission store: {0}")]
    PermissionStore(#[from] cageforge::StoreError),
    /// The CLI could not derive its secure per-user permission-store path.
    #[error("permission store default path is unavailable: {variable} is not set")]
    PermissionStorePathUnavailable {
        /// Environment variable that supplies the platform user-data root.
        variable: &'static str,
    },
    /// A platform user-data environment variable contained a relative path.
    #[error("permission store default path must be absolute: {path:?}")]
    PermissionStorePathNotAbsolute {
        /// Invalid environment-provided path.
        path: PathBuf,
    },
    /// The trusted host denied the requested preflight.
    #[error("permission request denied")]
    PermissionDenied,
    /// The destructive revoke-all operation needs explicit confirmation.
    #[error("revoking all permission grants requires --yes")]
    PermissionStoreConfirmationRequired,
    /// Reading the current directory or schema failed.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    /// The configuration schema could not be serialized.
    #[error("schema: {0}")]
    Schema(#[from] serde_json::Error),
    /// Linux native setup or execution failed.
    #[cfg(target_os = "linux")]
    #[error("Linux backend: {0}")]
    Linux(#[from] cageforge::LinuxBackendError),
    /// Windows native setup or execution failed.
    #[cfg(target_os = "windows")]
    #[error("Windows backend: {0}")]
    Windows(#[from] cageforge::WindowsBackendError),
    /// Windows persistent setup provisioning or removal failed.
    #[cfg(target_os = "windows")]
    #[error("Windows setup: {0}")]
    WindowsSetup(#[from] cageforge::WindowsSetupError),
    /// The Windows system-root environment value is unavailable.
    #[cfg(target_os = "windows")]
    #[error("Windows system root is unavailable: SystemRoot is not set")]
    WindowsSystemRootUnavailable,
    /// The Windows system-root environment value is not an absolute path.
    #[cfg(target_os = "windows")]
    #[error("Windows system root must be absolute: {path:?}")]
    WindowsSystemRootNotAbsolute {
        /// Invalid system-root path supplied by the process environment.
        path: PathBuf,
    },
    /// macOS native setup or execution failed.
    #[cfg(target_os = "macos")]
    #[error("macOS backend: {0}")]
    Macos(#[from] cageforge::MacosBackendError),
    /// macOS helper configuration could not be validated.
    #[cfg(target_os = "macos")]
    #[error(transparent)]
    MacosConfig(#[from] cageforge::MacosBackendConfigError),
}

impl CliError {
    pub(crate) const fn exit_code(&self) -> u8 {
        2
    }

    /// Produces a version-one report with conservative classifications for
    /// failures that do not yet have a detailed domain-owned report.
    pub fn diagnostic_report(&self) -> DiagnosticReport {
        use DiagnosticCategory as Category;
        use DiagnosticStage as Stage;

        let (category, code, stage, message) = match self {
            #[cfg(feature = "config")]
            Self::Config(error) => return error.diagnostic_report(),
            #[cfg(feature = "config")]
            Self::ReportedConfig(error) => return error.report().clone(),
            #[cfg(feature = "config")]
            Self::NativeDiagnostic { diagnostic, source } => {
                let mut report = source.diagnostic_report();
                report.profile = diagnostic.profile().map(str::to_owned);
                report.platform = diagnostic.platform().map(|value| value.as_str().to_owned());
                report.config_path = diagnostic
                    .config_path()
                    .map(|path| path.display().to_string());
                report.field = diagnostic.field().map(str::to_owned);
                report.location = diagnostic.location().map(|location| DiagnosticLocation {
                    line: location.line,
                    column: location.column,
                    offset: location.offset,
                    length: location.length,
                });
                report.command = diagnostic.command().map(str::to_owned);
                return report;
            }
            Self::NativeSandbox(error) => return cageforge::native_diagnostic_report(error),
            Self::Execution(error) => return cageforge::native_diagnostic_report(error),
            Self::ConfigFeatureRequired => (
                Category::Unsupported,
                "cli_config_feature_required",
                Stage::ConfigLoad,
                "This command requires the config build feature.",
            ),
            Self::MissingCommand => (
                Category::Configuration,
                "cli_missing_command",
                Stage::ConfigResolve,
                "No executable was supplied.",
            ),
            Self::InvalidCommand => (
                Category::Configuration,
                "cli_invalid_command",
                Stage::ConfigResolve,
                "The command argument vector is invalid.",
            ),
            Self::InvalidWorkspaceRoot { .. } => (
                Category::Configuration,
                "cli_invalid_workspace_root",
                Stage::ConfigResolve,
                "A workspace-root declaration is invalid.",
            ),
            Self::Command(_) => (
                Category::Configuration,
                "invalid_command",
                Stage::ConfigResolve,
                "The command model rejected an input.",
            ),
            Self::Policy(_) => (
                Category::Configuration,
                "invalid_policy",
                Stage::ConfigResolve,
                "The policy model rejected an input.",
            ),
            Self::Composition(_) => (
                Category::Composition,
                "composition_failed",
                Stage::Compose,
                "Policy composition failed.",
            ),
            Self::Preflight(_) => (
                Category::Permission,
                "preflight_failed",
                Stage::Authorize,
                "Permission preflight failed.",
            ),
            Self::PermissionStore(_) => (
                Category::Permission,
                "permission_store_failed",
                Stage::Authorize,
                "The permission store could not complete the requested operation.",
            ),
            Self::PermissionStorePathUnavailable { .. } => (
                Category::Configuration,
                "cli_store_path_unavailable",
                Stage::ConfigResolve,
                "The default permission store path is unavailable.",
            ),
            Self::PermissionStorePathNotAbsolute { .. } => (
                Category::Configuration,
                "cli_store_path_not_absolute",
                Stage::ConfigResolve,
                "The default permission store path must be absolute.",
            ),
            Self::PermissionDenied => (
                Category::PolicyDenied,
                "cli_permission_denied",
                Stage::Authorize,
                "The trusted approval host denied the permission request.",
            ),
            Self::PermissionStoreConfirmationRequired => (
                Category::Permission,
                "cli_store_confirmation_required",
                Stage::Authorize,
                "Revoking every grant requires explicit confirmation.",
            ),
            Self::Io(_) => (
                Category::Internal,
                "cli_io_failed",
                Stage::Unknown,
                "A CLI I/O operation failed.",
            ),
            Self::Schema(_) => (
                Category::Internal,
                "cli_schema_failed",
                Stage::Unknown,
                "Configuration schema serialization failed.",
            ),
            #[cfg(target_os = "linux")]
            Self::Linux(error) => return cageforge::native_diagnostic_report(error),
            #[cfg(target_os = "windows")]
            Self::Windows(error) => return cageforge::native_diagnostic_report(error),
            #[cfg(target_os = "windows")]
            Self::WindowsSetup(_) => (
                Category::Setup,
                "windows_setup_failed",
                Stage::Prepare,
                "The Windows setup operation failed.",
            ),
            #[cfg(target_os = "windows")]
            Self::WindowsSystemRootUnavailable => (
                Category::Setup,
                "cli_windows_system_root_unavailable",
                Stage::Prepare,
                "The Windows system root is unavailable.",
            ),
            #[cfg(target_os = "windows")]
            Self::WindowsSystemRootNotAbsolute { .. } => (
                Category::Setup,
                "cli_windows_system_root_not_absolute",
                Stage::Prepare,
                "The Windows system root must be absolute.",
            ),
            #[cfg(target_os = "macos")]
            Self::Macos(error) => return cageforge::native_diagnostic_report(error),
            #[cfg(target_os = "macos")]
            Self::MacosConfig(_) => (
                Category::Configuration,
                "macos_config_failed",
                Stage::Prepare,
                "The macOS backend configuration is invalid.",
            ),
        };
        DiagnosticReport::new(category, code, stage, message)
    }

    pub(crate) fn render(&self) -> String {
        match self {
            #[cfg(feature = "config")]
            Self::Config(error) => format!(
                "configuration error:\n{}",
                error.diagnostic_report().render_human()
            ),
            #[cfg(feature = "config")]
            Self::ReportedConfig(error) => {
                format!("configuration error:\n{}", error.report().render_human())
            }
            #[cfg(feature = "config")]
            Self::NativeDiagnostic { .. } => self.diagnostic_report().render_human(),
            Self::NativeSandbox(_) | Self::Execution(_) => self.diagnostic_report().render_human(),
            _ => self.to_string(),
        }
    }
}
