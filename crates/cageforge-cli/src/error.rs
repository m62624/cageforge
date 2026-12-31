// SPDX-License-Identifier: Apache-2.0

//! Typed failures at the CLI adapter boundary.

#[cfg(target_os = "windows")]
mod windows;

use std::io;
use std::path::PathBuf;

#[cfg(feature = "config")]
use cageforge::DiagnosticLocation;
use cageforge::{
    BackendDiagnostic, DiagnosticAuthority, DiagnosticCategory, DiagnosticDecisionSource,
    DiagnosticReport, DiagnosticStage, DiagnosticWorkloadState,
};
use thiserror::Error;

/// Failure while parsing, preparing, or running a CLI request.
#[derive(Debug, Error)]
pub enum CliError {
    /// Native resource selection or verification failed.
    #[error(transparent)]
    Helpers(#[from] cageforge::HelperError),
    /// Removing a verified installation requires explicit confirmation.
    #[error("Use --yes to confirm helper removal")]
    ConfirmHelpers,
    /// The selected native backend could not be initialized.
    #[error("{0}")]
    NativeSandbox(#[from] cageforge::NativeSandboxError),
    /// Preparation, launch, or lifecycle failed through the shared execution API.
    #[error("{0}")]
    Execution(#[from] cageforge::SandboxExecutionError),
    /// The launch options are incompatible.
    #[error("incompatible launch options")]
    InvalidOptions,
    /// A high-level command rejected the requested combination.
    #[error(transparent)]
    Run(Box<cageforge::RunError>),
    /// Path modifiers must refer to an existing, compatible rule.
    #[error("invalid path modifier")]
    PathModifier,
    /// A destination flag conflicts with the selected IP policy.
    #[error("inconsistent network options")]
    NetworkConflict,
    /// Inline settings conflict with a selected policy document.
    #[error("multiple launch policy sources")]
    PolicyConflict,
    /// The caller selected a named profile without selecting its document.
    #[error("--profile requires a TOML file")]
    ProfileRequiresConfig,
    /// An embedded caller selected a name outside the bundled catalog.
    #[error("unknown TOML example")]
    UnknownManualExample,
    /// A single TOML document cannot be formatted as a man page.
    #[error("cannot print a TOML example in man format")]
    ManualExampleFormat,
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
    /// A typed workspace or runtime-input validation error.
    #[error("{0}")]
    RuntimeInput(#[from] cageforge::RuntimeInputError),
    /// The public config resolver rejected the document or profile.
    #[cfg(feature = "config")]
    #[error("configuration: {0}")]
    Config(#[from] cageforge::ConfigError),
    /// A typed configuration failure with a safe excerpt from its source.
    #[cfg(feature = "config")]
    #[error("{0}")]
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
    /// Required approval was unavailable, with no recorded owner decision.
    #[error("permission approval is unavailable")]
    PermissionApprovalUnavailable,
    /// The destructive revoke-all operation needs explicit confirmation.
    #[error("revoking all permission grants requires --yes")]
    PermissionStoreConfirmationRequired,
    /// Reading the current directory or schema failed.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    /// The CLI could not forward a standard stream.
    #[error("standard stream transfer: {0}")]
    Stream(#[source] io::Error),
    /// MXC cannot mix inherited streams with closed or piped streams.
    #[cfg(target_os = "windows")]
    #[error("MXC cannot use {0:?} for this command")]
    MxcStreams(cageforge::StdioSpec),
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
    /// The Windows setup configuration is invalid.
    #[cfg(target_os = "windows")]
    #[error("Windows configuration: {0}")]
    WindowsConfig(#[from] cageforge::WindowsBackendConfigError),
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
    #[error("{0}")]
    MacosConfig(#[from] cageforge::MacosBackendConfigError),
}

impl CliError {
    pub(crate) const fn exit_code(&self) -> u8 {
        2
    }

    /// Produces a version-one report with conservative classifications for
    /// failures that do not yet have a detailed domain-owned report.
    pub fn diagnostic_report(&self) -> DiagnosticReport {
        let mut report = self.source_report();
        let hint = match report.code.as_str() {
            "unknown_profile" => Some("List profiles with 'cageforge-cli explain --config PATH'."),
            "cli_missing_command" => {
                Some("Put -- before a program or set command.program in the profile.")
            }
            "preflight_escalation_disabled" => {
                Some("Extra permissions require on-demand or preflight-and-on-demand approval.")
            }
            "unknown_ceiling" => {
                Some("Set ceiling to a name defined in this file under [ceilings.NAME].")
            }
            "invalid_ceiling" => {
                Some("Check the owner limit and its platform settings in the selected file.")
            }
            "composition_network_limits_require_proxy" => {
                Some("Set network.mode = \"disabled\" or restrict destinations to use the proxy.")
            }
            "approval_ceiling_exceeded" => {
                Some("Use explain to review owner limits. Approval cannot override them.")
            }
            "approval_access_conflict" => {
                Some("Review the original denials with explain and request a compatible change.")
            }
            _ => None,
        };
        if let Some(hint) = hint {
            report.hint = Some(hint.to_owned());
        }
        platform_advice(&mut report);
        report
    }

    fn source_report(&self) -> DiagnosticReport {
        use DiagnosticCategory as Category;
        use DiagnosticStage as Stage;

        let (category, code, stage, message) = match self {
            #[cfg(feature = "config")]
            Self::Config(error) => return error.diagnostic_report(),
            #[cfg(feature = "config")]
            Self::ReportedConfig(error) => return error.report().clone(),
            #[cfg(feature = "config")]
            Self::NativeDiagnostic { diagnostic, source } => {
                let mut report = source.source_report();
                report.profile = diagnostic.profile().map(str::to_owned);
                report.platform = diagnostic.platform().map(|value| value.as_str().to_owned());
                report.config_path = diagnostic
                    .config_path()
                    .map(|path| path.display().to_string());
                report.field = report
                    .field
                    .or_else(|| diagnostic.field().map(str::to_owned));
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
            Self::Helpers(error) => {
                return DiagnosticReport::new(
                    Category::Setup,
                    error.code(),
                    Stage::Prepare,
                    error.to_string(),
                );
            }
            Self::ConfirmHelpers => (
                Category::Configuration,
                "cli_helpers_confirmation_required",
                Stage::ConfigResolve,
                "Use --yes to confirm helper removal.",
            ),
            Self::PathModifier => (
                Category::Configuration,
                "cli_path_modifier",
                Stage::ConfigResolve,
                "Declare the path once before modifying it. A read-only exception needs a writable root.",
            ),
            Self::NetworkConflict => (
                Category::Configuration,
                "cli_network_conflict",
                Stage::ConfigResolve,
                "Use --net for a restricted network. For all public hosts except --deny-net, specify --network-mode enabled --domain-mode enabled.",
            ),
            Self::PolicyConflict => (
                Category::Configuration,
                "cli_policy_conflict",
                Stage::ConfigResolve,
                "Choose a profile or inline rules. Check --config and CAGEFORGE_CONFIG. To request extra access, use an on-demand profile.",
            ),
            Self::ProfileRequiresConfig => {
                return usage_failure(
                    "--profile requires a TOML file.",
                    Some(
                        "Select a file with --config PATH or CAGEFORGE_CONFIG. For a sample, run 'cageforge-cli manual examples'.",
                    ),
                );
            }
            Self::UnknownManualExample => {
                return usage_failure(
                    "Unknown TOML example.",
                    Some("Run 'cageforge-cli manual examples' to list available names."),
                );
            }
            Self::ManualExampleFormat => {
                return usage_failure(
                    "A TOML example cannot be formatted as a man page.",
                    Some("Omit --format man to print a TOML file."),
                );
            }
            Self::InvalidOptions => (
                Category::Configuration,
                "cli_invalid_options",
                Stage::ConfigResolve,
                "Check the launch options. Set file permissions in the TOML or on the command line.",
            ),
            Self::Run(error) => {
                if let Some(report) = error.approval_diagnostic() {
                    return report;
                }
                (
                    Category::Configuration,
                    "cli_launch_rejected",
                    Stage::ConfigResolve,
                    "The launch request was rejected.",
                )
            }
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
            Self::RuntimeInput(error) => return error.diagnostic_report(),
            Self::Command(error) => return error.diagnostic_report(),
            Self::Policy(error) => return error.diagnostic_report(),
            Self::Composition(error) => return error.diagnostic_report(),
            Self::Preflight(error) => return error.diagnostic_report(),
            Self::PermissionStore(error) => return cageforge::store_diagnostic_report(error),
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
            Self::PermissionApprovalUnavailable => (
                Category::Permission,
                "cli_permission_approval_unavailable",
                Stage::Authorize,
                "Preflight approval was required but unavailable. No owner decision was recorded.",
            ),
            Self::PermissionStoreConfirmationRequired => (
                Category::Permission,
                "cli_store_confirmation_required",
                Stage::Authorize,
                "Revoking every grant requires explicit confirmation.",
            ),
            Self::Stream(_) => (
                Category::Stream,
                "cli_stream_transfer_failed",
                Stage::Run,
                "The CLI could not forward a standard stream.",
            ),
            #[cfg(target_os = "windows")]
            Self::MxcStreams(modes) => {
                let selected = format!(
                    "{:?} / {:?} / {:?}",
                    modes.stdin(),
                    modes.stdout(),
                    modes.stderr()
                )
                .to_ascii_lowercase();
                let mut report = DiagnosticReport::new(
                    Category::Unsupported,
                    "windows_mxc_streams_unsupported",
                    Stage::Prepare,
                    format!(
                        "MXC cannot mix inherited streams with null or pipe. Selected stdin / stdout / stderr: {selected}."
                    ),
                );
                report.field = Some("command.stdio".into());
                report.platform = Some("windows".into());
                report.operation = Some("prepare_stdio".into());
                report.workload_state = Some(DiagnosticWorkloadState::NotCreated);
                return report;
            }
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
            Self::WindowsConfig(error) => return error.diagnostic_report(),
            #[cfg(target_os = "windows")]
            Self::WindowsSetup(error) => return error.diagnostic_report(),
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
            Self::MacosConfig(error) => return error.diagnostic_report(),
        };
        let mut report = DiagnosticReport::new(category, code, stage, message);
        if matches!(
            self,
            Self::PermissionDenied | Self::PermissionApprovalUnavailable
        ) {
            report.operation = Some("authorize".to_owned());
            report.workload_state = Some(DiagnosticWorkloadState::NotCreated);
            if matches!(self, Self::PermissionDenied) {
                report.decision_source = Some(DiagnosticDecisionSource::Owner);
                report.authority = Some(DiagnosticAuthority::TrustedOwner);
            } else {
                report.decision_source = Some(DiagnosticDecisionSource::Unknown);
            }
        }
        report
    }

    pub(crate) fn render(&self, report: &DiagnosticReport) -> String {
        match self {
            #[cfg(feature = "config")]
            Self::Config(_) | Self::ReportedConfig(_) => {
                format!("configuration error:\n{}", report.render_human())
            }
            _ => report.render_human(),
        }
    }
}

impl From<cageforge::RunError> for CliError {
    fn from(error: cageforge::RunError) -> Self {
        use cageforge::RunError;
        match error {
            RunError::Helpers(e) => Self::Helpers(e),
            RunError::PermissionStore(e) => Self::PermissionStore(e),
            RunError::Command(e) => Self::Command(e),
            RunError::Inputs(e) => Self::RuntimeInput(e),
            RunError::Policy(e) => Self::Policy(e),
            RunError::Native(e) => Self::NativeSandbox(e),
            RunError::Execution(e) => Self::Execution(e),
            RunError::Preflight(e) => Self::Preflight(e),
            RunError::Io(e) => Self::Io(e),
            #[cfg(feature = "config")]
            RunError::Config(e) => Self::Config(e),
            other => Self::Run(Box::new(other)),
        }
    }
}

/// Classifies the parser's typed error kind without displaying arbitrary
/// command-line values, suggestions derived from them, or raw parser text.
pub(crate) fn usage_report(
    error: &clap::Error,
    arguments: &[std::ffi::OsString],
) -> DiagnosticReport {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let message = match error.kind() {
        ErrorKind::InvalidSubcommand => "Unknown command.",
        ErrorKind::UnknownArgument => "Unknown argument.",
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => "Invalid argument value.",
        ErrorKind::MissingRequiredArgument => "A required argument is missing.",
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "A command or required argument is missing."
        }
        ErrorKind::NoEquals => "An argument requires an equals-separated value.",
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            "Wrong number of values for an argument."
        }
        ErrorKind::ArgumentConflict => "The selected command-line arguments conflict.",
        _ => "Invalid command-line arguments.",
    };
    let hint = match error.kind() {
        ErrorKind::ArgumentConflict => crate::cli::policy_conflict_hint(arguments),
        ErrorKind::MissingRequiredArgument => crate::cli::missing_argument_hint(arguments),
        ErrorKind::InvalidSubcommand
            if matches!(error.get(ContextKind::InvalidSubcommand),
            Some(ContextValue::String(name)) if name == "profile")
                && crate::cli::is_root_error(arguments) =>
        {
            Some(
                "Use 'cageforge-cli manual examples' to list TOML files. Print one with 'cageforge-cli manual examples read-only'.",
            )
        }
        _ => None,
    };
    usage_failure(message, hint)
}

fn usage_failure(message: &str, hint: Option<&str>) -> DiagnosticReport {
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::Configuration,
        "cli_usage_error",
        DiagnosticStage::ConfigLoad,
        message,
    );
    report.operation = Some("parse_arguments".to_owned());
    report.hint = hint.map(str::to_owned);
    report
}

fn platform_advice(report: &mut DiagnosticReport) {
    #[cfg(target_os = "windows")]
    windows::advise(report);
    #[cfg(target_os = "linux")]
    if report.code == "linux_bubblewrap_incompatible" {
        report.hint =
            Some("Check the selected Bubblewrap version and its supported options.".into());
    }
    #[cfg(target_os = "macos")]
    if report.code == "macos_seatbelt_executable" {
        report.hint =
            Some("Check that the system sandbox-exec launcher is available on this Mac.".into());
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    let _ = report;
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn advice_is_built_only_for_the_target_launcher() {
        for (os, code, expected) in [
            ("linux", "linux_bubblewrap_incompatible", "Bubblewrap"),
            ("macos", "macos_seatbelt_executable", "sandbox-exec"),
            (
                "windows",
                "windows_setup_acl_missing",
                "--windows-backend acl",
            ),
        ] {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Setup,
                code,
                DiagnosticStage::Prepare,
                "Unavailable",
            );
            report.hint = Some("general".into());
            platform_advice(&mut report);
            let hint = report.hint.unwrap();
            if std::env::consts::OS == os {
                assert!(hint.contains(expected));
                assert!(!hint.contains("helpers embedded"));
            } else {
                assert_eq!(hint, "general");
            }
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn unsupported_streams_explain_both_alternatives_before_launch() {
        use cageforge::StdioMode::{Inherit, Null};
        let mut report = CliError::MxcStreams(cageforge::StdioSpec::new(Null, Inherit, Inherit))
            .diagnostic_report();
        assert_eq!(
            report.workload_state,
            Some(DiagnosticWorkloadState::NotCreated)
        );
        for source in ["inline", "profile"] {
            if source == "profile" {
                report.profile = Some("batch".to_owned());
                platform_advice(&mut report);
            }
            let rendered = format!("{}\n\n{}", report.render_human(), report.to_json().unwrap());
            insta::assert_snapshot!(format!("mxc_streams_{source}"), rendered);
        }
        let failure = CliError::Stream(io::ErrorKind::BrokenPipe.into()).diagnostic_report();
        assert_eq!(failure.category, DiagnosticCategory::Stream);
        assert_eq!(failure.code, "cli_stream_transfer_failed");
    }

    #[test]
    fn missing_backend_help_matches_the_cli_in_text_and_json() {
        let mut rendered = String::new();
        for mode in ["acl", "mxc"] {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Setup,
                format!("windows_setup_{mode}_missing"),
                DiagnosticStage::Prepare,
                "Missing component.",
            );
            report.hint = Some("WindowsSetupTarget::Acl".into());
            platform_advice(&mut report);
            let hint = report.hint.as_deref().unwrap();
            assert!(hint.ends_with(&format!("--windows-backend {mode}")));
            assert!(
                report.render_human().contains(hint) && report.to_json().unwrap().contains(hint)
            );
            rendered.push_str(hint);
            rendered.push('\n');
        }
        insta::assert_snapshot!("setup_component_help", rendered);
    }

    #[test]
    fn private_temp_advice_distinguishes_inline_and_profile_fixes() {
        for (code, message) in [
            (
                "windows_mxc_private_temp_proxy",
                "MXC cannot combine Proxy with private temporary storage.",
            ),
            (
                "windows_mxc_private_temp_sockets",
                "MXC needs Windows control of Unix sockets for private temporary storage.",
            ),
        ] {
            for configured in [false, true] {
                let mut report = DiagnosticReport::new(
                    DiagnosticCategory::Unsupported,
                    code,
                    DiagnosticStage::Prepare,
                    message,
                );
                report.platform = Some("windows".into());
                report.operation = Some("prepare_private_temp".into());
                report.field = Some("filesystem.temp".into());
                report.decision_source = Some(DiagnosticDecisionSource::Unknown);
                report.hint = Some("Temp::Disabled".into());
                if configured {
                    report.profile = Some("build".into());
                }
                platform_advice(&mut report);
                let hint = report.hint.as_deref().unwrap();
                assert!(!hint.contains("::"));
                assert!(hint.contains("--windows-backend acl (slower)"));
                let source = if configured { "profile" } else { "inline" };
                let rendered =
                    format!("{}\n\n{}", report.render_human(), report.to_json().unwrap());
                insta::assert_snapshot!(format!("{code}_{source}"), rendered);
                #[cfg(target_os = "windows")]
                if !configured {
                    let error = match code {
                        "windows_mxc_private_temp_proxy" => {
                            cageforge::WindowsBackendError::MxcPrivateTempProxy
                        }
                        _ => cageforge::WindowsBackendError::MxcPrivateTempSockets,
                    };
                    let native = error.diagnostic_report();
                    assert_eq!(native.code, code);
                    assert!(!native.hint.as_ref().unwrap().contains("--"));
                    assert_eq!(CliError::Windows(error).diagnostic_report(), report);
                }
            }
        }
    }
}
