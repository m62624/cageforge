// SPDX-License-Identifier: Apache-2.0

//! Runtime input, approval and native initialization errors.

use std::error::Error;

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory, DiagnosticDecisionSource,
    DiagnosticReport, DiagnosticResource, DiagnosticResourceKind, DiagnosticStage,
};
use cageforge_permissions::PermissionError;
use thiserror::Error;

use crate::PackagedNativeResource;

/// Errors in the synchronous convenience API. Native causes retain their type.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RunError {
    /// The owning session no longer accepts commands.
    #[error("the session has shut down")]
    SessionClosed,
    /// Graceful close is still waiting for accepted commands.
    #[error("the session is closing; retry close or call shutdown")]
    CloseTimeout,
    /// The session has advanced since this command was prepared.
    #[error("the session policy changed; prepare a new request")]
    StaleRequest,
    /// The requested lifetime is incompatible with the target or host policy.
    #[error("select a permission scope allowed for this request")]
    ScopeMismatch,
    /// A new rule conflicts with the existing policy.
    #[error("the requested access conflicts with the sandbox policy")]
    AccessConflict,
    /// A requested change exceeds a mandatory owner limit.
    #[error("requested access exceeds the owner limit for {field}")]
    CeilingExceeded {
        /// The affected policy field.
        field: &'static str,
    },
    /// A grant belongs to a different command or session.
    #[error("the grant belongs to a different request")]
    ForeignGrant,
    /// The host did not approve the request.
    #[error("the host declined the request")]
    ApprovalDenied,
    /// The host withdrew the pending request.
    #[error("the request was cancelled")]
    ApprovalCancelled,
    /// A single-use decision has already been applied.
    #[error("the grant has already been used")]
    GrantUsed,
    /// An absolute executable path did not resolve at the initial review.
    #[error("the program was not found. Check the executable path before approval.")]
    ApprovalProgramNotFound,
    /// An exact target could not be verified again.
    #[error("the approved object changed; review the request again")]
    TargetChanged,
    /// The host cannot read or update its persistent approval store.
    #[error(transparent)]
    PermissionStore(#[from] crate::StoreError),
    /// Native helper authentication failed.
    #[error(transparent)]
    Helpers(#[from] crate::HelperError),
    /// Invalid command or environment.
    #[error(transparent)]
    Command(#[from] crate::CommandError),
    /// Invalid filesystem or network rule.
    #[error(transparent)]
    Policy(#[from] crate::PolicyError),
    /// Invalid host paths or policy composition.
    #[error(transparent)]
    Inputs(#[from] RuntimeInputError),
    /// The host must explicitly authorize this launch.
    #[error(transparent)]
    Approval(#[from] PreflightAccessError),
    /// Platform selection or preflight failed.
    #[error(transparent)]
    Preflight(#[from] PreflightError),
    /// The trusted document could not be read or resolved.
    #[cfg(feature = "config")]
    #[error(transparent)]
    Config(#[from] crate::ConfigError),
    /// Backend resources are unavailable.
    // Preserve the typed operation in source(), including related failures.
    #[error("{0}")]
    Native(#[from] NativeSandboxError),
    /// The native command could not be started or supervised.
    #[error("{0}")]
    Execution(#[from] crate::SandboxExecutionError),
    /// A directory or pipe operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The backend did not return both requested output pipes.
    #[error("missing output pipe")]
    MissingPipe,
    /// An output reader terminated unexpectedly.
    #[error("output reader failed")]
    ReaderFailed,
    /// The requested streams cannot be used for the selected operation.
    #[error("use spawn for individual streams or select null input and two pipes for capture")]
    IncompatibleStreams,
    /// A duration was zero, fractional in milliseconds or outside the clock range.
    #[error("set a positive, representable timeout in whole milliseconds")]
    InvalidTimeout,
    /// Relative paths require a stable base selected by the host.
    #[error("specify an absolute base directory for relative paths")]
    MissingBase,
    /// A locked profile does not accept permission overrides.
    #[error("explicit permissions cannot be combined with a configured profile")]
    LockedProfile,
}

/// Typed failures while constructing portable runtime inputs from a profile
/// and caller-supplied context. The original domain error remains the source.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuntimeInputError {
    /// The owner explicitly requested a Linux private display on another OS.
    #[cfg(not(target_os = "linux"))]
    #[error("private displays require Linux")]
    UnsupportedLinuxGui,
    /// The selected Windows engine cannot enforce the resolved profile.
    #[cfg(target_os = "windows")]
    #[error("{0}")]
    Windows(#[source] Box<crate::WindowsBackendError>),
    /// An owner reference could not be resolved.
    #[cfg(feature = "config")]
    #[error(transparent)]
    Ceiling(#[from] crate::ConfigError),
    /// A path grant would apply to a drive or filesystem root.
    #[error("Select a directory below the filesystem root.")]
    FilesystemRoot,
    /// A user rule could change a file in the selected system set.
    #[error("Select a writable directory outside the read-only system paths.")]
    SystemWrite,
    /// A relative permission path could not be resolved against the host base.
    #[error("filesystem path: {0}")]
    WorkspaceRoot(#[from] cageforge_path::PathResolutionError),
    /// The caller's runtime context failed a policy input invariant.
    #[error("runtime context: {0}")]
    Policy(#[from] cageforge_policy::PolicyError),
    /// Portable policy composition failed.
    #[error("policy composition: {0}")]
    Composition(#[from] cageforge_policy_compose::CompositionError),
}

/// Errors returned while preparing or authorizing a preflight launch.
#[derive(Debug, Error)]
pub enum PreflightError {
    /// The permission store represents programs and permission paths as Unicode.
    #[error("Approval requires Unicode program and permission paths.")]
    PathEncoding,
    /// The requested capability model could not be constructed.
    #[error("invalid permission request: {0}")]
    Permission(#[from] PermissionError),
    /// The grant belongs to another request or tool identity.
    #[error("permission grant does not match the preflight request")]
    GrantMismatch,
    /// The grant's expiration has elapsed.
    #[error("permission grant has expired")]
    GrantExpired,
    /// The approval host did not answer before the configured deadline.
    #[error("permission approval timed out")]
    ApprovalTimeout,
    /// The profile requests a dynamic mode not implemented by this release.
    #[error("permission mode {0:?} is not supported by this launch adapter")]
    UnsupportedMode(cageforge_permissions::PermissionMode),
    /// A partial grant cannot be lowered safely until policy narrowing is
    /// implemented for every native backend.
    #[error("partial permission grants are not supported for this launch")]
    PartialGrantUnsupported,
    /// The approved subset could not be lowered safely inside the ceiling.
    #[error("approved permission subset cannot be lowered safely: {0}")]
    Narrowing(String),
    /// The active plan has no policy context from which an expansion can be
    /// composed.
    #[error("dynamic permission escalation requires a policy-backed preflight plan")]
    EscalationUnsupported,
    /// The requested capability cannot be added to a relaunch with the
    /// current command and policy model.
    #[error("unsupported dynamic escalation capability: {0}")]
    UnsupportedEscalationCapability(&'static str),
    /// The selected platform is unavailable on this target.
    #[error("unsupported platform: {0}")]
    Platform(#[from] cageforge_permissions::PlatformError),
}

/// Host-side preflight access errors shared by launch adapters. These
/// describe an unmet API contract, not a native authorization decision.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PreflightAccessError {
    /// The requested operation requires an approval grant which is absent.
    #[error("A required preflight grant was not supplied.")]
    GrantRequired,
    /// The command is not the one bound to the current approval.
    #[error("The requested command does not match the current preflight grant.")]
    CommandMismatch,
    /// The runtime has no enabled escalation plan.
    #[error("This runtime does not have an enabled escalation plan.")]
    EscalationDisabled,
}

/// Failure to construct the native backend selected for this host.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NativeSandboxError {
    /// Cageforge has no native backend for this operating system.
    #[error("no native Cageforge backend is available for {target_os}")]
    UnsupportedPlatform {
        /// The target operating system.
        target_os: &'static str,
    },
    /// Native configuration, resource discovery, or setup verification failed.
    #[error("native sandbox initialization failed: {source}")]
    Initialization {
        /// The original backend error, available for downcasting.
        source: Box<dyn Error + Send + Sync>,
    },
}

/// Failure to locate a required native resource in a release package.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NativeResourceError {
    /// The required package entry could not be identified as a regular file.
    #[error("A required packaged native resource is unavailable.")]
    Unavailable {
        /// The known package resource, not a caller-supplied path.
        resource: PackagedNativeResource,
    },
}

impl RunError {
    /// Return stable diagnostics for authorization and session failures.
    /// User text, program arguments and environment values are omitted.
    pub fn approval_diagnostic(&self) -> Option<DiagnosticReport> {
        let invalid = match self {
            Self::MissingBase => Some(("config_missing_base", "filesystem.paths")),
            Self::IncompatibleStreams => Some(("command_incompatible_streams", "command.stdio")),
            Self::InvalidTimeout => Some(("command_invalid_timeout", "command.timeout")),
            _ => None,
        };
        if let Some((code, field)) = invalid {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Configuration,
                code,
                DiagnosticStage::ConfigResolve,
                self.to_string(),
            );
            report.field = Some(field.to_owned());
            return Some(report);
        }
        let code = match self {
            Self::CeilingExceeded { field } => {
                let mut report = DiagnosticReport::new(
                    DiagnosticCategory::Permission,
                    "approval_ceiling_exceeded",
                    DiagnosticStage::Authorize,
                    self.to_string(),
                );
                report.field = Some((*field).to_owned());
                return Some(report);
            }
            Self::Approval(error) => return Some(error.diagnostic_report()),
            Self::Preflight(error) => return Some(error.diagnostic_report()),
            Self::PermissionStore(error) => return Some(crate::store_diagnostic_report(error)),
            Self::SessionClosed => "session_closed",
            Self::CloseTimeout => "session_close_timeout",
            Self::StaleRequest => "approval_stale_request",
            Self::ScopeMismatch => "approval_scope_mismatch",
            Self::AccessConflict => "approval_access_conflict",
            Self::ForeignGrant => "approval_foreign_grant",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalCancelled => "approval_cancelled",
            Self::GrantUsed => "approval_grant_used",
            Self::ApprovalProgramNotFound => "approval_program_not_found",
            Self::TargetChanged => "approval_target_changed",
            _ => return None,
        };
        Some(DiagnosticReport::new(
            DiagnosticCategory::Permission,
            code,
            DiagnosticStage::Authorize,
            self.to_string(),
        ))
    }
}

impl RuntimeInputError {
    /// Return the owning domain's report with the affected policy field.
    pub fn diagnostic_report(&self) -> DiagnosticReport {
        match self {
            #[cfg(target_os = "windows")]
            Self::Windows(source) => source.diagnostic_report(),
            #[cfg(not(target_os = "linux"))]
            Self::UnsupportedLinuxGui => {
                let mut report = crate::BackendContractError::UnsupportedCapability {
                    capability: crate::BackendCapability::LinuxPrivateDisplay,
                }
                .diagnostic_report();
                report.field = Some("platforms.linux.gui.mode".into());
                report
            }
            #[cfg(feature = "config")]
            Self::Ceiling(source) => source.diagnostic_report(),
            Self::FilesystemRoot | Self::SystemWrite => {
                let mut report = DiagnosticReport::new(
                    DiagnosticCategory::Configuration,
                    match self {
                        Self::FilesystemRoot => "filesystem_root_grant",
                        _ => "system_path_write",
                    },
                    DiagnosticStage::ConfigResolve,
                    self.to_string(),
                );
                report.field = Some("filesystem.paths".to_owned());
                report
            }
            Self::WorkspaceRoot(source) => {
                let mut report = source.diagnostic_report();
                report.field = Some("filesystem.paths".to_owned());
                report
            }
            Self::Policy(source) => source.diagnostic_report(),
            Self::Composition(source) => source.diagnostic_report(),
        }
    }
}

impl PreflightError {
    /// Produces a portable report while retaining the original typed source.
    pub fn diagnostic_report(&self) -> cageforge_backend_api::DiagnosticReport {
        use cageforge_backend_api::{
            DiagnosticCategory as Category, DiagnosticReport, DiagnosticStage as Stage,
        };
        let (code, category, operation, summary) = match self {
            Self::Permission(error) => return crate::permission_diagnostic_report(error),
            Self::GrantMismatch => (
                "preflight_grant_mismatch",
                Category::Permission,
                "authorize",
                "The grant does not match the preflight request.",
            ),
            Self::GrantExpired => (
                "preflight_grant_expired",
                Category::Permission,
                "authorize",
                "The permission grant has expired.",
            ),
            Self::ApprovalTimeout => (
                "preflight_approval_timeout",
                Category::Timeout,
                "authorize",
                "The approval host did not respond before the deadline.",
            ),
            Self::UnsupportedMode(_) => (
                "preflight_unsupported_mode",
                Category::Unsupported,
                "prepare",
                "The requested permission mode is not supported by this launch adapter.",
            ),
            Self::PartialGrantUnsupported => (
                "preflight_partial_grant_unsupported",
                Category::Unsupported,
                "authorize",
                "Partial permission grants are not supported for this launch.",
            ),
            Self::PathEncoding => (
                "approval_path_encoding",
                Category::Permission,
                "authorize",
                "Approval requires Unicode program and permission paths.",
            ),
            Self::Narrowing(_) => (
                "preflight_narrowing_failed",
                Category::Composition,
                "authorize",
                "The approved permission subset could not be composed within the policy ceiling.",
            ),
            Self::EscalationUnsupported => (
                "preflight_escalation_unsupported",
                Category::Unsupported,
                "prepare",
                "This preflight plan does not support dynamic permission escalation.",
            ),
            Self::UnsupportedEscalationCapability(_) => (
                "preflight_escalation_capability_unsupported",
                Category::Unsupported,
                "prepare",
                "The requested escalation capability cannot be represented by this execution model.",
            ),
            Self::Platform(_) => (
                "preflight_platform_unsupported",
                Category::Unsupported,
                "prepare",
                "The requested host platform is unsupported.",
            ),
        };
        let mut report = DiagnosticReport::new(
            category,
            code,
            if operation == "prepare" {
                Stage::Prepare
            } else {
                Stage::Authorize
            },
            summary,
        );
        report.operation = Some(operation.to_owned());
        report
    }
}

impl PreflightAccessError {
    /// Produces a report for an unmet preflight API requirement without
    /// attributing it to an owner decision or exposing command arguments.
    pub fn diagnostic_report(&self) -> cageforge_backend_api::DiagnosticReport {
        use cageforge_backend_api::{
            DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage,
            DiagnosticWorkloadState,
        };
        let (code, operation, not_created) = match self {
            Self::GrantRequired => ("preflight_grant_required", "authorize", true),
            Self::CommandMismatch => ("preflight_command_mismatch", "authorize", true),
            Self::EscalationDisabled => {
                ("preflight_escalation_disabled", "request_escalation", false)
            }
        };
        let mut report = DiagnosticReport::new(
            DiagnosticCategory::Permission,
            code,
            DiagnosticStage::Authorize,
            self.to_string(),
        );
        report.operation = Some(operation.to_owned());
        report.decision_source = Some(DiagnosticDecisionSource::Unknown);
        if not_created {
            report.workload_state = Some(DiagnosticWorkloadState::NotCreated);
        }
        report
    }
}

impl BackendDiagnostic for NativeResourceError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let Self::Unavailable { resource } = self;
        BackendDiagnosticMetadata::new("native_resource_unavailable", None)
            .with_classification(
                "native_resource_unavailable",
                DiagnosticCategory::Setup,
                DiagnosticStage::Prepare,
                "A required packaged native resource is unavailable.",
                Some(resource.platform()),
            )
            .with_operation("locate_resources")
            .with_decision_source(DiagnosticDecisionSource::Unknown)
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let Self::Unavailable { resource } = self;
        let mut report = self.diagnostic_metadata().diagnostic_report();
        report.resource = Some(DiagnosticResource {
            kind: DiagnosticResourceKind::Path,
            value: Some(resource.file_name().to_owned()),
        });
        report
    }
}
