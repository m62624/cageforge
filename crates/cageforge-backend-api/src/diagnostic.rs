// SPDX-License-Identifier: Apache-2.0

//! Shared metadata for native backend diagnostics.

use cageforge_command::CommandError;
use cageforge_path::PathResolutionError;
use cageforge_policy::PolicyError;
use cageforge_policy_compose::CompositionError;

use crate::{
    BackendCapability, BackendContractError, DiagnosticCategory, DiagnosticDecisionSource,
    DiagnosticReport, DiagnosticResource, DiagnosticResourceKind, DiagnosticStage,
    DiagnosticWorkloadState, NativeDiagnosticFact, ProcessAccessError,
};

/// Stable presentation metadata for one native backend failure.
///
/// The metadata is deliberately smaller than the backend's error enum. The
/// native backend remains the owner of the typed error and its platform
/// details; this value gives adapters a stable code and, when applicable, the
/// portable configuration field that caused the failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendDiagnosticMetadata {
    code: &'static str,
    field: Option<&'static str>,
    guidance: Option<(&'static str, &'static str)>,
    classification: Option<DiagnosticClassification>,
    operation: Option<&'static str>,
    capability: Option<BackendCapability>,
    decision_source: Option<DiagnosticDecisionSource>,
    native: Option<NativeDiagnosticFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiagnosticClassification {
    code: &'static str,
    category: DiagnosticCategory,
    stage: DiagnosticStage,
    summary: &'static str,
    platform: Option<&'static str>,
}

/// Supplies stable presentation metadata for a concrete backend error.
///
/// Implement this for the backend's public top-level error and for nested
/// error types when callers may receive them directly. The implementation is
/// responsible for preserving the backend-specific typed error; this trait is
/// only an adapter-facing classification layer.
pub trait BackendDiagnostic {
    /// Find this concrete error anywhere in a source chain. Backends check
    /// the operation before its causes, even when an adapter wraps them.
    fn find_in_chain<'a>(
        error: &'a (dyn std::error::Error + 'static),
    ) -> Option<&'a dyn BackendDiagnostic>
    where
        Self: std::error::Error + Sized + 'static,
    {
        std::iter::successors(Some(error), |current| current.source())
            .find_map(|current| {
                current
                    .downcast_ref::<Self>()
                    .or_else(|| current.downcast_ref::<Box<Self>>().map(Box::as_ref))
            })
            .map(|found| found as &dyn BackendDiagnostic)
    }

    /// Classifies this error without replacing or flattening the typed error.
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata;

    /// Produces a portable report without replacing the original typed error.
    fn diagnostic_report(&self) -> DiagnosticReport {
        self.diagnostic_metadata().diagnostic_report()
    }
}

impl BackendDiagnosticMetadata {
    /// Creates metadata for a backend failure.
    pub const fn new(code: &'static str, field: Option<&'static str>) -> Self {
        Self {
            code,
            field,
            guidance: None,
            classification: None,
            operation: None,
            capability: None,
            decision_source: None,
            native: None,
        }
    }

    /// Includes a portable failure category and an actionable owner-facing hint.
    pub const fn with_guidance(mut self, category: &'static str, hint: &'static str) -> Self {
        self.guidance = Some((category, hint));
        self
    }

    /// Returns the portable category and its owner guidance when available.
    pub const fn guidance(self) -> Option<(&'static str, &'static str)> {
        self.guidance
    }

    /// Adds a domain-owned classification without changing the legacy code
    /// or logical configuration field.
    pub const fn with_classification(
        mut self,
        code: &'static str,
        category: DiagnosticCategory,
        stage: DiagnosticStage,
        summary: &'static str,
        platform: Option<&'static str>,
    ) -> Self {
        self.classification = Some(DiagnosticClassification {
            code,
            category,
            stage,
            summary,
            platform,
        });
        self
    }

    /// Identifies the failed user-facing operation when known.
    pub const fn with_operation(mut self, operation: &'static str) -> Self {
        self.operation = Some(operation);
        self
    }

    /// Records a capability identified by the typed error.
    pub const fn with_capability(mut self, capability: BackendCapability) -> Self {
        self.capability = Some(capability);
        self
    }

    /// Records the source of a decision or observed failure. A native status
    /// alone is not a confirmed authorization cause.
    pub const fn with_decision_source(mut self, source: DiagnosticDecisionSource) -> Self {
        self.decision_source = Some(source);
        self
    }

    /// Attaches a native fact already carried by the typed error.
    pub const fn with_native_fact(mut self, fact: Option<NativeDiagnosticFact>) -> Self {
        self.native = fact;
        self
    }

    /// Returns an owned report. Unclassified metadata remains explicitly
    /// unknown rather than inferring a policy decision from a generic code.
    pub fn diagnostic_report(self) -> DiagnosticReport {
        let mut report = match self.classification {
            Some(classification) => {
                let mut report = DiagnosticReport::new(
                    classification.category,
                    classification.code,
                    classification.stage,
                    classification.summary,
                );
                report.platform = classification.platform.map(str::to_owned);
                report
            }
            None => DiagnosticReport::new(
                DiagnosticCategory::Internal,
                self.code,
                DiagnosticStage::Unknown,
                "A native operation failed. Its stage and authorization cause are unknown.",
            ),
        };
        report.field = self.field.map(str::to_owned);
        report.operation = self.operation.map(str::to_owned);
        report.resource = self.capability.map(|capability| DiagnosticResource {
            kind: DiagnosticResourceKind::Capability,
            value: Some(capability.diagnostic_name().to_owned()),
        });
        report.decision_source = self.decision_source;
        report.hint = self.guidance.map(|(_, hint)| hint.to_owned());
        report.native = self.native.into_iter().collect();
        report
    }

    /// Whether this metadata has an explicit report classification.
    pub const fn is_classified(self) -> bool {
        self.classification.is_some()
    }

    /// Returns the stable diagnostic code.
    pub const fn code(self) -> &'static str {
        self.code
    }

    /// Returns the portable configuration field associated with the failure.
    pub const fn field(self) -> Option<&'static str> {
        self.field
    }
}

impl BackendDiagnostic for BackendContractError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        use DiagnosticCategory as Category;
        let (code, category, field, operation, summary) = match self {
            Self::UnsupportedCapability { .. } => (
                "backend_unsupported_capability",
                Category::Unsupported,
                Some("capability"),
                "prepare",
                "The backend does not advertise a capability required by the prepared request.",
            ),
            Self::CommandEnvironmentMismatch => (
                "backend_command_environment_mismatch",
                Category::Configuration,
                Some("command.environment"),
                "prepare",
                "The command environment and the composed environment request differ.",
            ),
            Self::InvalidRuntimeContext { .. } => (
                "backend_invalid_runtime_context",
                Category::Composition,
                None,
                "prepare",
                "The effective runtime context could not be constructed.",
            ),
            Self::EnvironmentPreparation { .. } => (
                "backend_environment_preparation_failed",
                Category::Composition,
                Some("command.environment"),
                "prepare_environment",
                "The environment could not be prepared from the effective policy.",
            ),
            Self::FilesystemEvaluation { .. } => (
                "backend_filesystem_evaluation_failed",
                Category::Composition,
                None,
                "evaluate_filesystem",
                "The filesystem policy could not be evaluated. A denial is not established by this error.",
            ),
            Self::WorkingDirectoryDenied { .. } => (
                "backend_working_directory_denied",
                Category::PolicyDenied,
                Some("command.working_directory"),
                "validate_working_directory",
                "The effective filesystem policy does not permit the working directory.",
            ),
            Self::WorkingDirectoryResolution { .. } => (
                "backend_working_directory_resolution_failed",
                Category::Configuration,
                Some("command.working_directory"),
                "resolve_working_directory",
                "A relative working directory could not be resolved because the runtime current directory is unavailable.",
            ),
            Self::MissingRuntimeCurrentDirectory => (
                "backend_missing_runtime_current_directory",
                Category::Configuration,
                Some("command.working_directory"),
                "resolve_working_directory",
                "The runtime current directory is required but was not supplied.",
            ),
            Self::NetworkEvaluation { .. } => (
                "backend_network_evaluation_failed",
                Category::Composition,
                None,
                "evaluate_network",
                "The network policy could not be evaluated. A denial is not established by this error.",
            ),
            Self::BackendIdentityMismatch => (
                "backend_identity_mismatch",
                Category::Internal,
                None,
                "validate_prepared_request",
                "The prepared request is associated with a different backend instance.",
            ),
            Self::BackendCapabilitiesMismatch => (
                "backend_capabilities_mismatch",
                Category::Internal,
                None,
                "validate_prepared_request",
                "Backend capabilities no longer match the prepared request.",
            ),
        };
        let metadata = BackendDiagnosticMetadata::new(code, field)
            .with_classification(code, category, DiagnosticStage::Prepare, summary, None)
            .with_operation(operation);
        if matches!(self, Self::WorkingDirectoryDenied { .. }) {
            metadata.with_decision_source(DiagnosticDecisionSource::CageforgePolicy)
        } else {
            metadata
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let mut report = self.diagnostic_metadata().diagnostic_report();
        report.resource = match self {
            Self::UnsupportedCapability { capability } => Some(DiagnosticResource {
                kind: DiagnosticResourceKind::Capability,
                value: Some(capability.diagnostic_name().to_owned()),
            }),
            Self::WorkingDirectoryDenied { path } | Self::WorkingDirectoryResolution { path } => {
                Some(DiagnosticResource {
                    kind: DiagnosticResourceKind::Path,
                    value: Some(path.display().to_string()),
                })
            }
            _ => None,
        };
        if matches!(self, Self::WorkingDirectoryDenied { .. }) {
            report.workload_state = Some(DiagnosticWorkloadState::NotCreated);
        }
        match self {
            Self::InvalidRuntimeContext { source }
            | Self::EnvironmentPreparation { source }
            | Self::FilesystemEvaluation { source }
            | Self::NetworkEvaluation { source } => report.with_cause(&source.diagnostic_report()),
            _ => report,
        }
    }
}

impl BackendDiagnostic for PathResolutionError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        BackendDiagnosticMetadata::new(self.diagnostic_code(), None)
            .with_classification(
                self.diagnostic_code(),
                DiagnosticCategory::Configuration,
                DiagnosticStage::ConfigResolve,
                self.diagnostic_summary(),
                None,
            )
            .with_operation("resolve_path")
    }
}

impl BackendDiagnostic for CommandError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let value = self.diagnostic_metadata();
        BackendDiagnosticMetadata::new(value.code, value.field)
            .with_classification(
                value.code,
                DiagnosticCategory::Configuration,
                DiagnosticStage::ConfigResolve,
                value.summary,
                None,
            )
            .with_operation(value.operation)
    }
}

impl BackendDiagnostic for PolicyError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let value = self.diagnostic_metadata();
        let category = if value.unsupported {
            DiagnosticCategory::Unsupported
        } else {
            DiagnosticCategory::Configuration
        };
        BackendDiagnosticMetadata::new(value.code, None)
            .with_classification(
                value.code,
                category,
                DiagnosticStage::ConfigResolve,
                value.summary,
                None,
            )
            .with_operation(value.operation)
    }
}

impl BackendDiagnostic for CompositionError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let value = self.diagnostic_metadata();
        let category = if value.policy_denied {
            DiagnosticCategory::PolicyDenied
        } else {
            DiagnosticCategory::Composition
        };
        let report = BackendDiagnosticMetadata::new(value.code, None)
            .with_classification(
                value.code,
                category,
                DiagnosticStage::Compose,
                value.summary,
                None,
            )
            .with_operation(value.operation);
        if value.policy_denied {
            report.with_decision_source(DiagnosticDecisionSource::CageforgePolicy)
        } else {
            report
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let report = BackendDiagnostic::diagnostic_metadata(self).diagnostic_report();
        match self {
            Self::InvalidRequestedPolicy { source }
            | Self::InvalidCeiling { source }
            | Self::InvalidPathContext { source }
            | Self::PolicyEvaluation { source, .. } => {
                report.with_cause(&source.diagnostic_report())
            }
            Self::EnvironmentApplication { source } => {
                report.with_cause(&source.diagnostic_report())
            }
            _ => report,
        }
    }
}

impl BackendDiagnostic for ProcessAccessError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        use DiagnosticCategory as Category;
        use DiagnosticStage as Stage;
        let (code, category, stage, operation, summary) = match self {
            Self::ProcessClosed => (
                "process_handle_closed",
                Category::Runtime,
                Stage::Unknown,
                "access_process",
                "The sandbox process handle is closed.",
            ),
            Self::RuntimeStateUnavailable => (
                "process_runtime_state_unavailable",
                Category::Internal,
                Stage::Unknown,
                "access_runtime",
                "The sandbox runtime state is unavailable.",
            ),
            Self::ProcessStateUnavailable => (
                "process_state_unavailable",
                Category::Internal,
                Stage::Unknown,
                "access_process",
                "The sandbox process state is unavailable.",
            ),
            Self::StreamStateUnavailable => (
                "stream_state_unavailable",
                Category::Internal,
                Stage::Run,
                "access_stream",
                "The standard stream state is unavailable.",
            ),
            Self::StreamUnavailable => (
                "stream_unavailable",
                Category::Stream,
                Stage::Run,
                "access_stream",
                "The requested standard stream is unavailable. It may not be piped, may be closed, or may be in use.",
            ),
            Self::StreamDirectionUnsupported => (
                "stream_direction_unsupported",
                Category::Stream,
                Stage::Run,
                "access_stream",
                "The requested standard stream does not support this operation.",
            ),
            Self::InvalidReadSize => (
                "stream_invalid_read_size",
                Category::Stream,
                Stage::Run,
                "read_stream",
                "The requested read size is outside the supported bounds.",
            ),
            Self::ReadFailed { .. } => (
                "stream_read_failed",
                Category::Stream,
                Stage::Run,
                "read_stream",
                "Reading the standard stream failed. The exact cause is not established.",
            ),
            Self::WriteFailed { .. } => (
                "stream_write_failed",
                Category::Stream,
                Stage::Run,
                "write_stream",
                "Writing the standard stream failed. The exact cause is not established.",
            ),
        };
        let metadata = BackendDiagnosticMetadata::new(code, None)
            .with_classification(code, category, stage, summary, None)
            .with_operation(operation);
        let raw = match self {
            Self::ReadFailed { source } | Self::WriteFailed { source } => source.raw_os_error(),
            _ => None,
        };
        if let Some(code) = raw {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let fact = NativeDiagnosticFact::Errno { code, api: None };
            #[cfg(target_os = "windows")]
            let fact = NativeDiagnosticFact::Win32 {
                code: code as u32,
                api: None,
            };
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            let fact = NativeDiagnosticFact::Unclassified { code: code as u32 };
            metadata
                .with_decision_source(DiagnosticDecisionSource::Os)
                .with_native_fact(Some(fact))
        } else {
            metadata
        }
    }
}
