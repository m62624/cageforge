// SPDX-License-Identifier: Apache-2.0

//! macOS-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticResource, DiagnosticResourceKind,
    DiagnosticStage as Stage, DiagnosticWorkloadState, NativeDiagnosticFact,
};

use crate::error::{MacosBackendError, MacosFilesystemError};

impl BackendDiagnostic for MacosFilesystemError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::ExecutableRootMissing { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_invalid_executable_root",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is invalid or unavailable.",
                Some("macos"),
            ),
            Self::ExecutableRootNotDirectory { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_invalid_executable_root",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is invalid or unavailable.",
                Some("macos"),
            ),
            Self::ExecutableRootNotReadable { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_executable_root_read_denied",
                Category::PolicyDenied,
                Stage::Prepare,
                "The effective filesystem policy does not permit reading the configured executable root.",
                Some("macos"),
            )
            .with_operation("validate_executable_root")
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            Self::InvalidExecutableRoot { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_invalid_executable_root",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is invalid or unavailable.",
                Some("macos"),
            ),
            Self::ProgramRequiresExecutableRoot { .. } => BackendDiagnosticMetadata::new(
                "macos_program_requires_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_program_requires_executable_root",
                Category::PolicyDenied,
                Stage::Prepare,
                "The executable was rejected by the effective executable-root policy.",
                Some("macos"),
            )
            .with_operation("validate_executable")
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            Self::ProgramRequiresRead { .. } => BackendDiagnosticMetadata::new(
                "macos_program_requires_read",
                Some("command.program"),
            )
            .with_classification(
                "macos_program_requires_read",
                Category::PolicyDenied,
                Stage::Prepare,
                "The effective filesystem policy does not permit reading the executable.",
                Some("macos"),
            )
            .with_operation("validate_executable")
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            // Explicit generic fallback pending detailed source classification.
            Self::BackendContract { .. }
            | Self::ExternalOwnership { .. }
            | Self::RequiredPathMissing { .. }
            | Self::Metadata { .. }
            | Self::Symlink { .. }
            | Self::ReadOnlyOutsideRoot { .. }
            | Self::InvalidScope { .. }
            | Self::GlobRootNotUtf8 { .. }
            | Self::GlobCanonicalPathNotUtf8 { .. }
            | Self::NonDenyGlob { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
            }
        }
    }
    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("macos".to_owned());
            return report;
        }
        let mut report = self.diagnostic_metadata().diagnostic_report();
        match self {
            Self::ProgramRequiresRead { path }
            | Self::ProgramRequiresExecutableRoot { path }
            | Self::ExecutableRootNotReadable { path } => {
                report.resource = Some(DiagnosticResource {
                    kind: DiagnosticResourceKind::Path,
                    value: Some(path.display().to_string()),
                });
                report.workload_state = Some(DiagnosticWorkloadState::NotCreated);
            }
            _ => {}
        }
        report
    }
}

impl BackendDiagnostic for MacosBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::Filesystem(error) => error.diagnostic_metadata(),
            Self::ProcessStart { source } => {
                let metadata = BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_process_start", Category::Launch, Stage::Spawn,
                        "The macOS execution process could not be started. The requested object and exact authorization cause are not established.", Some("macos"))
                    .with_operation("create_process");
                if let Some(code) = source.raw_os_error() {
                    metadata
                        .with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None }))
                } else {
                    metadata
                }
            }
            Self::ProcessWait { source } => {
                let metadata = BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_process_wait", Category::Runtime, Stage::Wait,
                        "The macOS backend could not obtain the workload outcome. The exact cause is not established.", Some("macos"))
                    .with_operation("wait_process");
                if let Some(code) = source.raw_os_error() {
                    metadata
                        .with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None }))
                } else {
                    metadata
                }
            }
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None).with_classification(
                    "macos_process_timed_out",
                    Category::Timeout,
                    Stage::Wait,
                    "The workload exceeded its deadline.",
                    Some("macos"),
                )
            }
            Self::BoundaryTerminationUnconfirmed { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None).with_classification(
                    "macos_boundary_termination_unconfirmed",
                    Category::Cleanup,
                    Stage::Cleanup,
                    "The macOS boundary could not confirm termination or complete cleanup.",
                    Some("macos"),
                )
            }
            Self::UnsupportedCapability { capability } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification(
                        "macos_unsupported_capability",
                        Category::Unsupported,
                        Stage::Prepare,
                        "The macOS backend cannot enforce a required capability.",
                        Some("macos"),
                    )
                    .with_capability(*capability)
            }
            // Explicit generic fallback pending detailed source classification.
            Self::Helper { .. }
            | Self::Contract { .. }
            | Self::Network { .. }
            | Self::SeatbeltProfile { .. }
            | Self::ParentDeathChannel { .. }
            | Self::BoundaryOwnedByRecovery { .. }
            | Self::TimeoutWatchdogSetup { .. }
            | Self::TimeoutWatchdogPanicked { .. }
            | Self::TimeoutWatchdogLockPoisoned { .. }
            | Self::TimeoutOutOfRange { .. }
            | Self::ProcessGroup { .. }
            | Self::VersionedProcessSignallingUnavailable { .. }
            | Self::ProcessGroupPidOutOfRange { .. }
            | Self::ProcessGroupIdInvalid { .. }
            | Self::EnvironmentPreparation { .. }
            | Self::SeatbeltExecutable { .. }
            | Self::SeatbeltExecutableSymlink { .. }
            | Self::SeatbeltExecutableNotRegular { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
            }
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        match self {
            Self::Filesystem(error) => error.diagnostic_report(),
            Self::Contract(error) => {
                let mut report = error.diagnostic_report();
                report.platform = Some("macos".to_owned());
                report
            }
            _ => self.diagnostic_metadata().diagnostic_report(),
        }
    }
}
