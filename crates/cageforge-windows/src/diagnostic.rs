// SPDX-License-Identifier: Apache-2.0

//! Windows-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage as Stage, NativeDiagnosticFact,
};

use crate::WindowsRunnerFailureStage;
use crate::error::WindowsBackendError;

impl BackendDiagnostic for WindowsBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::UnsupportedCapability { capability } => {
                BackendDiagnosticMetadata::new("windows_unsupported_capability", Some("capability"))
                    .with_classification("windows_unsupported_capability", Category::Unsupported, Stage::Prepare, "The Windows backend cannot enforce a required capability.", Some("windows"))
                    .with_capability(*capability)
            },
            Self::RunnerLaunch { .. } => {
                BackendDiagnosticMetadata::new("windows_native_error", None)
                    .with_classification("windows_runner_launch", Category::Launch, Stage::Spawn, "The Windows command runner could not be started. The exact authorization cause is not established.", Some("windows"))
            },
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new("windows_native_error", None)
                    .with_classification("windows_process_timed_out", Category::Timeout, Stage::Wait, "The workload exceeded its deadline.", Some("windows"))
            },
            Self::RunnerFailure { stage, native_code, .. } => {
                use WindowsRunnerFailureStage as RunnerStage;
                let (code, category, phase, operation, summary) = match stage {
                    RunnerStage::Authentication | RunnerStage::Request | RunnerStage::Token | RunnerStage::Job => (
                        "windows_runner_setup_failed", Category::Setup, Stage::Spawn, "prepare_launch",
                        "Windows launch preparation failed. The exact authorization cause is not established.",
                    ),
                    RunnerStage::Process => (
                        "windows_process_creation_failed", Category::Launch, Stage::Spawn, "create_process",
                        "Windows process creation failed. The requested object and exact authorization cause are not established.",
                    ),
                    RunnerStage::Wait => (
                        "windows_runner_wait_failed", Category::Runtime, Stage::Wait, "wait_process",
                        "Windows could not obtain the workload outcome. The exact cause is not established.",
                    ),
                    RunnerStage::Termination => (
                        "windows_runner_cleanup_failed", Category::Cleanup, Stage::Cleanup, "terminate_process",
                        "Windows could not complete workload termination. The exact cause is not established.",
                    ),
                };
                let metadata = BackendDiagnosticMetadata::new("windows_native_error", None)
                    .with_classification(code, category, phase, summary, Some("windows"))
                    .with_operation(operation);
                if let Some(code) = native_code {
                    metadata.with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Win32 { code: *code, api: None }))
                } else {
                    metadata
                }
            },
            // Explicit generic fallback pending detailed source classification.
            Self::BackendContract { .. } |
            Self::Setup { .. } |
            Self::FilesystemShape { .. } |
            Self::NetworkCombination { .. } |
            Self::NetworkGateway { .. } |
            Self::NetworkRuntime { .. } |
            Self::LocalIpcEnforcement { .. } |
            Self::InvalidLoweringModes { .. } |
            Self::EnvironmentPreparation { .. } |
            Self::RequestEncoding { .. } |
            Self::FilesystemPlanning { .. } |
            Self::FilesystemEnforcement { .. } |
            Self::RunnerProtocol { .. } |
            Self::StandardStream { .. } |
            Self::RunnerBoundary { .. } |
            Self::RunnerDispatcherStart { .. } |
            Self::TimeoutWatchdogStart { .. } |
            Self::RunnerLifecycle { .. } => BackendDiagnosticMetadata::new("windows_native_error", None),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("windows".to_owned());
            report
        } else {
            self.diagnostic_metadata().diagnostic_report()
        }
    }
}
