// SPDX-License-Identifier: Apache-2.0

//! Windows-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticStage as Stage,
};

use crate::error::WindowsBackendError;

impl BackendDiagnostic for WindowsBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::UnsupportedCapability { .. } => {
                BackendDiagnosticMetadata::new("windows_unsupported_capability", Some("capability"))
                    .with_classification("windows_unsupported_capability", Category::Unsupported, Stage::Prepare, "The Windows backend cannot enforce a required capability.", Some("windows"))
            },
            Self::RunnerLaunch { .. } => {
                BackendDiagnosticMetadata::new("windows_native_error", None)
                    .with_classification("windows_runner_launch", Category::Launch, Stage::Spawn, "The Windows command runner could not be started. The exact authorization cause is not established.", Some("windows"))
            },
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new("windows_native_error", None)
                    .with_classification("windows_process_timed_out", Category::Timeout, Stage::Wait, "The workload exceeded its deadline.", Some("windows"))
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
            Self::RunnerFailure { .. } |
            Self::RunnerDispatcherStart { .. } |
            Self::TimeoutWatchdogStart { .. } |
            Self::RunnerLifecycle { .. } => BackendDiagnosticMetadata::new("windows_native_error", None),
        }
    }
}
