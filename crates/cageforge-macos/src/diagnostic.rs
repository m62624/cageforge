// SPDX-License-Identifier: Apache-2.0

//! macOS-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticStage as Stage,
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
                "macos_invalid_executable_root",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is invalid or unavailable.",
                Some("macos"),
            ),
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
            ),
            Self::ProgramRequiresRead { .. } => BackendDiagnosticMetadata::new(
                "macos_program_requires_read",
                Some("command.program"),
            )
            .with_classification(
                "macos_program_requires_read",
                Category::PolicyDenied,
                Stage::Prepare,
                "The executable was rejected by the effective read policy.",
                Some("macos"),
            ),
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
}

impl BackendDiagnostic for MacosBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::Filesystem(error) => error.diagnostic_metadata(),
            Self::ProcessStart { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_process_start", Category::Launch, Stage::Spawn, "The macOS execution process could not be started. The exact authorization cause is not established.", Some("macos"))
            },
            Self::ProcessWait { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_process_wait", Category::Runtime, Stage::Wait, "The macOS backend could not obtain the workload outcome.", Some("macos"))
            },
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_process_timed_out", Category::Timeout, Stage::Wait, "The workload exceeded its deadline.", Some("macos"))
            },
            Self::BoundaryTerminationUnconfirmed { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_boundary_termination_unconfirmed", Category::Cleanup, Stage::Cleanup, "The macOS boundary could not confirm termination or complete cleanup.", Some("macos"))
            },
            Self::UnsupportedCapability { .. } => {
                BackendDiagnosticMetadata::new("macos_native_error", None)
                    .with_classification("macos_unsupported_capability", Category::Unsupported, Stage::Prepare, "The macOS backend cannot enforce a required capability.", Some("macos"))
            },
            // Explicit generic fallback pending detailed source classification.
            Self::Helper { .. } |
            Self::Contract { .. } |
            Self::Network { .. } |
            Self::SeatbeltProfile { .. } |
            Self::ParentDeathChannel { .. } |
            Self::BoundaryOwnedByRecovery { .. } |
            Self::TimeoutWatchdogSetup { .. } |
            Self::TimeoutWatchdogPanicked { .. } |
            Self::TimeoutWatchdogLockPoisoned { .. } |
            Self::TimeoutOutOfRange { .. } |
            Self::ProcessGroup { .. } |
            Self::VersionedProcessSignallingUnavailable { .. } |
            Self::ProcessGroupPidOutOfRange { .. } |
            Self::ProcessGroupIdInvalid { .. } |
            Self::EnvironmentPreparation { .. } |
            Self::SeatbeltExecutable { .. } |
            Self::SeatbeltExecutableSymlink { .. } |
            Self::SeatbeltExecutableNotRegular { .. } => BackendDiagnosticMetadata::new("macos_native_error", None),
        }
    }
}
