// SPDX-License-Identifier: Apache-2.0

//! Linux-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage as Stage, NativeDiagnosticFact,
};

use crate::error::LinuxBackendError;

impl BackendDiagnostic for LinuxBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::BubblewrapUnavailable { .. } => {
                BackendDiagnosticMetadata::new("linux_native_error", None)
                    .with_classification("linux_bubblewrap_unavailable", Category::Setup, Stage::Prepare, "The native Linux launcher could not be prepared. No authorization cause is established by this error.", Some("linux"))
            },
            Self::HardeningHelperUnavailable { .. } => {
                BackendDiagnosticMetadata::new("linux_native_error", None)
                    .with_classification("linux_hardening_helper_unavailable", Category::Setup, Stage::Prepare, "The native Linux launcher could not be prepared. No authorization cause is established by this error.", Some("linux"))
            },
            Self::UnsupportedCapability { capability } => {
                BackendDiagnosticMetadata::new("linux_unsupported_capability", Some("capability"))
                    .with_classification("linux_unsupported_capability", Category::Unsupported, Stage::Prepare, "The Linux backend cannot enforce a required capability.", Some("linux"))
                    .with_capability(*capability)
            },
            Self::ProcessSpawnFailed { source } => {
                let metadata = BackendDiagnosticMetadata::new("linux_native_error", None)
                    .with_classification(
                        "linux_process_spawn_failed",
                        Category::Launch,
                        Stage::Spawn,
                        "The Linux backend could not start a process. The requested object and exact authorization cause are not established.",
                        Some("linux"),
                    )
                    .with_operation("create_process");
                if let Some(code) = source.raw_os_error() {
                    metadata.with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None }))
                } else {
                    metadata
                }
            },
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new("linux_native_error", None)
                    .with_classification("linux_process_timed_out", Category::Timeout, Stage::Wait, "The workload exceeded its deadline.", Some("linux"))
            },
            Self::BoundaryTerminationUnconfirmed { .. } => {
                BackendDiagnosticMetadata::new("linux_native_error", None)
                    .with_classification("linux_boundary_termination_unconfirmed", Category::Cleanup, Stage::Cleanup, "The Linux boundary could not confirm termination or complete cleanup.", Some("linux"))
            },
            // Explicit generic fallback pending detailed source classification.
            Self::Contract { .. } |
            Self::BubblewrapOpenFailed { .. } |
            Self::BubblewrapMetadataFailed { .. } |
            Self::BubblewrapIdentityFailed { .. } |
            Self::BubblewrapCanonicalizeFailed { .. } |
            Self::BubblewrapDigestUnavailable { .. } |
            Self::BubblewrapDigestReadFailed { .. } |
            Self::BubblewrapDigestMismatch { .. } |
            Self::BubblewrapChanged { .. } |
            Self::ExecutableSnapshotFailed { .. } |
            Self::ResourceDirectoryUnavailable { .. } |
            Self::ResourceDirectoryCanonicalizeFailed { .. } |
            Self::BundledBubblewrapMaterialization { .. } |
            Self::BubblewrapHashFailed { .. } |
            Self::HardeningHelperPathCollision { .. } |
            Self::BubblewrapIncompatible { .. } |
            Self::BubblewrapProbeFailed { .. } |
            Self::BubblewrapProbeTimedOut { .. } |
            Self::BubblewrapProbeOutputLimitExceeded { .. } |
            Self::BubblewrapProbePipeMissing { .. } |
            Self::NamespaceUnavailable { .. } |
            Self::CapabilityDropUnavailable { .. } |
            Self::NestedUserNamespaceIsolationUnavailable { .. } |
            Self::ProcMountUnavailable { .. } |
            Self::UnsupportedSeccompArchitecture { .. } |
            Self::FilesystemLoweringFailed { .. } |
            Self::NetworkLoweringFailed { .. } |
            Self::UnsupportedNetworkCombination { .. } |
            Self::NetworkGatewayInitialization { .. } |
            Self::LocalIpcFrame { .. } |
            Self::NetworkBridgeTokenGeneration { .. } |
            Self::NetworkGatewaySetup { .. } |
            Self::NetworkGatewayRuntimeFailed { .. } |
            Self::UnsafeGlobScan { .. } |
            Self::GlobScanFailed { .. } |
            Self::GlobMatchLimitExceeded { .. } |
            Self::GlobScanEntryLimitExceeded { .. } |
            Self::PolicyLoweringMismatch { .. } |
            Self::SetupLockFailed { .. } |
            Self::SetupLockTimeout { .. } |
            Self::UnsafeSetupLock { .. } |
            Self::SyntheticMountTargetFailed { .. } |
            Self::SyntheticMountTargetChanged { .. } |
            Self::ProtectedPathAppearedBeforeLaunch { .. } |
            Self::ProtectedPathCreated { .. } |
            Self::ProtectedPathChanged { .. } |
            Self::ProtectedPathMonitorSetupFailed { .. } |
            Self::ProtectedPathMonitorFailed { .. } |
            Self::ProtectedPathMonitorPanicked { .. } |
            Self::SetupHandshakeFailed { .. } |
            Self::CommandStatusFailed { .. } |
            Self::HardeningHelperRuntimeFailed { .. } |
            Self::ProcessDescriptorMappingCollision { .. } |
            Self::ProcessDescriptorRangeExhausted { .. } |
            Self::EnvironmentPreparationFailed { .. } |
            Self::TimeoutWatchdogSetupFailed { .. } |
            Self::TimeoutPidOutOfRange { .. } |
            Self::TimeoutWatchdogFailed { .. } |
            Self::TimeoutWatchdogPanicked { .. } |
            Self::ProcessWaitFailed { .. } |
            Self::BoundaryOwnedByRecovery { .. } => BackendDiagnosticMetadata::new("linux_native_error", None),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::Contract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("linux".to_owned());
            report
        } else {
            self.diagnostic_metadata().diagnostic_report()
        }
    }
}
