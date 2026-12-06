// SPDX-License-Identifier: Apache-2.0

//! Linux-specific classification of typed native errors.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage as Stage, NativeDiagnosticFact,
};

use crate::error::LinuxBackendError;
use crate::{
    LinuxBackendConfigError, LinuxHelperRuntimeFailureKind, LinuxHelperSetupFailureKind,
    SetupHandshakeError,
};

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
            // The legacy metadata of the contract wrapper stays stable;
            // the full report delegates to the owning portable error.
            Self::Contract { .. } => BackendDiagnosticMetadata::new("linux_native_error", None),
            Self::BubblewrapOpenFailed { source, .. } => linux_io_report("linux_bubblewrap_open_failed", Category::Setup, Stage::Prepare, "open_launcher", "The installed Linux launcher could not be opened.", source),
            Self::BubblewrapMetadataFailed { source, .. } => linux_io_report("linux_bubblewrap_metadata_failed", Category::Setup, Stage::Prepare, "inspect_launcher", "The installed Linux launcher could not be inspected.", source),
            Self::BubblewrapIdentityFailed { source, .. } => linux_io_report("linux_bubblewrap_identity_failed", Category::Setup, Stage::Prepare, "inspect_launcher", "The installed Linux launcher identity could not be verified.", source),
            Self::BubblewrapCanonicalizeFailed { source, .. } => linux_io_report("linux_bubblewrap_canonicalize_failed", Category::Setup, Stage::Prepare, "resolve_launcher", "The installed Linux launcher path could not be resolved.", source),
            Self::BubblewrapDigestUnavailable { .. } => linux_report("linux_bubblewrap_digest_unavailable", Category::Setup, Stage::Prepare, "verify_launcher", "The required launcher integrity metadata is unavailable."),
            Self::BubblewrapDigestReadFailed { source, .. } => linux_io_report("linux_bubblewrap_digest_read_failed", Category::Setup, Stage::Prepare, "verify_launcher", "The launcher integrity metadata could not be read.", source),
            Self::BubblewrapDigestMismatch { .. } => linux_report("linux_bubblewrap_digest_mismatch", Category::Setup, Stage::Prepare, "verify_launcher", "The installed launcher failed integrity verification."),
            Self::BubblewrapChanged { .. } => linux_report("linux_bubblewrap_changed", Category::Setup, Stage::Prepare, "verify_launcher", "The installed launcher changed during validation."),
            Self::ExecutableSnapshotFailed { source, .. } => linux_io_report("linux_executable_snapshot_failed", Category::Setup, Stage::Prepare, "prepare_launcher", "A required executable could not be prepared.", source),
            Self::ResourceDirectoryUnavailable { .. } => linux_report("linux_resource_directory_unavailable", Category::Setup, Stage::Prepare, "locate_resources", "The required Linux resource directory is unavailable."),
            Self::ResourceDirectoryCanonicalizeFailed { source, .. } => linux_io_report("linux_resource_directory_canonicalize_failed", Category::Setup, Stage::Prepare, "locate_resources", "The required Linux resource directory could not be resolved.", source),
            Self::BundledBubblewrapMaterialization { source, .. } => linux_io_report("linux_bundled_bubblewrap_materialization", Category::Setup, Stage::Prepare, "prepare_launcher", "The packaged Linux launcher could not be prepared.", source),
            Self::BubblewrapHashFailed { source, .. } => linux_io_report("linux_bubblewrap_hash_failed", Category::Setup, Stage::Prepare, "verify_launcher", "The launcher integrity check could not be completed.", source),
            Self::HardeningHelperPathCollision { .. } => linux_report("linux_hardening_helper_path_collision", Category::Configuration, Stage::Prepare, "validate_executable", "The requested executable conflicts with a reserved backend resource."),
            Self::BubblewrapIncompatible { .. } => linux_report("linux_bubblewrap_incompatible", Category::Unsupported, Stage::Prepare, "verify_launcher", "The installed launcher is incompatible with this Cageforge build."),
            Self::BubblewrapProbeFailed { source, .. } => linux_io_report("linux_bubblewrap_probe_failed", Category::Setup, Stage::Prepare, "verify_launcher", "A launcher compatibility check could not be completed.", source),
            Self::BubblewrapProbeTimedOut { .. } => linux_report("linux_bubblewrap_probe_timed_out", Category::Timeout, Stage::Prepare, "verify_launcher", "A launcher compatibility check exceeded its deadline."),
            Self::BubblewrapProbeOutputLimitExceeded { .. } => linux_report("linux_bubblewrap_probe_output_limit_exceeded", Category::Limit, Stage::Prepare, "verify_launcher", "A launcher compatibility check exceeded its output limit."),
            Self::BubblewrapProbePipeMissing { .. } => linux_report("linux_bubblewrap_probe_pipe_missing", Category::Setup, Stage::Prepare, "verify_launcher", "A required launcher compatibility-check stream is unavailable."),
            Self::NamespaceUnavailable { .. } => linux_report("linux_namespace_unavailable", Category::Setup, Stage::Prepare, "prepare_boundary", "A required Linux isolation feature is unavailable."),
            Self::CapabilityDropUnavailable { .. } => linux_report("linux_capability_drop_unavailable", Category::Setup, Stage::Prepare, "prepare_boundary", "A required Linux isolation feature is unavailable."),
            Self::NestedUserNamespaceIsolationUnavailable { .. } => linux_report("linux_nested_user_namespace_isolation_unavailable", Category::Setup, Stage::Prepare, "prepare_boundary", "A required Linux isolation feature is unavailable."),
            Self::ProcMountUnavailable { .. } => linux_report("linux_proc_mount_unavailable", Category::Setup, Stage::Prepare, "prepare_boundary", "A required Linux isolation feature is unavailable."),
            Self::UnsupportedSeccompArchitecture { .. } => linux_report("linux_unsupported_seccomp_architecture", Category::Unsupported, Stage::Prepare, "prepare_boundary", "The current architecture is unsupported by this backend."),
            Self::FilesystemLoweringFailed { .. } => linux_report("linux_filesystem_lowering_failed", Category::Composition, Stage::Prepare, "prepare_filesystem", "The requested filesystem policy could not be prepared safely."),
            Self::NetworkLoweringFailed { .. } => linux_report("linux_network_lowering_failed", Category::Composition, Stage::Prepare, "prepare_network", "The requested network policy could not be prepared safely."),
            Self::UnsupportedNetworkCombination { .. } => linux_report("linux_unsupported_network_combination", Category::Unsupported, Stage::Prepare, "prepare_network", "The requested network settings are not supported together."),
            Self::NetworkGatewayInitialization { .. } => linux_report("linux_network_gateway_initialization", Category::Setup, Stage::Prepare, "initialize_gateway", "The network gateway could not be initialized."),
            Self::LocalIpcFrame { .. } => linux_report("linux_local_ipc_frame", Category::Setup, Stage::Prepare, "prepare_local_ipc", "The requested local IPC configuration could not be prepared."),
            Self::NetworkBridgeTokenGeneration { source } => linux_errno_report("linux_network_bridge_token_generation", Category::Setup, Stage::Prepare, "prepare_gateway", "The network gateway could not be prepared.", source.raw_os_error()),
            Self::NetworkGatewaySetup { .. } => linux_report("linux_network_gateway_setup", Category::Setup, Stage::Prepare, "prepare_gateway", "The network gateway could not be prepared."),
            Self::NetworkGatewayRuntimeFailed { .. } => linux_report("linux_network_gateway_runtime_failed", Category::Runtime, Stage::Run, "run_gateway", "The network gateway failed during execution."),
            Self::UnsafeGlobScan { .. } => linux_report("linux_unsafe_glob_scan", Category::Composition, Stage::Prepare, "prepare_filesystem", "A filesystem pattern could not be safely evaluated."),
            Self::GlobScanFailed { source, .. } => linux_io_report("linux_glob_scan_failed", Category::Setup, Stage::Prepare, "prepare_filesystem", "A filesystem pattern could not be evaluated because a required filesystem operation failed.", source),
            Self::GlobMatchLimitExceeded { .. } => linux_report("linux_glob_match_limit_exceeded", Category::Limit, Stage::Prepare, "prepare_filesystem", "A filesystem pattern exceeded the supported preparation limit."),
            Self::GlobScanEntryLimitExceeded { .. } => linux_report("linux_glob_scan_entry_limit_exceeded", Category::Limit, Stage::Prepare, "prepare_filesystem", "A filesystem pattern exceeded the supported preparation limit."),
            Self::PolicyLoweringMismatch { .. } => linux_report("linux_policy_lowering_mismatch", Category::Internal, Stage::Prepare, "prepare_filesystem", "The backend could not validate the prepared filesystem policy."),
            Self::SetupLockFailed { source, .. } => linux_io_report("linux_setup_lock_failed", Category::Setup, Stage::Prepare, "prepare_boundary", "The Linux backend could not acquire its setup resource.", source),
            Self::SetupLockTimeout { .. } => linux_report("linux_setup_lock_timeout", Category::Timeout, Stage::Prepare, "prepare_boundary", "The Linux backend setup operation exceeded its deadline."),
            Self::UnsafeSetupLock { .. } => linux_report("linux_unsafe_setup_lock", Category::Setup, Stage::Prepare, "prepare_boundary", "The Linux backend could not validate a required setup resource."),
            Self::SyntheticMountTargetFailed { source, .. } => linux_io_report("linux_synthetic_mount_target_failed", Category::Runtime, Stage::Unknown, "manage_boundary", "A required filesystem resource could not be prepared or cleaned up.", source),
            Self::SyntheticMountTargetChanged { .. } => linux_report("linux_synthetic_mount_target_changed", Category::Cleanup, Stage::Cleanup, "cleanup_boundary", "A filesystem resource could not be safely cleaned up."),
            Self::ProtectedPathAppearedBeforeLaunch { .. } => linux_report("linux_protected_path_appeared_before_launch", Category::Setup, Stage::Prepare, "prepare_filesystem", "A filesystem safety check failed before launch."),
            Self::ProtectedPathCreated { .. } => linux_report("linux_protected_path_created", Category::Runtime, Stage::Run, "run_workload", "A filesystem safety check failed during execution."),
            Self::ProtectedPathChanged { .. } => linux_report("linux_protected_path_changed", Category::Cleanup, Stage::Cleanup, "cleanup_boundary", "A filesystem resource could not be safely cleaned up."),
            Self::ProtectedPathMonitorSetupFailed { source, .. } => linux_io_report("linux_protected_path_monitor_setup_failed", Category::Setup, Stage::Prepare, "prepare_boundary", "A required monitoring operation could not be started.", source),
            Self::ProtectedPathMonitorFailed { source, .. } => linux_io_report("linux_protected_path_monitor_failed", Category::Runtime, Stage::Run, "run_workload", "A required monitoring operation failed.", source),
            Self::ProtectedPathMonitorPanicked { .. } => linux_report("linux_protected_path_monitor_panicked", Category::Internal, Stage::Run, "run_workload", "A required monitoring operation failed."),
            Self::SetupHandshakeFailed { source: SetupHandshakeError::HelperRejected { failure }, .. } => linux_errno_report("linux_setup_handshake_failed", Category::Setup, Stage::Spawn, "start_boundary", "The Linux boundary did not complete launch preparation.", failure.raw_os_error()),
            Self::SetupHandshakeFailed { .. } => linux_report("linux_setup_handshake_failed", Category::Setup, Stage::Spawn, "start_boundary", "The Linux boundary did not complete launch preparation."),
            Self::CommandStatusFailed { .. } => linux_report("linux_command_status_failed", Category::Runtime, Stage::Wait, "wait_process", "The workload outcome could not be received."),
            Self::HardeningHelperRuntimeFailed { failure } => {
                let (operation, summary) = match failure.kind() {
                    LinuxHelperRuntimeFailureKind::CommandStart => ("create_process", "After completing launch preparation, the Linux execution helper could not start the requested program."),
                    LinuxHelperRuntimeFailureKind::CommandWait => ("wait_process", "The Linux execution helper could not obtain the requested program's exit status."),
                    LinuxHelperRuntimeFailureKind::TraceSupervision => ("supervise_process", "The Linux execution helper reported a process supervision failure."),
                };
                linux_errno_report("linux_hardening_helper_runtime_failed", Category::Runtime, Stage::Run, operation, summary, failure.raw_os_error())
            }
            Self::ProcessDescriptorMappingCollision { .. } => linux_report("linux_process_descriptor_mapping_collision", Category::Internal, Stage::Prepare, "prepare_process", "The process could not be prepared safely."),
            Self::ProcessDescriptorRangeExhausted { .. } => linux_report("linux_process_descriptor_range_exhausted", Category::Limit, Stage::Prepare, "prepare_process", "The process preparation exceeded an operating-system resource limit."),
            Self::EnvironmentPreparationFailed { .. } => linux_report("linux_environment_preparation_failed", Category::Composition, Stage::Prepare, "prepare_environment", "The workload environment could not be prepared."),
            Self::TimeoutWatchdogSetupFailed { source, .. } => linux_io_report("linux_timeout_watchdog_setup_failed", Category::Setup, Stage::Prepare, "prepare_timeout", "The workload timeout could not be prepared.", source),
            Self::TimeoutPidOutOfRange { .. } => linux_report("linux_timeout_pid_out_of_range", Category::Unsupported, Stage::Prepare, "prepare_timeout", "The workload timeout could not be represented by this backend."),
            Self::TimeoutWatchdogFailed { source, .. } => linux_io_report("linux_timeout_watchdog_failed", Category::Runtime, Stage::Run, "enforce_timeout", "The workload timeout operation failed.", source),
            Self::TimeoutWatchdogPanicked { .. } => linux_report("linux_timeout_watchdog_panicked", Category::Internal, Stage::Run, "enforce_timeout", "The workload timeout operation failed."),
            Self::ProcessWaitFailed { source, .. } => linux_io_report("linux_process_wait_failed", Category::Runtime, Stage::Wait, "wait_process", "The Linux backend could not obtain the workload outcome.", source),
            Self::BoundaryOwnedByRecovery { .. } => linux_report("linux_boundary_owned_by_recovery", Category::Cleanup, Stage::Cleanup, "cleanup_boundary", "The workload boundary is no longer controllable through this handle."),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::Contract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("linux".to_owned());
            report
        } else {
            let mut report = self.diagnostic_metadata().diagnostic_report();
            // Preserve numeric I/O facts from typed sources, without parsing
            // error text or treating a status as an authorization decision.
            if report.native.is_empty() {
                let mut source = std::error::Error::source(self);
                for _ in 0..8 {
                    let Some(error) = source else { break };
                    if let Some(code) = error
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::raw_os_error)
                    {
                        report
                            .native
                            .push(NativeDiagnosticFact::Errno { code, api: None });
                        report.decision_source = Some(DiagnosticDecisionSource::Os);
                        break;
                    }
                    source = error.source();
                }
            }
            match self {
                Self::EnvironmentPreparationFailed { source } => {
                    report.with_cause(&source.diagnostic_report())
                }
                Self::SetupHandshakeFailed {
                    source: SetupHandshakeError::HelperRejected { failure },
                    ..
                } if failure.kind() == LinuxHelperSetupFailureKind::CommandStart => {
                    report.with_cause(&command_start_cause(failure.raw_os_error()))
                }
                Self::HardeningHelperRuntimeFailed { failure }
                    if failure.kind() == LinuxHelperRuntimeFailureKind::CommandStart =>
                {
                    report.with_cause(&command_start_cause(failure.raw_os_error()))
                }
                _ => report,
            }
        }
    }
}

impl BackendDiagnostic for LinuxBackendConfigError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::ZeroDefaultTimeout => linux_report(
                "linux_config_zero_default_timeout",
                Category::Configuration,
                Stage::ConfigLoad,
                "validate_backend_config",
                "The default workload timeout must be positive.",
            ),
        }
    }
}

fn command_start_cause(errno: Option<i32>) -> DiagnosticReport {
    linux_errno_report(
        "linux_helper_command_start_failed",
        Category::Launch,
        Stage::Spawn,
        "create_process",
        "The requested program could not be started. The exact authorization cause is not established.",
        errno,
    ).diagnostic_report()
}

fn linux_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
) -> BackendDiagnosticMetadata {
    BackendDiagnosticMetadata::new("linux_native_error", None)
        .with_classification(code, category, stage, summary, Some("linux"))
        .with_operation(operation)
        .with_decision_source(DiagnosticDecisionSource::Unknown)
}

fn linux_io_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
    source: &std::io::Error,
) -> BackendDiagnosticMetadata {
    linux_errno_report(
        code,
        category,
        stage,
        operation,
        summary,
        source.raw_os_error(),
    )
}

fn linux_errno_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
    errno: Option<i32>,
) -> BackendDiagnosticMetadata {
    let metadata = linux_report(code, category, stage, operation, summary);
    match errno {
        Some(code) => metadata
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None })),
        None => metadata,
    }
}
