// SPDX-License-Identifier: Apache-2.0

//! Typed Linux report fixtures; no native operations are performed.

use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;

use cageforge::{
    BackendDiagnostic, BubblewrapOrigin, ExecutableSnapshotOperation, FilesystemLoweringError,
    GlibcVersion, LinuxBackendError as Error, LinuxExecutable, LinuxHelperRuntimeFailure,
    LinuxHelperRuntimeFailureKind, LinuxNamespace, LocalIpcFrameError, NetworkCombinationError,
    NetworkGatewayRuntimeError, NetworkGatewaySetupError, NetworkLoweringError,
    PolicyLoweringExpectation, SetupHandshakeError, StatusFrameError,
};
use cageforge_cli::CliError;

use super::snapshot;

#[test]
fn linux_extended_report_codes_have_individual_snapshots() {
    let secret = "private-fixture-value";
    let path = || PathBuf::from(secret);
    let io = || std::io::Error::from_raw_os_error(5);
    for (name, error) in [
        (
            "linux_command_status_failed",
            Error::CommandStatusFailed {
                source: StatusFrameError::MissingFrame,
            },
        ),
        (
            "linux_hardening_helper_runtime_failed",
            Error::HardeningHelperRuntimeFailed {
                failure: LinuxHelperRuntimeFailure::new(
                    LinuxHelperRuntimeFailureKind::CommandWait,
                    Some(5),
                ),
            },
        ),
        (
            "linux_local_ipc_frame",
            Error::LocalIpcFrame(LocalIpcFrameError::Io {
                operation: "fixture",
                source: io(),
            }),
        ),
        (
            "linux_network_bridge_token_generation",
            Error::NetworkBridgeTokenGeneration {
                source: getrandom::Error::UNSUPPORTED,
            },
        ),
        (
            "linux_network_gateway_initialization",
            Error::NetworkGatewayInitialization {
                source: cageforge_network_proxy::GatewayError::ResolverInitialization {
                    source: io(),
                },
            },
        ),
        (
            "linux_network_gateway_setup",
            Error::NetworkGatewaySetup {
                source: NetworkGatewaySetupError::SocketPin {
                    path: path(),
                    source: io(),
                },
            },
        ),
        (
            "linux_setup_handshake_failed",
            Error::SetupHandshakeFailed {
                source: SetupHandshakeError::Io { source: io() },
                diagnostic: secret.to_owned(),
            },
        ),
        (
            "linux_boundary_owned_by_recovery",
            Error::BoundaryOwnedByRecovery,
        ),
        (
            "linux_bubblewrap_canonicalize_failed",
            Error::BubblewrapCanonicalizeFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_changed",
            Error::BubblewrapChanged { path: path() },
        ),
        (
            "linux_bubblewrap_digest_mismatch",
            Error::BubblewrapDigestMismatch {
                path: path(),
                expected: secret.to_owned(),
                actual: secret.to_owned(),
            },
        ),
        (
            "linux_bubblewrap_digest_read_failed",
            Error::BubblewrapDigestReadFailed {
                path: path(),
                manifest: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_digest_unavailable",
            Error::BubblewrapDigestUnavailable { path: path() },
        ),
        (
            "linux_bubblewrap_hash_failed",
            Error::BubblewrapHashFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_identity_failed",
            Error::BubblewrapIdentityFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_glibc_incompatible",
            Error::BubblewrapGlibcIncompatible {
                origin: BubblewrapOrigin::Bundled,
                required: GlibcVersion {
                    major: 2,
                    minor: 38,
                    patch: 0,
                },
                host: GlibcVersion {
                    major: 2,
                    minor: 35,
                    patch: 0,
                },
            },
        ),
        (
            "linux_bubblewrap_help_failed",
            Error::BubblewrapHelpFailed {
                origin: BubblewrapOrigin::System,
                status: std::process::ExitStatus::from_raw(127 << 8),
            },
        ),
        (
            "linux_bubblewrap_incompatible",
            Error::BubblewrapIncompatible {
                missing: Vec::new(),
            },
        ),
        (
            "linux_bubblewrap_metadata_failed",
            Error::BubblewrapMetadataFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_open_failed",
            Error::BubblewrapOpenFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_probe_failed",
            Error::BubblewrapProbeFailed {
                stage: "fixture",
                source: io(),
            },
        ),
        (
            "linux_bubblewrap_probe_output_limit_exceeded",
            Error::BubblewrapProbeOutputLimitExceeded {
                stage: "fixture",
                limit: 12,
            },
        ),
        (
            "linux_bubblewrap_probe_pipe_missing",
            Error::BubblewrapProbePipeMissing {
                stage: "fixture",
                stream: "fixture",
            },
        ),
        (
            "linux_bubblewrap_probe_timed_out",
            Error::BubblewrapProbeTimedOut { stage: "fixture" },
        ),
        (
            "linux_bundled_bubblewrap_materialization",
            Error::BundledBubblewrapMaterialization {
                operation: "fixture",
                source: io(),
            },
        ),
        (
            "linux_capability_drop_unavailable",
            Error::CapabilityDropUnavailable {
                message: secret.to_owned(),
            },
        ),
        (
            "linux_environment_preparation_failed",
            Error::EnvironmentPreparationFailed {
                source: cageforge::CommandError::EmptyProgram,
            },
        ),
        (
            "linux_executable_snapshot_failed",
            Error::ExecutableSnapshotFailed {
                executable: LinuxExecutable::Bubblewrap,
                operation: ExecutableSnapshotOperation::Create,
                source: io(),
            },
        ),
        (
            "linux_filesystem_lowering_failed",
            Error::FilesystemLoweringFailed {
                path: path(),
                source: FilesystemLoweringError::InvalidMountTarget,
            },
        ),
        (
            "linux_glob_match_limit_exceeded",
            Error::GlobMatchLimitExceeded {
                pattern: secret.to_owned(),
                limit: 12,
            },
        ),
        (
            "linux_glob_scan_entry_limit_exceeded",
            Error::GlobScanEntryLimitExceeded {
                pattern: secret.to_owned(),
                limit: 12,
            },
        ),
        (
            "linux_glob_scan_failed",
            Error::GlobScanFailed {
                pattern: secret.to_owned(),
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_hardening_helper_path_collision",
            Error::HardeningHelperPathCollision { path: path() },
        ),
        (
            "linux_namespace_unavailable",
            Error::NamespaceUnavailable {
                namespace: LinuxNamespace::User,
                message: secret.to_owned(),
            },
        ),
        (
            "linux_nested_user_namespace_isolation_unavailable",
            Error::NestedUserNamespaceIsolationUnavailable {
                message: secret.to_owned(),
            },
        ),
        (
            "linux_network_gateway_runtime_failed",
            Error::NetworkGatewayRuntimeFailed(NetworkGatewayRuntimeError::Panicked),
        ),
        (
            "linux_network_lowering_failed",
            Error::NetworkLoweringFailed(NetworkLoweringError::MissingGatewayMount),
        ),
        (
            "linux_policy_lowering_mismatch",
            Error::PolicyLoweringMismatch {
                path: path(),
                expected: PolicyLoweringExpectation::DenyGlobMatch,
            },
        ),
        (
            "linux_proc_mount_unavailable",
            Error::ProcMountUnavailable {
                message: secret.to_owned(),
            },
        ),
        (
            "linux_process_descriptor_mapping_collision",
            Error::ProcessDescriptorMappingCollision,
        ),
        (
            "linux_process_descriptor_range_exhausted",
            Error::ProcessDescriptorRangeExhausted,
        ),
        (
            "linux_process_wait_failed",
            Error::ProcessWaitFailed { source: io() },
        ),
        (
            "linux_protected_path_appeared_before_launch",
            Error::ProtectedPathAppearedBeforeLaunch { path: path() },
        ),
        (
            "linux_protected_path_changed",
            Error::ProtectedPathChanged { path: path() },
        ),
        (
            "linux_protected_path_created",
            Error::ProtectedPathCreated { path: path() },
        ),
        (
            "linux_protected_path_monitor_failed",
            Error::ProtectedPathMonitorFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_protected_path_monitor_panicked",
            Error::ProtectedPathMonitorPanicked,
        ),
        (
            "linux_protected_path_monitor_setup_failed",
            Error::ProtectedPathMonitorSetupFailed { source: io() },
        ),
        (
            "linux_resource_directory_canonicalize_failed",
            Error::ResourceDirectoryCanonicalizeFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_resource_directory_unavailable",
            Error::ResourceDirectoryUnavailable,
        ),
        (
            "linux_setup_lock_failed",
            Error::SetupLockFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_setup_lock_timeout",
            Error::SetupLockTimeout {
                path: path(),
                timeout_ms: 12,
            },
        ),
        (
            "linux_synthetic_mount_target_changed",
            Error::SyntheticMountTargetChanged { path: path() },
        ),
        (
            "linux_synthetic_mount_target_failed",
            Error::SyntheticMountTargetFailed {
                path: path(),
                source: io(),
            },
        ),
        (
            "linux_timeout_pid_out_of_range",
            Error::TimeoutPidOutOfRange { pid: 1 },
        ),
        (
            "linux_timeout_watchdog_failed",
            Error::TimeoutWatchdogFailed { source: io() },
        ),
        (
            "linux_timeout_watchdog_panicked",
            Error::TimeoutWatchdogPanicked,
        ),
        (
            "linux_timeout_watchdog_setup_failed",
            Error::TimeoutWatchdogSetupFailed { source: io() },
        ),
        (
            "linux_unsafe_glob_scan",
            Error::UnsafeGlobScan {
                pattern: secret.to_owned(),
                search_root: path(),
            },
        ),
        (
            "linux_unsafe_setup_lock",
            Error::UnsafeSetupLock { path: path() },
        ),
        (
            "linux_unsupported_network_combination",
            Error::UnsupportedNetworkCombination(
                NetworkCombinationError::ProxyRequiresUnixSocketIsolation,
            ),
        ),
        (
            "linux_unsupported_seccomp_architecture",
            Error::UnsupportedSeccompArchitecture {
                architecture: secret.to_owned(),
            },
        ),
    ] {
        let metadata = error.diagnostic_metadata();
        assert!(metadata.is_classified(), "{name}");
        assert_eq!(metadata.code(), "linux_native_error");
        let report = error.diagnostic_report();
        assert_eq!(report.code, name);
        assert_eq!(report.platform.as_deref(), Some("linux"));
        let category = serde_json::to_value(report.category).unwrap();
        let stage = serde_json::to_value(report.stage).unwrap();
        let row = format!(
            "| {name} | {} | {} |",
            category.as_str().unwrap(),
            stage.as_str().unwrap()
        );
        assert!(
            include_str!("../../../cageforge-backend-api/diagnostic-codes.md")
                .lines()
                .any(|entry| entry == row),
            "Missing registry row: {row}"
        );
        assert_eq!(cageforge::native_diagnostic_report(&error), report);
        let mut cli = CliError::Linux(error).diagnostic_report();
        if name == "linux_bubblewrap_incompatible" {
            assert!(cli.hint.take().unwrap().contains("Bubblewrap"));
        }
        assert_eq!(cli, report);
        assert!(!report.to_json().unwrap().contains(secret));
        assert!(!report.render_human().contains(secret));
        snapshot(name, &report);
    }
}

#[test]
fn linux_missing_program_report_retains_typed_start_cause() {
    let error = Error::SetupHandshakeFailed {
        source: SetupHandshakeError::HelperRejected {
            failure: cageforge::LinuxHelperSetupFailure::new(
                cageforge::LinuxHelperSetupFailureKind::CommandStart,
                Some(2),
            ),
        },
        diagnostic: "private-fixture-value".to_owned(),
    };
    let report = error.diagnostic_report();
    assert_eq!(report.code, "linux_setup_handshake_failed");
    assert_eq!(
        report.native,
        [cageforge::NativeDiagnosticFact::Errno { code: 2, api: None }]
    );
    assert_eq!(report.causes.len(), 1);
    assert_eq!(report.causes[0].code, "linux_helper_command_start_failed");
    assert_eq!(cageforge::native_diagnostic_report(&error), report);
    assert_eq!(CliError::Linux(error).diagnostic_report(), report);
    assert!(!report.to_json().unwrap().contains("private-fixture-value"));
    snapshot("linux_setup_handshake_command_start", &report);
}

#[test]
fn helper_reports_the_failed_operation_after_setup() {
    for (kind, operation, name) in [
        (
            LinuxHelperRuntimeFailureKind::CommandStart,
            "create_process",
            "linux_post_setup_command_start",
        ),
        (
            LinuxHelperRuntimeFailureKind::TraceSupervision,
            "supervise_process",
            "linux_post_setup_supervision",
        ),
    ] {
        let error = Error::HardeningHelperRuntimeFailed {
            failure: LinuxHelperRuntimeFailure::new(kind, Some(2)),
        };
        let report = error.diagnostic_report();
        assert_eq!(report.operation.as_deref(), Some(operation));
        assert_eq!(
            report.native,
            [cageforge::NativeDiagnosticFact::Errno { code: 2, api: None }]
        );
        if kind == LinuxHelperRuntimeFailureKind::CommandStart {
            assert_eq!(report.causes.len(), 1);
            assert_eq!(report.causes[0].code, "linux_helper_command_start_failed");
        } else {
            assert!(report.causes.is_empty());
        }
        assert_eq!(CliError::Linux(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn linux_backend_configuration_error_has_named_report() {
    use cageforge::{DiagnosticCategory, DiagnosticStage, LinuxBackendConfig, NativeSandboxError};
    let error = LinuxBackendConfig::new()
        .with_default_timeout(std::time::Duration::ZERO)
        .unwrap_err();
    let report = error.diagnostic_report();
    assert_eq!(report.category, DiagnosticCategory::Configuration);
    assert_eq!(report.stage, DiagnosticStage::ConfigLoad);
    assert_eq!(report.code, "linux_config_zero_default_timeout");
    assert_eq!(cageforge::native_diagnostic_report(&error), report);
    let wrapped = NativeSandboxError::Initialization {
        source: Box::new(error),
    };
    assert_eq!(cageforge::native_diagnostic_report(&wrapped), report);
    assert_eq!(CliError::NativeSandbox(wrapped).diagnostic_report(), report);
    snapshot("linux_config_zero_default_timeout", &report);
}
