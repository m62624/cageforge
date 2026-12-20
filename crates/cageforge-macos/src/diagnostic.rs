// SPDX-License-Identifier: Apache-2.0

//! macOS-specific classification of typed native errors.
//!
//! These related classifiers share one presentation contract, including
//! typed OS facts and delegation from the top-level error to its owner.
//! They do not participate in native enforcement or launch behavior.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticResource, DiagnosticResourceKind,
    DiagnosticStage as Stage, DiagnosticWorkloadState, NativeDiagnosticFact,
};

use crate::error::{
    MacosBackendError, MacosFilesystemError, MacosNetworkError, SeatbeltProfileError,
};
use crate::{MacosBackendConfigError, MacosHelperError, MacosHelperOperation, MacosHelperStage};

const CLEANUP_BOUNDARY: &str = "cleanup_boundary";
const CREATE_PROCESS: &str = "create_process";
const INITIALIZE_GATEWAY: &str = "initialize_gateway";
const PLATFORM: &str = "macos";
const MACOS_INVALID_EXECUTABLE_ROOT: &str = "macos_invalid_executable_root";
const MACOS_NATIVE_ERROR: &str = "macos_native_error";
const MACOS_PROGRAM_REQUIRES_EXECUTABLE_ROOT: &str = "macos_program_requires_executable_root";
const MACOS_PROGRAM_REQUIRES_READ: &str = "macos_program_requires_read";
const MANAGE_HELPER: &str = "manage_helper";
const MANAGE_PROCESS: &str = "manage_process";
const MANAGE_TIMEOUT: &str = "manage_timeout";
const PREPARE_FILESYSTEM: &str = "prepare_filesystem";
const PREPARE_NETWORK: &str = "prepare_network";
const PREPARE_POLICY: &str = "prepare_policy";
const PREPARE_TIMEOUT: &str = "prepare_timeout";
const RUN_GATEWAY: &str = "run_gateway";
const RUNTIME_EXECUTABLE_ROOTS: &str = "runtime.executable_roots";
const VALIDATE_BACKEND_CONFIG: &str = "validate_backend_config";
const VALIDATE_EXECUTABLE: &str = "validate_executable";
const VALIDATE_EXECUTABLE_ROOT: &str = "validate_executable_root";
const VALIDATE_FILESYSTEM: &str = "validate_filesystem";
const VALIDATE_HELPER: &str = "validate_helper";
const VALIDATE_LAUNCHER: &str = "validate_launcher";
const WAIT_PROCESS: &str = "wait_process";

impl BackendDiagnostic for MacosFilesystemError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::ExecutableRootMissing { .. } => BackendDiagnosticMetadata::new(
                MACOS_INVALID_EXECUTABLE_ROOT,
                Some(RUNTIME_EXECUTABLE_ROOTS),
            )
            .with_classification(
                "macos_executable_root_missing",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root does not exist.",
                Some(PLATFORM),
            )
            .with_operation(VALIDATE_EXECUTABLE_ROOT),
            Self::ExecutableRootNotDirectory { .. } => BackendDiagnosticMetadata::new(
                MACOS_INVALID_EXECUTABLE_ROOT,
                Some(RUNTIME_EXECUTABLE_ROOTS),
            )
            .with_classification(
                "macos_executable_root_not_directory",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is not a directory.",
                Some(PLATFORM),
            )
            .with_operation(VALIDATE_EXECUTABLE_ROOT),
            Self::ExecutableRootNotReadable { .. } => BackendDiagnosticMetadata::new(
                MACOS_INVALID_EXECUTABLE_ROOT,
                Some(RUNTIME_EXECUTABLE_ROOTS),
            )
            .with_classification(
                "macos_executable_root_read_denied",
                Category::PolicyDenied,
                Stage::Prepare,
                "The effective filesystem policy does not permit reading the configured executable root.",
                Some(PLATFORM),
            )
            .with_operation(VALIDATE_EXECUTABLE_ROOT)
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            Self::InvalidExecutableRoot { .. } => BackendDiagnosticMetadata::new(
                MACOS_INVALID_EXECUTABLE_ROOT,
                Some(RUNTIME_EXECUTABLE_ROOTS),
            )
            .with_classification(
                MACOS_INVALID_EXECUTABLE_ROOT,
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is invalid or unavailable.",
                Some(PLATFORM),
            ),
            Self::ProgramRequiresExecutableRoot { .. } => BackendDiagnosticMetadata::new(
                MACOS_PROGRAM_REQUIRES_EXECUTABLE_ROOT,
                Some(RUNTIME_EXECUTABLE_ROOTS),
            )
            .with_classification(
                MACOS_PROGRAM_REQUIRES_EXECUTABLE_ROOT,
                Category::PolicyDenied,
                Stage::Prepare,
                "The executable was rejected by the effective executable-root policy.",
                Some(PLATFORM),
            )
            .with_operation(VALIDATE_EXECUTABLE)
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            Self::ProgramRequiresRead { .. } => BackendDiagnosticMetadata::new(
                MACOS_PROGRAM_REQUIRES_READ,
                Some("command.program"),
            )
            .with_classification(
                MACOS_PROGRAM_REQUIRES_READ,
                Category::PolicyDenied,
                Stage::Prepare,
                "The effective filesystem policy does not permit reading the executable.",
                Some(PLATFORM),
            )
            .with_operation(VALIDATE_EXECUTABLE)
            .with_decision_source(DiagnosticDecisionSource::CageforgePolicy),
            Self::BackendContract { .. } => BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None),
            Self::ExternalOwnership { .. } => macos_report("macos_filesystem_external_ownership", Category::Unsupported, Stage::Prepare, PREPARE_FILESYSTEM, "The requested filesystem ownership is not supported by this backend."),
            Self::RequiredPathMissing { .. } => macos_report("macos_filesystem_required_path_missing", Category::Configuration, Stage::Prepare, PREPARE_FILESYSTEM, "A required filesystem resource is unavailable."),
            Self::Metadata { .. } => macos_report("macos_filesystem_metadata", Category::Setup, Stage::Prepare, "inspect_filesystem", "A required filesystem resource could not be inspected."),
            Self::Symlink { .. } => macos_report("macos_filesystem_symlink", Category::Configuration, Stage::Prepare, VALIDATE_FILESYSTEM, "A filesystem resource failed validation."),
            Self::ReadOnlyOutsideRoot { .. } => macos_report("macos_filesystem_read_only_outside_root", Category::Configuration, Stage::Prepare, VALIDATE_FILESYSTEM, "A read-only resource is outside its configured root."),
            Self::InvalidScope { .. } => macos_report("macos_filesystem_invalid_scope", Category::Configuration, Stage::Prepare, VALIDATE_FILESYSTEM, "A configured filesystem scope is invalid."),
            Self::GlobRootNotUtf8 { .. } => macos_report("macos_filesystem_glob_root_not_utf8", Category::Unsupported, Stage::Prepare, PREPARE_FILESYSTEM, "A filesystem pattern root could not be represented."),
            Self::GlobCanonicalPathNotUtf8 { .. } => macos_report("macos_filesystem_glob_canonical_path_not_utf8", Category::Unsupported, Stage::Prepare, PREPARE_FILESYSTEM, "A filesystem pattern target could not be represented."),
            Self::NonDenyGlob { .. } => macos_report("macos_filesystem_non_deny_glob", Category::Unsupported, Stage::Prepare, PREPARE_FILESYSTEM, "The requested filesystem pattern mode is not supported."),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some(PLATFORM.to_owned());
            return report;
        }
        let mut report = macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self);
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
            Self::NativeHelpers(error) => macos_report(
                error.code(),
                Category::Setup,
                Stage::Prepare,
                "verify_native_helpers",
                "Verify the selected native helper set before retrying.",
            ),
            Self::Filesystem(error) => error.diagnostic_metadata(),
            Self::ProcessStart { source } => {
                let metadata = BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None)
                    .with_classification("macos_process_start", Category::Launch, Stage::Spawn,
                        "The macOS execution process could not be started. The requested object and exact authorization cause are not established.", Some(PLATFORM))
                    .with_operation(CREATE_PROCESS);
                if let Some(code) = source.raw_os_error() {
                    metadata
                        .with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None }))
                } else {
                    metadata
                }
            }
            Self::ProcessWait { source } => {
                let metadata = BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None)
                    .with_classification("macos_process_wait", Category::Runtime, Stage::Wait,
                        "The macOS backend could not obtain the workload outcome. The exact cause is not established.", Some(PLATFORM))
                    .with_operation(WAIT_PROCESS);
                if let Some(code) = source.raw_os_error() {
                    metadata
                        .with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno { code, api: None }))
                } else {
                    metadata
                }
            }
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None).with_classification(
                    "macos_process_timed_out",
                    Category::Timeout,
                    Stage::Wait,
                    "The workload exceeded its deadline.",
                    Some(PLATFORM),
                )
            }
            Self::BoundaryTerminationUnconfirmed { .. } => {
                BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None).with_classification(
                    "macos_boundary_termination_unconfirmed",
                    Category::Cleanup,
                    Stage::Cleanup,
                    "The macOS boundary could not confirm termination or complete cleanup.",
                    Some(PLATFORM),
                )
            }
            Self::UnsupportedCapability { capability } => {
                BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None)
                    .with_classification(
                        "macos_unsupported_capability",
                        Category::Unsupported,
                        Stage::Prepare,
                        "The macOS backend cannot enforce a required capability.",
                        Some(PLATFORM),
                    )
                    .with_capability(*capability)
            }
            Self::Contract { .. } => BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None),
            Self::Helper(error) => error.diagnostic_metadata(),
            Self::Network(error) => error.diagnostic_metadata(),
            Self::SeatbeltProfile(error) => error.diagnostic_metadata(),
            Self::ParentDeathChannel { .. } => macos_report(
                "macos_parent_death_channel",
                Category::Setup,
                Stage::Prepare,
                "prepare_boundary",
                "A required process resource could not be prepared.",
            ),
            Self::BoundaryOwnedByRecovery { .. } => macos_report(
                "macos_boundary_owned_by_recovery",
                Category::Cleanup,
                Stage::Cleanup,
                CLEANUP_BOUNDARY,
                "The workload boundary is no longer controllable through this handle.",
            ),
            Self::TimeoutWatchdogSetup { .. } => macos_report(
                "macos_timeout_watchdog_setup",
                Category::Setup,
                Stage::Prepare,
                PREPARE_TIMEOUT,
                "The workload timeout could not be prepared.",
            ),
            Self::TimeoutWatchdogPanicked { .. } => macos_report(
                "macos_timeout_watchdog_panicked",
                Category::Internal,
                Stage::Run,
                "enforce_timeout",
                "The workload timeout operation failed.",
            ),
            Self::TimeoutWatchdogLockPoisoned { .. } => macos_report(
                "macos_timeout_watchdog_lock_poisoned",
                Category::Internal,
                Stage::Unknown,
                MANAGE_TIMEOUT,
                "The workload timeout operation could not be synchronized.",
            ),
            Self::TimeoutOutOfRange { .. } => macos_report(
                "macos_timeout_out_of_range",
                Category::Unsupported,
                Stage::Prepare,
                PREPARE_TIMEOUT,
                "The requested workload timeout cannot be represented.",
            ),
            Self::ProcessGroup { .. } => macos_report(
                "macos_process_group",
                Category::Runtime,
                Stage::Unknown,
                MANAGE_PROCESS,
                "A workload process operation failed.",
            ),
            Self::VersionedProcessSignallingUnavailable { .. } => macos_report(
                "macos_versioned_process_signalling_unavailable",
                Category::Unsupported,
                Stage::Cleanup,
                CLEANUP_BOUNDARY,
                "A required process cleanup operation is unavailable on this host.",
            ),
            Self::ProcessGroupPidOutOfRange { .. } => macos_report(
                "macos_process_group_pid_out_of_range",
                Category::Unsupported,
                Stage::Unknown,
                MANAGE_PROCESS,
                "A workload process identifier cannot be represented.",
            ),
            Self::ProcessGroupIdInvalid { .. } => macos_report(
                "macos_process_group_id_invalid",
                Category::Internal,
                Stage::Unknown,
                MANAGE_PROCESS,
                "A workload process identifier was invalid.",
            ),
            Self::EnvironmentPreparation { .. } => macos_report(
                "macos_environment_preparation",
                Category::Composition,
                Stage::Prepare,
                "prepare_environment",
                "The workload environment could not be prepared.",
            ),
            Self::SeatbeltExecutable { .. } => macos_report(
                "macos_seatbelt_executable",
                Category::Setup,
                Stage::Prepare,
                "inspect_launcher",
                "The installed macOS launcher could not be inspected.",
            ),
            Self::SeatbeltExecutableSymlink { .. } => macos_report(
                "macos_seatbelt_executable_symlink",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_LAUNCHER,
                "The configured macOS launcher failed validation.",
            ),
            Self::SeatbeltExecutableNotRegular { .. } => macos_report(
                "macos_seatbelt_executable_not_regular",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_LAUNCHER,
                "The configured macOS launcher is not a regular file.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        match self {
            Self::Filesystem(error) => error.diagnostic_report(),
            Self::Contract(error) => {
                let mut report = error.diagnostic_report();
                report.platform = Some(PLATFORM.to_owned());
                report
            }
            Self::Helper(error) => error.diagnostic_report(),
            Self::Network(error) => error.diagnostic_report(),
            Self::SeatbeltProfile(error) => error.diagnostic_report(),
            Self::EnvironmentPreparation { source } => self
                .diagnostic_metadata()
                .diagnostic_report()
                .with_cause(&source.diagnostic_report()),
            _ => macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self),
        }
    }
}

impl BackendDiagnostic for MacosNetworkError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::BackendContract { .. } => {
                BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None)
            }
            Self::ExternalOwnership { .. } => macos_report(
                "macos_network_external_ownership",
                Category::Unsupported,
                Stage::Prepare,
                PREPARE_NETWORK,
                "The requested network ownership is not supported by this backend.",
            ),
            Self::UnixSocketPolicy { .. } => macos_report(
                "macos_network_unix_socket_policy",
                Category::Unsupported,
                Stage::Prepare,
                PREPARE_NETWORK,
                "The requested local socket policy cannot be represented.",
            ),
            Self::Gateway { .. } => macos_report(
                "macos_network_gateway",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "The network gateway could not be initialized.",
            ),
            Self::Listener { .. } => macos_report(
                "macos_network_listener",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "A network gateway resource could not be initialized.",
            ),
            Self::RuntimeConstruction { .. } => macos_report(
                "macos_network_runtime_construction",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "The network gateway runtime could not be initialized.",
            ),
            Self::ListenerRegistration { .. } => macos_report(
                "macos_network_listener_registration",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "A network gateway resource could not be registered.",
            ),
            Self::ThreadSpawn { .. } => macos_report(
                "macos_network_thread_spawn",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "The network gateway worker could not be started.",
            ),
            Self::RuntimeListener { .. } => macos_report(
                "macos_network_runtime_listener",
                Category::Runtime,
                Stage::Run,
                RUN_GATEWAY,
                "A network gateway operation failed during execution.",
            ),
            Self::StartupChannelClosed { .. } => macos_report(
                "macos_network_startup_channel_closed",
                Category::Setup,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "The network gateway did not report readiness.",
            ),
            Self::StartupTimeout { .. } => macos_report(
                "macos_network_startup_timeout",
                Category::Timeout,
                Stage::Prepare,
                INITIALIZE_GATEWAY,
                "The network gateway startup exceeded its deadline.",
            ),
            Self::RuntimeStopped { .. } => macos_report(
                "macos_network_runtime_stopped",
                Category::Runtime,
                Stage::Run,
                RUN_GATEWAY,
                "The network gateway stopped unexpectedly.",
            ),
            Self::RuntimeShutdownTimeout { .. } => macos_report(
                "macos_network_runtime_shutdown_timeout",
                Category::Timeout,
                Stage::Cleanup,
                "cleanup_gateway",
                "The network gateway cleanup exceeded its deadline.",
            ),
            Self::RuntimePanicked { .. } => macos_report(
                "macos_network_runtime_panicked",
                Category::Internal,
                Stage::Run,
                RUN_GATEWAY,
                "The network gateway worker failed.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some(PLATFORM.to_owned());
            return report;
        }
        macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self)
    }
}

impl BackendDiagnostic for SeatbeltProfileError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::PathMetadata { .. } => macos_report(
                "macos_seatbelt_path_metadata",
                Category::Setup,
                Stage::Prepare,
                PREPARE_FILESYSTEM,
                "A required filesystem resource could not be inspected.",
            ),
            Self::SymlinkedRoot { .. } => macos_report(
                "macos_seatbelt_symlinked_root",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_FILESYSTEM,
                "A filesystem root failed validation.",
            ),
            Self::PathContainsNul { .. } => macos_report(
                "macos_seatbelt_path_contains_nul",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_FILESYSTEM,
                "A configured path cannot be represented.",
            ),
            Self::GlobContainsNul { .. } => macos_report(
                "macos_seatbelt_glob_contains_nul",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_FILESYSTEM,
                "A configured filesystem pattern cannot be represented.",
            ),
            Self::InvalidDefinitionName { .. } => macos_report(
                "macos_seatbelt_invalid_definition_name",
                Category::Internal,
                Stage::Prepare,
                PREPARE_POLICY,
                "The generated native policy could not be validated.",
            ),
            Self::InvalidFragment { .. } => macos_report(
                "macos_seatbelt_invalid_fragment",
                Category::Internal,
                Stage::Prepare,
                PREPARE_POLICY,
                "The generated native policy could not be validated.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self)
    }
}

impl BackendDiagnostic for MacosBackendConfigError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::HelperNotAbsolute { .. } => macos_report(
                "macos_config_helper_not_absolute",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The helper executable path must be absolute.",
            ),
            Self::ZeroDefaultTimeout { .. } => macos_report(
                "macos_config_zero_default_timeout",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The default workload timeout must be nonzero.",
            ),
            Self::SeatbeltExecutableNotAbsolute { .. } => macos_report(
                "macos_config_seatbelt_executable_not_absolute",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The configured macOS launcher path must be absolute.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self)
    }
}

impl BackendDiagnostic for MacosHelperError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::Storage(_) => macos_report(
                "macos_helper_storage",
                Category::Runtime,
                Stage::Unknown,
                MANAGE_HELPER,
                "A required macOS helper resource could not be managed.",
            ),
            Self::Io { operation, .. } => {
                let (category, stage, operation) = helper_operation(operation);
                macos_report(
                    "macos_helper_io",
                    category,
                    stage,
                    operation,
                    "A required macOS helper operation failed.",
                )
            }
            Self::Protocol(_) => macos_report(
                "macos_helper_protocol",
                Category::Runtime,
                Stage::Unknown,
                MANAGE_HELPER,
                "A macOS helper control operation did not complete.",
            ),
            Self::Field(_) => macos_report(
                "macos_helper_field",
                Category::Runtime,
                Stage::Unknown,
                MANAGE_HELPER,
                "A macOS helper control value was invalid.",
            ),
            Self::Coalition(_) => macos_report(
                "macos_helper_boundary",
                Category::Runtime,
                Stage::Unknown,
                "manage_boundary",
                "A required macOS workload boundary operation failed.",
            ),
            Self::Gateway(error) => error.diagnostic_metadata(),
            Self::HelperPath { .. } => macos_report(
                "macos_helper_path",
                Category::Configuration,
                Stage::Prepare,
                VALIDATE_HELPER,
                "The configured helper executable failed validation.",
            ),
            Self::Launchctl { operation, .. } => {
                let (category, stage, operation) = helper_operation(operation);
                macos_report(
                    "macos_helper_control",
                    category,
                    stage,
                    operation,
                    "The macOS helper control operation failed.",
                )
            }
            Self::Timeout { operation, .. } => {
                let (_, stage, operation) = helper_operation(operation);
                macos_report(
                    "macos_helper_timeout",
                    Category::Timeout,
                    stage,
                    operation,
                    "A macOS helper operation exceeded its deadline.",
                )
            }
            Self::UnexpectedResponse => macos_report(
                "macos_helper_unexpected_response",
                Category::Runtime,
                Stage::Unknown,
                MANAGE_HELPER,
                "The macOS helper returned an unexpected result.",
            ),
            Self::Remote {
                stage, native_code, ..
            } => {
                let (category, phase, operation) = match stage {
                    MacosHelperStage::Authentication | MacosHelperStage::Protocol => {
                        (Category::Runtime, Stage::Unknown, MANAGE_HELPER)
                    }
                    MacosHelperStage::ProcessStart => {
                        (Category::Launch, Stage::Spawn, CREATE_PROCESS)
                    }
                    MacosHelperStage::ProcessWait => (Category::Runtime, Stage::Wait, WAIT_PROCESS),
                    MacosHelperStage::CoalitionCleanup => {
                        (Category::Cleanup, Stage::Cleanup, CLEANUP_BOUNDARY)
                    }
                    MacosHelperStage::Deadline => {
                        (Category::Unsupported, Stage::Unknown, MANAGE_TIMEOUT)
                    }
                };
                let metadata = macos_report(
                    "macos_helper_remote_failure",
                    category,
                    phase,
                    operation,
                    "The macOS helper reported an operational failure. The exact authorization cause is not established.",
                );
                match native_code {
                    Some(code) => metadata
                        .with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Errno {
                            code: *code,
                            api: None,
                        })),
                    None => metadata,
                }
            }
            Self::RecoveryOwned => macos_report(
                "macos_helper_recovery_owned",
                Category::Cleanup,
                Stage::Cleanup,
                CLEANUP_BOUNDARY,
                "The workload boundary is no longer controllable through this handle.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        match self {
            Self::Gateway(error) => error.diagnostic_report(),
            _ => macos_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self),
        }
    }
}

fn helper_operation(operation: &MacosHelperOperation) -> (Category, Stage, &'static str) {
    match operation {
        MacosHelperOperation::Configuration => (Category::Setup, Stage::Prepare, VALIDATE_HELPER),
        MacosHelperOperation::Identity | MacosHelperOperation::Bootstrap => {
            (Category::Setup, Stage::Prepare, "prepare_helper")
        }
        MacosHelperOperation::Bootout | MacosHelperOperation::Cleanup => {
            (Category::Cleanup, Stage::Cleanup, CLEANUP_BOUNDARY)
        }
        MacosHelperOperation::Transport => (Category::Runtime, Stage::Unknown, MANAGE_HELPER),
        MacosHelperOperation::StandardStreams => {
            (Category::Stream, Stage::Prepare, "prepare_stream")
        }
        MacosHelperOperation::ProcessStart => (Category::Launch, Stage::Spawn, CREATE_PROCESS),
        MacosHelperOperation::ProcessWait => (Category::Runtime, Stage::Wait, WAIT_PROCESS),
    }
}

fn macos_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
) -> BackendDiagnosticMetadata {
    BackendDiagnosticMetadata::new(MACOS_NATIVE_ERROR, None)
        .with_classification(code, category, stage, summary, Some(PLATFORM))
        .with_operation(operation)
        .with_decision_source(DiagnosticDecisionSource::Unknown)
}

fn macos_with_io_fact(
    mut report: DiagnosticReport,
    error: &(dyn std::error::Error + 'static),
) -> DiagnosticReport {
    if report.native.is_empty() {
        let mut source = error.source();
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
    report
}
