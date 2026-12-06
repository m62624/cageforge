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

impl BackendDiagnostic for MacosFilesystemError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::ExecutableRootMissing { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_executable_root_missing",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root does not exist.",
                Some("macos"),
            )
            .with_operation("validate_executable_root"),
            Self::ExecutableRootNotDirectory { .. } => BackendDiagnosticMetadata::new(
                "macos_invalid_executable_root",
                Some("runtime.executable_roots"),
            )
            .with_classification(
                "macos_executable_root_not_directory",
                Category::Configuration,
                Stage::Prepare,
                "The configured executable root is not a directory.",
                Some("macos"),
            )
            .with_operation("validate_executable_root"),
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
            Self::BackendContract { .. } => BackendDiagnosticMetadata::new("macos_native_error", None),
            Self::ExternalOwnership { .. } => macos_report("macos_filesystem_external_ownership", Category::Unsupported, Stage::Prepare, "prepare_filesystem", "The requested filesystem ownership is not supported by this backend."),
            Self::RequiredPathMissing { .. } => macos_report("macos_filesystem_required_path_missing", Category::Configuration, Stage::Prepare, "prepare_filesystem", "A required filesystem resource is unavailable."),
            Self::Metadata { .. } => macos_report("macos_filesystem_metadata", Category::Setup, Stage::Prepare, "inspect_filesystem", "A required filesystem resource could not be inspected."),
            Self::Symlink { .. } => macos_report("macos_filesystem_symlink", Category::Configuration, Stage::Prepare, "validate_filesystem", "A filesystem resource failed validation."),
            Self::ReadOnlyOutsideRoot { .. } => macos_report("macos_filesystem_read_only_outside_root", Category::Configuration, Stage::Prepare, "validate_filesystem", "A read-only resource is outside its configured root."),
            Self::InvalidScope { .. } => macos_report("macos_filesystem_invalid_scope", Category::Configuration, Stage::Prepare, "validate_filesystem", "A configured filesystem scope is invalid."),
            Self::GlobRootNotUtf8 { .. } => macos_report("macos_filesystem_glob_root_not_utf8", Category::Unsupported, Stage::Prepare, "prepare_filesystem", "A filesystem pattern root could not be represented."),
            Self::GlobCanonicalPathNotUtf8 { .. } => macos_report("macos_filesystem_glob_canonical_path_not_utf8", Category::Unsupported, Stage::Prepare, "prepare_filesystem", "A filesystem pattern target could not be represented."),
            Self::NonDenyGlob { .. } => macos_report("macos_filesystem_non_deny_glob", Category::Unsupported, Stage::Prepare, "prepare_filesystem", "The requested filesystem pattern mode is not supported."),
        }
    }
    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("macos".to_owned());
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
            Self::Contract { .. } => BackendDiagnosticMetadata::new("macos_native_error", None),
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
                "cleanup_boundary",
                "The workload boundary is no longer controllable through this handle.",
            ),
            Self::TimeoutWatchdogSetup { .. } => macos_report(
                "macos_timeout_watchdog_setup",
                Category::Setup,
                Stage::Prepare,
                "prepare_timeout",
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
                "manage_timeout",
                "The workload timeout operation could not be synchronized.",
            ),
            Self::TimeoutOutOfRange { .. } => macos_report(
                "macos_timeout_out_of_range",
                Category::Unsupported,
                Stage::Prepare,
                "prepare_timeout",
                "The requested workload timeout cannot be represented.",
            ),
            Self::ProcessGroup { .. } => macos_report(
                "macos_process_group",
                Category::Runtime,
                Stage::Unknown,
                "manage_process",
                "A workload process operation failed.",
            ),
            Self::VersionedProcessSignallingUnavailable { .. } => macos_report(
                "macos_versioned_process_signalling_unavailable",
                Category::Unsupported,
                Stage::Cleanup,
                "cleanup_boundary",
                "A required process cleanup operation is unavailable on this host.",
            ),
            Self::ProcessGroupPidOutOfRange { .. } => macos_report(
                "macos_process_group_pid_out_of_range",
                Category::Unsupported,
                Stage::Unknown,
                "manage_process",
                "A workload process identifier cannot be represented.",
            ),
            Self::ProcessGroupIdInvalid { .. } => macos_report(
                "macos_process_group_id_invalid",
                Category::Internal,
                Stage::Unknown,
                "manage_process",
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
                "validate_launcher",
                "The configured macOS launcher failed validation.",
            ),
            Self::SeatbeltExecutableNotRegular { .. } => macos_report(
                "macos_seatbelt_executable_not_regular",
                Category::Configuration,
                Stage::Prepare,
                "validate_launcher",
                "The configured macOS launcher is not a regular file.",
            ),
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
                BackendDiagnosticMetadata::new("macos_native_error", None)
            }
            Self::ExternalOwnership { .. } => macos_report(
                "macos_network_external_ownership",
                Category::Unsupported,
                Stage::Prepare,
                "prepare_network",
                "The requested network ownership is not supported by this backend.",
            ),
            Self::UnixSocketPolicy { .. } => macos_report(
                "macos_network_unix_socket_policy",
                Category::Unsupported,
                Stage::Prepare,
                "prepare_network",
                "The requested local socket policy cannot be represented.",
            ),
            Self::Gateway { .. } => macos_report(
                "macos_network_gateway",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "The network gateway could not be initialized.",
            ),
            Self::Listener { .. } => macos_report(
                "macos_network_listener",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "A network gateway resource could not be initialized.",
            ),
            Self::RuntimeConstruction { .. } => macos_report(
                "macos_network_runtime_construction",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "The network gateway runtime could not be initialized.",
            ),
            Self::ListenerRegistration { .. } => macos_report(
                "macos_network_listener_registration",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "A network gateway resource could not be registered.",
            ),
            Self::ThreadSpawn { .. } => macos_report(
                "macos_network_thread_spawn",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "The network gateway worker could not be started.",
            ),
            Self::RuntimeListener { .. } => macos_report(
                "macos_network_runtime_listener",
                Category::Runtime,
                Stage::Run,
                "run_gateway",
                "A network gateway operation failed during execution.",
            ),
            Self::StartupChannelClosed { .. } => macos_report(
                "macos_network_startup_channel_closed",
                Category::Setup,
                Stage::Prepare,
                "initialize_gateway",
                "The network gateway did not report readiness.",
            ),
            Self::StartupTimeout { .. } => macos_report(
                "macos_network_startup_timeout",
                Category::Timeout,
                Stage::Prepare,
                "initialize_gateway",
                "The network gateway startup exceeded its deadline.",
            ),
            Self::RuntimeStopped { .. } => macos_report(
                "macos_network_runtime_stopped",
                Category::Runtime,
                Stage::Run,
                "run_gateway",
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
                "run_gateway",
                "The network gateway worker failed.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some("macos".to_owned());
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
                "prepare_filesystem",
                "A required filesystem resource could not be inspected.",
            ),
            Self::SymlinkedRoot { .. } => macos_report(
                "macos_seatbelt_symlinked_root",
                Category::Configuration,
                Stage::Prepare,
                "validate_filesystem",
                "A filesystem root failed validation.",
            ),
            Self::PathContainsNul { .. } => macos_report(
                "macos_seatbelt_path_contains_nul",
                Category::Configuration,
                Stage::Prepare,
                "validate_filesystem",
                "A configured path cannot be represented.",
            ),
            Self::GlobContainsNul { .. } => macos_report(
                "macos_seatbelt_glob_contains_nul",
                Category::Configuration,
                Stage::Prepare,
                "validate_filesystem",
                "A configured filesystem pattern cannot be represented.",
            ),
            Self::InvalidDefinitionName { .. } => macos_report(
                "macos_seatbelt_invalid_definition_name",
                Category::Internal,
                Stage::Prepare,
                "prepare_policy",
                "The generated native policy could not be validated.",
            ),
            Self::InvalidFragment { .. } => macos_report(
                "macos_seatbelt_invalid_fragment",
                Category::Internal,
                Stage::Prepare,
                "prepare_policy",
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
                "validate_backend_config",
                "The helper executable path must be absolute.",
            ),
            Self::ZeroDefaultTimeout { .. } => macos_report(
                "macos_config_zero_default_timeout",
                Category::Configuration,
                Stage::ConfigLoad,
                "validate_backend_config",
                "The default workload timeout must be nonzero.",
            ),
            Self::SeatbeltExecutableNotAbsolute { .. } => macos_report(
                "macos_config_seatbelt_executable_not_absolute",
                Category::Configuration,
                Stage::ConfigLoad,
                "validate_backend_config",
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
                "manage_helper",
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
                "manage_helper",
                "A macOS helper control operation did not complete.",
            ),
            Self::Field(_) => macos_report(
                "macos_helper_field",
                Category::Runtime,
                Stage::Unknown,
                "manage_helper",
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
                "validate_helper",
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
                "manage_helper",
                "The macOS helper returned an unexpected result.",
            ),
            Self::Remote {
                stage, native_code, ..
            } => {
                let (category, phase, operation) = match stage {
                    MacosHelperStage::Authentication | MacosHelperStage::Protocol => {
                        (Category::Runtime, Stage::Unknown, "manage_helper")
                    }
                    MacosHelperStage::ProcessStart => {
                        (Category::Launch, Stage::Spawn, "create_process")
                    }
                    MacosHelperStage::ProcessWait => {
                        (Category::Runtime, Stage::Wait, "wait_process")
                    }
                    MacosHelperStage::CoalitionCleanup => {
                        (Category::Cleanup, Stage::Cleanup, "cleanup_boundary")
                    }
                    MacosHelperStage::Deadline => {
                        (Category::Unsupported, Stage::Unknown, "manage_timeout")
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
                "cleanup_boundary",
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
        MacosHelperOperation::Configuration => (Category::Setup, Stage::Prepare, "validate_helper"),
        MacosHelperOperation::Identity | MacosHelperOperation::Bootstrap => {
            (Category::Setup, Stage::Prepare, "prepare_helper")
        }
        MacosHelperOperation::Bootout | MacosHelperOperation::Cleanup => {
            (Category::Cleanup, Stage::Cleanup, "cleanup_boundary")
        }
        MacosHelperOperation::Transport => (Category::Runtime, Stage::Unknown, "manage_helper"),
        MacosHelperOperation::StandardStreams => {
            (Category::Stream, Stage::Prepare, "prepare_stream")
        }
        MacosHelperOperation::ProcessStart => (Category::Launch, Stage::Spawn, "create_process"),
        MacosHelperOperation::ProcessWait => (Category::Runtime, Stage::Wait, "wait_process"),
    }
}

fn macos_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
) -> BackendDiagnosticMetadata {
    BackendDiagnosticMetadata::new("macos_native_error", None)
        .with_classification(code, category, stage, summary, Some("macos"))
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
