// SPDX-License-Identifier: Apache-2.0

//! Windows-specific classification of typed native errors.

mod setup;

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage as Stage, NativeDiagnosticFact,
};

use crate::error::WindowsBackendError;
use crate::runner::protocol::{STDERR_NAME, STDIN_NAME, STDOUT_NAME};
use crate::{
    WindowsFilesystemShapeError, WindowsNetworkCombinationError, WindowsRunnerFailureStage,
    WindowsStandardStreamError,
};

const MANAGE_PROCESS: &str = "manage_process";
const PREPARE_FILESYSTEM: &str = "prepare_filesystem";
const PREPARE_NETWORK: &str = "prepare_network";
const PREPARE_STREAM: &str = "prepare_stream";
const PLATFORM: &str = "windows";
const WINDOWS_NATIVE_ERROR: &str = "windows_native_error";
const WINDOWS_PSEC_UNAVAILABLE: &str = "windows_psec_unavailable";
const WINDOWS_UNSUPPORTED_CAPABILITY: &str = "windows_unsupported_capability";

impl WindowsBackendError {
    /// Select the diagnostic for the outer operation before its nested causes.
    /// Metadata and full reports borrow the same original error.
    pub fn diagnostic_for<'a>(
        error: &'a (dyn std::error::Error + 'static),
    ) -> Option<&'a dyn BackendDiagnostic> {
        Self::find_in_chain(error)
            .or_else(|| crate::WindowsSetupError::find_in_chain(error))
            .or_else(|| crate::WindowsElevationError::find_in_chain(error))
            .or_else(|| crate::WindowsBackendConfigError::find_in_chain(error))
            .or_else(|| crate::WindowsAccountVerificationError::find_in_chain(error))
            .or_else(|| crate::WindowsAccountLookupError::find_in_chain(error))
            .or_else(|| crate::WindowsStandardStreamError::find_in_chain(error))
            .or_else(|| crate::WindowsFilesystemShapeError::find_in_chain(error))
            .or_else(|| crate::WindowsNetworkCombinationError::find_in_chain(error))
    }
}

impl BackendDiagnostic for WindowsBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::PsecUnavailable { operation, native_code } => BackendDiagnosticMetadata::new(WINDOWS_PSEC_UNAVAILABLE, Some("network"))
                .with_guidance("unsupported", crate::error::PSEC_HINT)
                .with_classification(WINDOWS_PSEC_UNAVAILABLE, Category::Unsupported, Stage::Prepare, "This Windows host does not support the requested network mode.", Some(PLATFORM))
                .with_operation(operation)
                .with_native_fact(Some(NativeDiagnosticFact::Win32 { code: *native_code, api: None })),
            Self::UnsupportedCapability {
                capability: cageforge_backend_api::BackendCapability::NetworkWindowsNamedPipeRules,
            } => BackendDiagnosticMetadata::new(
                WINDOWS_UNSUPPORTED_CAPABILITY, Some("local_ipc.windows_named_pipe_mode"),
            )
            .with_guidance("unsupported", crate::error::PIPE_HINT)
            .with_classification(WINDOWS_UNSUPPORTED_CAPABILITY, Category::Unsupported, Stage::Prepare, "Strict Windows named-pipe isolation is unavailable for this command.", Some(PLATFORM))
            .with_capability(cageforge_backend_api::BackendCapability::NetworkWindowsNamedPipeRules),
            Self::UnsupportedCapability { capability } => {
                BackendDiagnosticMetadata::new(WINDOWS_UNSUPPORTED_CAPABILITY, Some("capability"))
                    .with_classification(WINDOWS_UNSUPPORTED_CAPABILITY, Category::Unsupported, Stage::Prepare, "The Windows backend cannot enforce a required capability.", Some(PLATFORM))
                    .with_capability(*capability)
            },
            Self::RunnerLaunch { .. } => {
                BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, None)
                    .with_classification("windows_runner_launch", Category::Launch, Stage::Spawn, "The Windows command runner could not be started. The exact authorization cause is not established.", Some(PLATFORM))
            },
            Self::ProcessTimedOut { .. } => {
                BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, None)
                    .with_classification("windows_process_timed_out", Category::Timeout, Stage::Wait, "The workload exceeded its deadline.", Some(PLATFORM))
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
                let metadata = BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, None)
                    .with_classification(code, category, phase, summary, Some(PLATFORM))
                    .with_operation(operation);
                if let Some(code) = native_code {
                    metadata.with_decision_source(DiagnosticDecisionSource::Os)
                        .with_native_fact(Some(NativeDiagnosticFact::Win32 { code: *code, api: None }))
                } else {
                    metadata
                }
            },
            Self::BackendContract { .. } => BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, None),
            Self::Setup(error) => error.diagnostic_metadata(),
            Self::MxcUnavailable => windows_report("windows_mxc_unavailable", Category::Unsupported, Stage::Prepare, "select_backend", "The Windows MXC backend is unavailable on this host."),
            Self::MxcProbe => windows_report("windows_mxc_probe", Category::Setup, Stage::Prepare, "probe_mxc", "Windows could not verify MXC support."),
            Self::MxcGlobUnsupported => windows_report("windows_mxc_glob_unsupported", Category::Unsupported, Stage::Prepare, "prepare_filesystem", crate::error::MXC_GLOB_HINT),
            Self::MxcPrivateTempProxy => private_temp_report(
                "windows_mxc_private_temp_proxy",
                "MXC cannot combine Proxy with private temporary storage.",
                "Select WindowsBackendMode::Acl (slower), use Temp::Disabled, or disable networking.",
            ),
            Self::MxcPrivateTempSockets => private_temp_report(
                "windows_mxc_private_temp_sockets",
                "MXC needs Windows control of Unix sockets for private temporary storage.",
                "Select WindowsBackendMode::Acl (slower) for offline use. Otherwise allow OS socket policy explicitly or remove all writable paths, including Temp::Private.",
            ),
            Self::MxcPolicy(hint) => windows_report("windows_mxc_policy", Category::Unsupported, Stage::Prepare, "prepare_policy", hint),
            Self::MxcProcess(_) => windows_report("windows_mxc_process", Category::Runtime, Stage::Unknown, "manage_process", "The Windows MXC process operation failed."),
            Self::FilesystemShape { .. } => windows_report("windows_filesystem_shape", Category::Unsupported, Stage::Prepare, PREPARE_FILESYSTEM, "The requested filesystem shape is not supported by this backend."),
            Self::NetworkCombination { .. } => windows_report("windows_network_combination", Category::Unsupported, Stage::Prepare, PREPARE_NETWORK, "The requested network settings are not supported together."),
            Self::NetworkGateway { .. } => windows_report("windows_network_gateway", Category::Setup, Stage::Prepare, "initialize_gateway", "The network gateway could not be initialized."),
            Self::NetworkRuntime { .. } => windows_report("windows_network_runtime", Category::Runtime, Stage::Run, "run_gateway", "The network gateway failed during execution."),
            Self::LocalIpcEnforcement { .. } => windows_report("windows_local_ipc_enforcement", Category::Runtime, Stage::Unknown, "manage_local_ipc", "A local IPC resource could not be prepared or released."),
            Self::InvalidLoweringModes { .. } => windows_report("windows_invalid_lowering_modes", Category::Internal, Stage::Prepare, "prepare_policy", "The backend could not validate the prepared policy."),
            Self::EnvironmentPreparation { .. } => windows_report("windows_environment_preparation", Category::Composition, Stage::Prepare, "prepare_environment", "The workload environment could not be prepared."),
            Self::RequestEncoding { .. } => windows_report("windows_request_encoding", Category::Configuration, Stage::Prepare, "prepare_request", "A command request value cannot be represented."),
            Self::FilesystemPlanning { .. } => windows_report("windows_filesystem_planning", Category::Composition, Stage::Prepare, PREPARE_FILESYSTEM, "The requested filesystem policy could not be prepared safely."),
            Self::FilesystemEnforcement { .. } => windows_report("windows_filesystem_enforcement", Category::Runtime, Stage::Unknown, "manage_filesystem", "A required filesystem operation failed."),
            Self::RunnerProtocol { .. } => windows_report("windows_runner_protocol", Category::Runtime, Stage::Unknown, MANAGE_PROCESS, "The workload control operation did not complete."),
            Self::StandardStream { .. } => windows_report("windows_standard_stream", Category::Stream, Stage::Prepare, PREPARE_STREAM, "A required standard stream could not be prepared."),
            Self::RunnerBoundary { .. } => windows_report("windows_runner_boundary", Category::Runtime, Stage::Unknown, MANAGE_PROCESS, "A required workload process operation failed."),
            Self::RunnerDispatcherStart { .. } => windows_report("windows_runner_dispatcher_start", Category::Setup, Stage::Prepare, "prepare_process", "The workload lifecycle worker could not be started."),
            Self::TimeoutWatchdogStart { .. } => windows_report("windows_timeout_watchdog_start", Category::Setup, Stage::Prepare, "prepare_timeout", "The workload timeout could not be prepared."),
            Self::RunnerLifecycle { .. } => windows_report("windows_runner_lifecycle", Category::Runtime, Stage::Unknown, MANAGE_PROCESS, "The workload lifecycle operation failed."),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        if let Self::BackendContract(error) = self {
            let mut report = error.diagnostic_report();
            report.platform = Some(PLATFORM.to_owned());
            report
        } else if let Self::Setup(error) = self {
            error.diagnostic_report()
        } else if let Self::StandardStream(error) = self {
            error.diagnostic_report()
        } else {
            let mut report = self.diagnostic_metadata().diagnostic_report();
            report = windows_with_io_fact(report, self);
            match self {
                Self::EnvironmentPreparation { source } => {
                    report.with_cause(&source.diagnostic_report())
                }
                Self::FilesystemShape(source) => report.with_cause(&source.diagnostic_report()),
                Self::NetworkCombination(source) => report.with_cause(&source.diagnostic_report()),
                _ => report,
            }
        }
    }
}

impl BackendDiagnostic for WindowsFilesystemShapeError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let (code, summary) = match self {
            Self::ExternalOwnership => (
                "windows_filesystem_external_ownership",
                "This backend does not support external filesystem ownership.",
            ),
            Self::MissingReadablePlatformBase => (
                "windows_filesystem_base_unavailable",
                "The requested filesystem policy does not provide the required runtime base.",
            ),
            Self::SlashTmpScope => (
                "windows_filesystem_scope_unsupported",
                "The requested conventional temporary scope is not supported on Windows.",
            ),
            Self::UnboundedRootGlob => (
                "windows_filesystem_glob_unbounded",
                "The requested filesystem glob exceeds the supported search bounds.",
            ),
        };
        windows_report(
            code,
            Category::Unsupported,
            Stage::Prepare,
            PREPARE_FILESYSTEM,
            summary,
        )
    }
}

impl BackendDiagnostic for WindowsNetworkCombinationError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let (code, summary) = match self {
            Self::ExternalOwnership => (
                "windows_network_external_ownership",
                "This backend does not support external network ownership.",
            ),
            Self::UnixSocketPolicy => (
                "windows_network_unix_socket_policy",
                "The requested Unix socket policy is not supported on Windows.",
            ),
            Self::UnrestrictedFilesystemWithRestrictedNetwork => (
                "windows_network_filesystem_combination_unsupported",
                "The requested filesystem and network modes are not supported together.",
            ),
            Self::RestrictedFilesystemWithCurrentIdentity => (
                "windows_network_identity_combination_unsupported",
                "The requested filesystem policy and process identity mode are not supported together.",
            ),
        };
        windows_report(
            code,
            Category::Unsupported,
            Stage::Prepare,
            PREPARE_NETWORK,
            summary,
        )
    }
}

impl BackendDiagnostic for WindowsStandardStreamError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let (code, stream, native, summary) = match self {
            Self::PipeCreate { stream, code } => (
                "windows_stream_pipe_create",
                *stream,
                Some(*code),
                "The standard-stream pipe could not be created.",
            ),
            Self::InvalidPipe { stream } => (
                "windows_stream_invalid_pipe",
                *stream,
                None,
                "The operating system returned an invalid standard-stream pipe.",
            ),
            Self::MissingInheritedHandle { stream } => (
                "windows_stream_missing_inherited_handle",
                *stream,
                None,
                "The parent process has no handle for the requested inherited stream.",
            ),
            Self::InheritedHandleQuery { stream, code } => (
                "windows_stream_inherited_handle_query",
                *stream,
                Some(*code),
                "The inherited standard-stream handle could not be queried.",
            ),
            Self::NullOpen { stream, code } => (
                "windows_stream_null_open",
                *stream,
                Some(*code),
                "The null device could not be opened for the standard stream.",
            ),
            Self::HandleDuplicate { stream, code } => (
                "windows_stream_handle_duplicate",
                *stream,
                Some(*code),
                "The prepared standard-stream handle could not be transferred.",
            ),
            Self::InvalidHandleDuplicate { stream } => (
                "windows_stream_invalid_handle_duplicate",
                *stream,
                None,
                "The operating system returned an invalid standard-stream handle.",
            ),
        };
        // The public error accepts a string. Only known stream names may be
        // exposed, never arbitrary caller-provided text.
        let field = match stream {
            STDIN_NAME => Some("stdio.stdin"),
            STDOUT_NAME => Some("stdio.stdout"),
            STDERR_NAME => Some("stdio.stderr"),
            _ => None,
        };
        BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, field)
            .with_classification(
                code,
                Category::Stream,
                Stage::Prepare,
                summary,
                Some(PLATFORM),
            )
            .with_operation(PREPARE_STREAM)
            .with_decision_source(if native.is_some() {
                DiagnosticDecisionSource::Os
            } else {
                DiagnosticDecisionSource::Unknown
            })
            .with_native_fact(native.map(|code| NativeDiagnosticFact::Win32 { code, api: None }))
    }
}

fn private_temp_report(
    code: &'static str,
    message: &'static str,
    hint: &'static str,
) -> BackendDiagnosticMetadata {
    BackendDiagnosticMetadata::new(code, Some("filesystem.temp"))
        .with_classification(
            code,
            Category::Unsupported,
            Stage::Prepare,
            message,
            Some(PLATFORM),
        )
        .with_operation("prepare_private_temp")
        .with_decision_source(DiagnosticDecisionSource::Unknown)
        .with_guidance("unsupported", hint)
}

fn windows_report(
    code: &'static str,
    category: Category,
    stage: Stage,
    operation: &'static str,
    summary: &'static str,
) -> BackendDiagnosticMetadata {
    BackendDiagnosticMetadata::new(WINDOWS_NATIVE_ERROR, None)
        .with_classification(code, category, stage, summary, Some(PLATFORM))
        .with_operation(operation)
        .with_decision_source(DiagnosticDecisionSource::Unknown)
}

fn windows_with_io_fact(
    mut report: DiagnosticReport,
    error: &(dyn std::error::Error + 'static),
) -> DiagnosticReport {
    // Preserve actual I/O results but never infer an authorization decision.
    if !report
        .native
        .iter()
        .any(|fact| matches!(fact, NativeDiagnosticFact::Win32 { .. }))
    {
        let mut source = error.source();
        for _ in 0..8 {
            let Some(error) = source else { break };
            if let Some(code) = error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error)
            {
                report.native.push(NativeDiagnosticFact::Win32 {
                    code: code as u32,
                    api: None,
                });
                report.decision_source = Some(DiagnosticDecisionSource::Os);
                break;
            }
            source = error.source();
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use cageforge_backend_api::{BackendDiagnostic, NativeDiagnosticFact};
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    use crate::capability::store::CapabilityStateStoreError;
    use crate::error::WindowsBackendError;
    use crate::filesystem::acl::FilesystemAclError;

    #[test]
    fn filesystem_enforcement_reports_the_state_write_error() {
        let error = CapabilityStateStoreError::Write {
            path: PathBuf::from(r"C:\private-fixture\capabilities.intent"),
            source: io::Error::from_raw_os_error(ERROR_SHARING_VIOLATION as i32),
        };
        let report = WindowsBackendError::filesystem_enforcement(FilesystemAclError::from(error))
            .diagnostic_report();
        assert!(matches!(
            report.native.as_slice(),
            [NativeDiagnosticFact::Win32 {
                code: ERROR_SHARING_VIOLATION,
                ..
            }]
        ));
        assert!(!report.to_json().unwrap().contains("private-fixture"));
    }
}
