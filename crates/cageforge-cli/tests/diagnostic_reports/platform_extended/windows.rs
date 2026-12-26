// SPDX-License-Identifier: Apache-2.0

//! Platform-owned reports and their explicit wire contracts.

use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn windows_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "windows")]
    use cageforge::WindowsBackendError as E;
    #[cfg(target_os = "windows")]
    use cageforge_cli::CliError;
    #[cfg(target_os = "windows")]
    let io = || std::io::Error::from_raw_os_error(5);
    report_case!("windows", "windows_mxc_unavailable", "windows_mxc_unavailable", (Category::Unsupported, Stage::Prepare), "select_backend", "The Windows MXC backend is unavailable on this host.", "";
        E::MxcUnavailable, CliError::Windows);
    report_case!("windows", "windows_mxc_probe", "windows_mxc_probe", (Category::Setup, Stage::Prepare), "probe_mxc", "Windows could not verify MXC support.", "";
        E::MxcProbe, CliError::Windows);
    report_case!("windows", "windows_mxc_glob_unsupported", "windows_mxc_glob_unsupported", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The faster Windows MXC backend does not support glob patterns. Only the slower ACL backend supports them. Specify an exact file or directory path.", "";
        E::MxcGlobUnsupported, CliError::Windows);
    report_case!("windows", "windows_mxc_policy", "windows_mxc_policy", (Category::Unsupported, Stage::Prepare), "prepare_policy", "MXC requires existing scope paths.", "";
        E::MxcPolicy("MXC requires existing scope paths."), CliError::Windows);
    report_case!("windows", "windows_mxc_process", "windows_mxc_process", (Category::Runtime, Stage::Unknown), "manage_process", "The Windows MXC process operation failed.", "io";
        E::MxcProcess(Box::new(io())), CliError::Windows);
    report_case!("windows", "windows_filesystem_shape", "windows_filesystem_shape", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem shape is not supported by this backend.", "filesystem_shape_cause";
        E::FilesystemShape(cageforge::WindowsFilesystemShapeError::ExternalOwnership), CliError::Windows);
    report_case!("windows", "windows_network_combination", "windows_network_combination", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested network settings are not supported together.", "network_combination_cause";
        E::NetworkCombination(cageforge::WindowsNetworkCombinationError::ExternalOwnership), CliError::Windows);
    report_case!("windows", "windows_network_gateway", "windows_network_gateway", (Category::Setup, Stage::Prepare), "initialize_gateway", "The network gateway could not be initialized.", "";
        E::NetworkGateway(cageforge::WindowsNetworkGatewayError::SharedRegistryPoisoned), CliError::Windows);
    report_case!("windows", "windows_network_runtime", "windows_network_runtime", (Category::Runtime, Stage::Run), "run_gateway", "The network gateway failed during execution.", "";
        E::NetworkRuntime(cageforge::WindowsNetworkRuntimeError::StatePoisoned), CliError::Windows);
    report_case!("windows", "windows_local_ipc_enforcement", "windows_local_ipc_enforcement", (Category::Runtime, Stage::Unknown), "manage_local_ipc", "A local IPC resource could not be prepared or released.", "io";
        E::LocalIpcEnforcement { source: Box::new(io()) }, CliError::Windows);
    report_case!("windows", "windows_invalid_lowering_modes", "windows_invalid_lowering_modes", (Category::Internal, Stage::Prepare), "prepare_policy", "The backend could not validate the prepared policy.", "";
        E::InvalidLoweringModes { filesystem: cageforge::FilesystemMode::Restricted, network: cageforge::NetworkMode::Disabled }, CliError::Windows);
    report_case!("windows", "windows_environment_preparation", "windows_environment_preparation", (Category::Composition, Stage::Prepare), "prepare_environment", "The workload environment could not be prepared.", "cause";
        E::EnvironmentPreparation { source: cageforge::CommandError::EmptyProgram }, CliError::Windows);
    report_case!("windows", "windows_request_encoding", "windows_request_encoding", (Category::Configuration, Stage::Prepare), "prepare_request", "A command request value cannot be represented.", "";
        E::RequestEncoding { field: "fixture" }, CliError::Windows);
    report_case!("windows", "windows_filesystem_planning", "windows_filesystem_planning", (Category::Composition, Stage::Prepare), "prepare_filesystem", "The requested filesystem policy could not be prepared safely.", "io";
        E::FilesystemPlanning { source: Box::new(io()) }, CliError::Windows);
    report_case!("windows", "windows_filesystem_enforcement", "windows_filesystem_enforcement", (Category::Runtime, Stage::Unknown), "manage_filesystem", "A required filesystem operation failed.", "io";
        E::FilesystemEnforcement { source: Box::new(io()) }, CliError::Windows);
    report_case!("windows", "windows_runner_protocol", "windows_runner_protocol", (Category::Runtime, Stage::Unknown), "manage_process", "The workload control operation did not complete.", "io";
        E::RunnerProtocol(cageforge::WindowsRunnerProtocolError::LengthRead { source: io() }), CliError::Windows);
    report_case!("windows", "windows_runner_boundary", "windows_runner_boundary", (Category::Runtime, Stage::Unknown), "manage_process", "A required workload process operation failed.", "io";
        E::RunnerBoundary { source: Box::new(io()) }, CliError::Windows);
    report_case!("windows", "windows_runner_dispatcher_start", "windows_runner_dispatcher_start", (Category::Setup, Stage::Prepare), "prepare_process", "The workload lifecycle worker could not be started.", "io";
        E::RunnerDispatcherStart { source: io() }, CliError::Windows);
    report_case!("windows", "windows_timeout_watchdog_start", "windows_timeout_watchdog_start", (Category::Setup, Stage::Prepare), "prepare_timeout", "The workload timeout could not be prepared.", "io";
        E::TimeoutWatchdogStart { source: io() }, CliError::Windows);
    report_case!("windows", "windows_runner_lifecycle", "windows_runner_lifecycle", (Category::Runtime, Stage::Unknown), "manage_process", "The workload lifecycle operation failed.", "io";
        E::RunnerLifecycle { source: Box::new(io()) }, CliError::Windows);
}

#[test]
fn windows_standard_stream_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "windows")]
    use cageforge::{WindowsBackendError as E, WindowsStandardStreamError as S};
    #[cfg(target_os = "windows")]
    use cageforge_cli::CliError;
    report_case!("windows", "windows_stream_pipe_create", "windows_stream_pipe_create", (Category::Stream, Stage::Prepare), "prepare_stream", "The standard-stream pipe could not be created.", "stdout_win32";
        S::PipeCreate { stream: "stdout", code: 5 }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_invalid_pipe", "windows_stream_invalid_pipe", (Category::Stream, Stage::Prepare), "prepare_stream", "The operating system returned an invalid standard-stream pipe.", "stderr";
        S::InvalidPipe { stream: "stderr" }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_missing_inherited_handle", "windows_stream_missing_inherited_handle", (Category::Stream, Stage::Prepare), "prepare_stream", "The parent process has no handle for the requested inherited stream.", "stdout";
        S::MissingInheritedHandle { stream: "stdout" }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_inherited_handle_query", "windows_stream_inherited_handle_query", (Category::Stream, Stage::Prepare), "prepare_stream", "The inherited standard-stream handle could not be queried.", "stdin_win32";
        S::InheritedHandleQuery { stream: "stdin", code: 5 }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_null_open", "windows_stream_null_open", (Category::Stream, Stage::Prepare), "prepare_stream", "The null device could not be opened for the standard stream.", "stdout_win32";
        S::NullOpen { stream: "stdout", code: 5 }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_handle_duplicate", "windows_stream_handle_duplicate", (Category::Stream, Stage::Prepare), "prepare_stream", "The prepared standard-stream handle could not be transferred.", "stdout_win32";
        S::HandleDuplicate { stream: "stdout", code: 5 }, E::StandardStream, CliError::Windows);
    report_case!("windows", "windows_stream_invalid_handle_duplicate", "windows_stream_invalid_handle_duplicate", (Category::Stream, Stage::Prepare), "prepare_stream", "The operating system returned an invalid standard-stream handle.", "";
        S::InvalidHandleDuplicate { stream: "private-fixture-value" }, E::StandardStream, CliError::Windows);
}

#[test]
fn windows_unsupported_input_combinations_have_named_reports() {
    #[cfg(target_os = "windows")]
    use cageforge::{WindowsFilesystemShapeError as F, WindowsNetworkCombinationError as N};
    report_case!("windows", "windows_filesystem_external_ownership", "windows_filesystem_external_ownership", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "This backend does not support external filesystem ownership.", "";
        F::ExternalOwnership);
    report_case!("windows", "windows_filesystem_base_unavailable", "windows_filesystem_base_unavailable", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem policy does not provide the required runtime base.", "";
        F::MissingReadablePlatformBase);
    report_case!("windows", "windows_filesystem_scope_unsupported", "windows_filesystem_scope_unsupported", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested conventional temporary scope is not supported on Windows.", "";
        F::SlashTmpScope);
    report_case!("windows", "windows_filesystem_glob_unbounded", "windows_filesystem_glob_unbounded", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem glob exceeds the supported search bounds.", "";
        F::UnboundedRootGlob);
    report_case!("windows", "windows_network_external_ownership", "windows_network_external_ownership", (Category::Unsupported, Stage::Prepare), "prepare_network", "This backend does not support external network ownership.", "";
        N::ExternalOwnership);
    report_case!("windows", "windows_network_unix_socket_policy", "windows_network_unix_socket_policy", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested Unix socket policy is not supported on Windows.", "";
        N::UnixSocketPolicy);
    report_case!("windows", "windows_network_filesystem_combination_unsupported", "windows_network_filesystem_combination_unsupported", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested filesystem and network modes are not supported together.", "";
        N::UnrestrictedFilesystemWithRestrictedNetwork);
    report_case!("windows", "windows_network_identity_combination_unsupported", "windows_network_identity_combination_unsupported", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested filesystem policy and process identity mode are not supported together.", "";
        N::RestrictedFilesystemWithCurrentIdentity);
}
