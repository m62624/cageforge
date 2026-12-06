// SPDX-License-Identifier: Apache-2.0

//! Platform-owned reports and their explicit wire contracts.

use super::report_case;
use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn windows_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "windows")]
    use cageforge::WindowsBackendError as E;
    #[cfg(target_os = "windows")]
    use cageforge_cli::CliError;
    #[cfg(target_os = "windows")]
    let secret = "private-fixture-value";
    #[cfg(target_os = "windows")]
    let path = || std::path::PathBuf::from(secret);
    #[cfg(target_os = "windows")]
    let io = || std::io::Error::from_raw_os_error(5);
    report_case!("windows", "windows_setup_failed", "windows_setup_failed", (Category::Setup, Stage::Prepare), "prepare_boundary", "The Windows setup operation failed.", "";
        E::Setup(cageforge::WindowsSetupError::Missing { path: path() }), CliError::Windows);
    report_case!("windows", "windows_filesystem_shape", "windows_filesystem_shape", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem shape is not supported by this backend.", "";
        E::FilesystemShape(cageforge::WindowsFilesystemShapeError::ExternalOwnership), CliError::Windows);
    report_case!("windows", "windows_network_combination", "windows_network_combination", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested network settings are not supported together.", "";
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
    report_case!("windows", "windows_standard_stream", "windows_standard_stream", (Category::Stream, Stage::Prepare), "prepare_stream", "A required standard stream could not be prepared.", "";
        E::StandardStream(cageforge::WindowsStandardStreamError::MissingInheritedHandle { stream: "stdout" }), CliError::Windows);
    report_case!("windows", "windows_runner_boundary", "windows_runner_boundary", (Category::Runtime, Stage::Unknown), "manage_process", "A required workload process operation failed.", "io";
        E::RunnerBoundary { source: Box::new(io()) }, CliError::Windows);
    report_case!("windows", "windows_runner_dispatcher_start", "windows_runner_dispatcher_start", (Category::Setup, Stage::Prepare), "prepare_process", "The workload lifecycle worker could not be started.", "io";
        E::RunnerDispatcherStart { source: io() }, CliError::Windows);
    report_case!("windows", "windows_timeout_watchdog_start", "windows_timeout_watchdog_start", (Category::Setup, Stage::Prepare), "prepare_timeout", "The workload timeout could not be prepared.", "io";
        E::TimeoutWatchdogStart { source: io() }, CliError::Windows);
    report_case!("windows", "windows_runner_lifecycle", "windows_runner_lifecycle", (Category::Runtime, Stage::Unknown), "manage_process", "The workload lifecycle operation failed.", "io";
        E::RunnerLifecycle { source: Box::new(io()) }, CliError::Windows);
}
