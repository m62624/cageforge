// SPDX-License-Identifier: Apache-2.0

//! Platform-owned reports and their explicit wire contracts.

use super::report_case;
use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn macos_components_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "macos")]
    use cageforge::{
        MacosBackendError as E, MacosHelperError as H, MacosNetworkError as N,
        SeatbeltProfileError as S,
    };
    #[cfg(target_os = "macos")]
    use cageforge_cli::CliError;
    #[cfg(target_os = "macos")]
    let secret = "private-fixture-value";
    #[cfg(target_os = "macos")]
    let path = || std::path::PathBuf::from(secret);
    #[cfg(target_os = "macos")]
    let io = || std::io::Error::from_raw_os_error(5);
    report_case!("macos", "macos_network_external_ownership", "macos_network_external_ownership", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested network ownership is not supported by this backend.", "";
        N::ExternalOwnership, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_unix_socket_policy", "macos_network_unix_socket_policy", (Category::Unsupported, Stage::Prepare), "prepare_network", "The requested local socket policy cannot be represented.", "";
        N::UnixSocketPolicy { mode: cageforge::UnixSocketMode::Disabled }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_gateway", "macos_network_gateway", (Category::Setup, Stage::Prepare), "initialize_gateway", "The network gateway could not be initialized.", "io";
        N::Gateway { source: cageforge_network_proxy::GatewayError::ResolverInitialization { source: io() } }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_listener", "macos_network_listener", (Category::Setup, Stage::Prepare), "initialize_gateway", "A network gateway resource could not be initialized.", "io";
        N::Listener { source: io() }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_runtime_construction", "macos_network_runtime_construction", (Category::Setup, Stage::Prepare), "initialize_gateway", "The network gateway runtime could not be initialized.", "io";
        N::RuntimeConstruction { source: io() }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_listener_registration", "macos_network_listener_registration", (Category::Setup, Stage::Prepare), "initialize_gateway", "A network gateway resource could not be registered.", "io";
        N::ListenerRegistration { source: io() }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_thread_spawn", "macos_network_thread_spawn", (Category::Setup, Stage::Prepare), "initialize_gateway", "The network gateway worker could not be started.", "io";
        N::ThreadSpawn { source: io() }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_runtime_listener", "macos_network_runtime_listener", (Category::Runtime, Stage::Run), "run_gateway", "A network gateway operation failed during execution.", "io";
        N::RuntimeListener { source: io() }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_startup_channel_closed", "macos_network_startup_channel_closed", (Category::Setup, Stage::Prepare), "initialize_gateway", "The network gateway did not report readiness.", "";
        N::StartupChannelClosed, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_startup_timeout", "macos_network_startup_timeout", (Category::Timeout, Stage::Prepare), "initialize_gateway", "The network gateway startup exceeded its deadline.", "";
        N::StartupTimeout { timeout_ms: 10 }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_runtime_stopped", "macos_network_runtime_stopped", (Category::Runtime, Stage::Run), "run_gateway", "The network gateway stopped unexpectedly.", "";
        N::RuntimeStopped, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_runtime_shutdown_timeout", "macos_network_runtime_shutdown_timeout", (Category::Timeout, Stage::Cleanup), "cleanup_gateway", "The network gateway cleanup exceeded its deadline.", "";
        N::RuntimeShutdownTimeout { timeout_ms: 10 }, E::Network, CliError::Macos);
    report_case!("macos", "macos_network_runtime_panicked", "macos_network_runtime_panicked", (Category::Internal, Stage::Run), "run_gateway", "The network gateway worker failed.", "";
        N::RuntimePanicked, E::Network, CliError::Macos);
    report_case!("macos", "macos_seatbelt_path_metadata", "macos_seatbelt_path_metadata", (Category::Setup, Stage::Prepare), "prepare_filesystem", "A required filesystem resource could not be inspected.", "io";
        S::PathMetadata { path: path(), source: io() }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_seatbelt_symlinked_root", "macos_seatbelt_symlinked_root", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A filesystem root failed validation.", "";
        S::SymlinkedRoot { path: path() }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_seatbelt_path_contains_nul", "macos_seatbelt_path_contains_nul", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A configured path cannot be represented.", "";
        S::PathContainsNul { path: path() }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_seatbelt_glob_contains_nul", "macos_seatbelt_glob_contains_nul", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A configured filesystem pattern cannot be represented.", "";
        S::GlobContainsNul { pattern: secret.to_owned() }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_seatbelt_invalid_definition_name", "macos_seatbelt_invalid_definition_name", (Category::Internal, Stage::Prepare), "prepare_policy", "The generated native policy could not be validated.", "";
        S::InvalidDefinitionName { name: secret.to_owned() }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_seatbelt_invalid_fragment", "macos_seatbelt_invalid_fragment", (Category::Internal, Stage::Prepare), "prepare_policy", "The generated native policy could not be validated.", "";
        S::InvalidFragment { fragment: "fixture" }, E::SeatbeltProfile, CliError::Macos);
    report_case!("macos", "macos_helper_storage", "macos_helper_storage", (Category::Runtime, Stage::Unknown), "manage_helper", "A required macOS helper resource could not be managed.", "io";
        H::Storage(cageforge::MacosHelperStorageError::Io { path: path(), source: io() }), E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_io", "macos_helper_io", (Category::Setup, Stage::Prepare), "validate_helper", "A required macOS helper operation failed.", "io";
        H::Io { operation: cageforge::MacosHelperOperation::Configuration, source: io() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_io_wait", "macos_helper_io", (Category::Runtime, Stage::Wait), "wait_process", "A required macOS helper operation failed.", "io";
        H::Io { operation: cageforge::MacosHelperOperation::ProcessWait, source: io() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_io_cleanup", "macos_helper_io", (Category::Cleanup, Stage::Cleanup), "cleanup_boundary", "A required macOS helper operation failed.", "io";
        H::Io { operation: cageforge::MacosHelperOperation::Cleanup, source: io() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_protocol", "macos_helper_protocol", (Category::Runtime, Stage::Unknown), "manage_helper", "A macOS helper control operation did not complete.", "";
        H::Protocol(cageforge::MacosHelperProtocolError::TooLarge { maximum: 10 }), E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_field", "macos_helper_field", (Category::Runtime, Stage::Unknown), "manage_helper", "A macOS helper control value was invalid.", "";
        H::Field(cageforge::MacosHelperFieldError::Missing { key: c"fixture" }), E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_boundary", "macos_helper_boundary", (Category::Runtime, Stage::Unknown), "manage_boundary", "A required macOS workload boundary operation failed.", "";
        H::Coalition(cageforge::MacosCoalitionError::MissingMembership { pid: 1 }), E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_path", "macos_helper_path", (Category::Configuration, Stage::Prepare), "validate_helper", "The configured helper executable failed validation.", "";
        H::HelperPath { path: path() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_control", "macos_helper_control", (Category::Setup, Stage::Prepare), "prepare_helper", "The macOS helper control operation failed.", "";
        H::Launchctl { operation: cageforge::MacosHelperOperation::Bootstrap, status: std::os::unix::process::ExitStatusExt::from_raw(1 << 8) }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_timeout", "macos_helper_timeout", (Category::Timeout, Stage::Prepare), "validate_helper", "A macOS helper operation exceeded its deadline.", "";
        H::Timeout { operation: cageforge::MacosHelperOperation::Configuration }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_unexpected_response", "macos_helper_unexpected_response", (Category::Runtime, Stage::Unknown), "manage_helper", "The macOS helper returned an unexpected result.", "";
        H::UnexpectedResponse, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_recovery_owned", "macos_helper_recovery_owned", (Category::Cleanup, Stage::Cleanup), "cleanup_boundary", "The workload boundary is no longer controllable through this handle.", "";
        H::RecoveryOwned, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_authentication", "macos_helper_remote_failure", (Category::Runtime, Stage::Unknown), "manage_helper", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::Authentication, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_protocol", "macos_helper_remote_failure", (Category::Runtime, Stage::Unknown), "manage_helper", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::Protocol, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_processstart", "macos_helper_remote_failure", (Category::Launch, Stage::Spawn), "create_process", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::ProcessStart, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_processwait", "macos_helper_remote_failure", (Category::Runtime, Stage::Wait), "wait_process", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::ProcessWait, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_coalitioncleanup", "macos_helper_remote_failure", (Category::Cleanup, Stage::Cleanup), "cleanup_boundary", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::CoalitionCleanup, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
    report_case!("macos", "macos_helper_remote_deadline", "macos_helper_remote_failure", (Category::Unsupported, Stage::Unknown), "manage_timeout", "The macOS helper reported an operational failure. The exact authorization cause is not established.", "io";
        H::Remote { stage: cageforge::MacosHelperStage::Deadline, native_code: Some(5), detail: secret.to_owned() }, E::Helper, CliError::Macos);
}
