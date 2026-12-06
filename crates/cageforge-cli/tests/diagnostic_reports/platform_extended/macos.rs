// SPDX-License-Identifier: Apache-2.0

//! Platform-owned reports and their explicit wire contracts.

use super::report_case;
use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn macos_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "macos")]
    use cageforge::{
        MacosBackendConfigError as C, MacosBackendError as E, MacosFilesystemError as F,
    };
    #[cfg(target_os = "macos")]
    use cageforge_cli::CliError;
    #[cfg(target_os = "macos")]
    let secret = "private-fixture-value";
    #[cfg(target_os = "macos")]
    let path = || std::path::PathBuf::from(secret);
    #[cfg(target_os = "macos")]
    let io = || std::io::Error::from_raw_os_error(5);
    report_case!("macos", "macos_filesystem_external_ownership", "macos_filesystem_external_ownership", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem ownership is not supported by this backend.", "";
        F::ExternalOwnership, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_required_path_missing", "macos_filesystem_required_path_missing", (Category::Configuration, Stage::Prepare), "prepare_filesystem", "A required filesystem resource is unavailable.", "";
        F::RequiredPathMissing { path: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_metadata", "macos_filesystem_metadata", (Category::Setup, Stage::Prepare), "inspect_filesystem", "A required filesystem resource could not be inspected.", "io";
        F::Metadata { path: path(), source: io() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_symlink", "macos_filesystem_symlink", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A filesystem resource failed validation.", "";
        F::Symlink { path: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_read_only_outside_root", "macos_filesystem_read_only_outside_root", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A read-only resource is outside its configured root.", "";
        F::ReadOnlyOutsideRoot { path: path(), root: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_invalid_scope", "macos_filesystem_invalid_scope", (Category::Configuration, Stage::Prepare), "validate_filesystem", "A configured filesystem scope is invalid.", "";
        F::InvalidScope { path: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_glob_root_not_utf8", "macos_filesystem_glob_root_not_utf8", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "A filesystem pattern root could not be represented.", "";
        F::GlobRootNotUtf8 { path: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_glob_canonical_path_not_utf8", "macos_filesystem_glob_canonical_path_not_utf8", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "A filesystem pattern target could not be represented.", "";
        F::GlobCanonicalPathNotUtf8 { path: path() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_filesystem_non_deny_glob", "macos_filesystem_non_deny_glob", (Category::Unsupported, Stage::Prepare), "prepare_filesystem", "The requested filesystem pattern mode is not supported.", "";
        F::NonDenyGlob { pattern: secret.to_owned() }, E::Filesystem, CliError::Macos);
    report_case!("macos", "macos_parent_death_channel", "macos_parent_death_channel", (Category::Setup, Stage::Prepare), "prepare_boundary", "A required process resource could not be prepared.", "io";
        E::ParentDeathChannel { source: io() }, CliError::Macos);
    report_case!("macos", "macos_boundary_owned_by_recovery", "macos_boundary_owned_by_recovery", (Category::Cleanup, Stage::Cleanup), "cleanup_boundary", "The workload boundary is no longer controllable through this handle.", "";
        E::BoundaryOwnedByRecovery, CliError::Macos);
    report_case!("macos", "macos_timeout_watchdog_setup", "macos_timeout_watchdog_setup", (Category::Setup, Stage::Prepare), "prepare_timeout", "The workload timeout could not be prepared.", "io";
        E::TimeoutWatchdogSetup { source: io() }, CliError::Macos);
    report_case!("macos", "macos_timeout_watchdog_panicked", "macos_timeout_watchdog_panicked", (Category::Internal, Stage::Run), "enforce_timeout", "The workload timeout operation failed.", "";
        E::TimeoutWatchdogPanicked, CliError::Macos);
    report_case!("macos", "macos_timeout_watchdog_lock_poisoned", "macos_timeout_watchdog_lock_poisoned", (Category::Internal, Stage::Unknown), "manage_timeout", "The workload timeout operation could not be synchronized.", "";
        E::TimeoutWatchdogLockPoisoned, CliError::Macos);
    report_case!("macos", "macos_timeout_out_of_range", "macos_timeout_out_of_range", (Category::Unsupported, Stage::Prepare), "prepare_timeout", "The requested workload timeout cannot be represented.", "";
        E::TimeoutOutOfRange { timeout_ms: 10 }, CliError::Macos);
    report_case!("macos", "macos_process_group", "macos_process_group", (Category::Runtime, Stage::Unknown), "manage_process", "A workload process operation failed.", "io";
        E::ProcessGroup { source: io() }, CliError::Macos);
    report_case!("macos", "macos_versioned_process_signalling_unavailable", "macos_versioned_process_signalling_unavailable", (Category::Unsupported, Stage::Cleanup), "cleanup_boundary", "A required process cleanup operation is unavailable on this host.", "";
        E::VersionedProcessSignallingUnavailable, CliError::Macos);
    report_case!("macos", "macos_process_group_pid_out_of_range", "macos_process_group_pid_out_of_range", (Category::Unsupported, Stage::Unknown), "manage_process", "A workload process identifier cannot be represented.", "";
        E::ProcessGroupPidOutOfRange { pid: 1 }, CliError::Macos);
    report_case!("macos", "macos_process_group_id_invalid", "macos_process_group_id_invalid", (Category::Internal, Stage::Unknown), "manage_process", "A workload process identifier was invalid.", "";
        E::ProcessGroupIdInvalid, CliError::Macos);
    report_case!("macos", "macos_environment_preparation", "macos_environment_preparation", (Category::Composition, Stage::Prepare), "prepare_environment", "The workload environment could not be prepared.", "cause";
        E::EnvironmentPreparation { source: cageforge::CommandError::EmptyProgram }, CliError::Macos);
    report_case!("macos", "macos_seatbelt_executable", "macos_seatbelt_executable", (Category::Setup, Stage::Prepare), "inspect_launcher", "The installed macOS launcher could not be inspected.", "io";
        E::SeatbeltExecutable { path: path(), source: io() }, CliError::Macos);
    report_case!("macos", "macos_seatbelt_executable_symlink", "macos_seatbelt_executable_symlink", (Category::Configuration, Stage::Prepare), "validate_launcher", "The configured macOS launcher failed validation.", "";
        E::SeatbeltExecutableSymlink { path: path() }, CliError::Macos);
    report_case!("macos", "macos_seatbelt_executable_not_regular", "macos_seatbelt_executable_not_regular", (Category::Configuration, Stage::Prepare), "validate_launcher", "The configured macOS launcher is not a regular file.", "";
        E::SeatbeltExecutableNotRegular { path: path() }, CliError::Macos);
    report_case!("macos", "macos_config_helper_not_absolute", "macos_config_helper_not_absolute", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The helper executable path must be absolute.", "";
        C::HelperNotAbsolute { path: path() }, CliError::MacosConfig);
    report_case!("macos", "macos_config_zero_default_timeout", "macos_config_zero_default_timeout", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The default workload timeout must be nonzero.", "";
        C::ZeroDefaultTimeout, CliError::MacosConfig);
    report_case!("macos", "macos_config_seatbelt_executable_not_absolute", "macos_config_seatbelt_executable_not_absolute", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The configured macOS launcher path must be absolute.", "";
        C::SeatbeltExecutableNotAbsolute { path: path() }, CliError::MacosConfig);
}
