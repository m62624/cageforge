// SPDX-License-Identifier: Apache-2.0

//! Typed setup report contracts; no setup operation is executed.

use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn windows_setup_components_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "windows")]
    use cageforge::{
        WindowsAccountLookupError as A, WindowsAccountVerificationError as V,
        WindowsBackendConfigError as C, WindowsElevationError as E,
    };
    #[cfg(target_os = "windows")]
    let secret = "private-fixture-value";
    #[cfg(target_os = "windows")]
    let path = || std::path::PathBuf::from(secret);
    #[cfg(target_os = "windows")]
    let io = || std::io::Error::from_raw_os_error(5);
    report_case!("windows", "windows_elevation_current_process_token", "windows_elevation_current_process_token", (Category::Setup, Stage::Prepare), "request_setup_approval", "The Windows setup approval context could not be read.", "io";
        E::CurrentProcessToken { source: io() });
    report_case!("windows", "windows_elevation_token_elevation", "windows_elevation_token_elevation", (Category::Setup, Stage::Prepare), "request_setup_approval", "The Windows setup approval state could not be read.", "io";
        E::TokenElevation { source: io() });
    report_case!("windows", "windows_elevation_token_elevation_record_truncated", "windows_elevation_token_elevation_record_truncated", (Category::Setup, Stage::Prepare), "request_setup_approval", "The Windows setup approval record was incomplete.", "";
        E::TokenElevationRecordTruncated { expected: 2, actual: 1 });
    report_case!("windows", "windows_elevation_shell_execute", "windows_elevation_shell_execute", (Category::Setup, Stage::Spawn), "run_setup_helper", "Windows could not start the setup helper.", "io";
        E::ShellExecute { source: io() });
    report_case!("windows", "windows_elevation_direct_launch", "windows_elevation_direct_launch", (Category::Setup, Stage::Unknown), "run_setup_helper", "The Windows setup helper could not complete its operation.", "io";
        E::DirectLaunch { source: io() });
    report_case!("windows", "windows_elevation_missing_process_handle", "windows_elevation_missing_process_handle", (Category::Setup, Stage::Spawn), "run_setup_helper", "Windows did not return a setup helper process handle.", "";
        E::MissingProcessHandle);
    report_case!("windows", "windows_elevation_wait", "windows_elevation_wait", (Category::Setup, Stage::Wait), "wait_setup_helper", "Waiting for the Windows setup helper failed.", "io";
        E::Wait { source: io() });
    report_case!("windows", "windows_elevation_unexpected_wait_result", "windows_elevation_unexpected_wait_result", (Category::Setup, Stage::Wait), "wait_setup_helper", "The Windows setup helper returned an unexpected wait result.", "";
        E::UnexpectedWaitResult { result: 5 });
    report_case!("windows", "windows_elevation_exit_code", "windows_elevation_exit_code", (Category::Setup, Stage::Wait), "wait_setup_helper", "The Windows setup helper exit code could not be read.", "io";
        E::ExitCode { source: io() });
    report_case!("windows", "windows_config_zero_default_timeout", "windows_config_zero_default_timeout", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The default workload timeout must be nonzero.", "";
        C::ZeroDefaultTimeout);
    report_case!("windows", "windows_config_relative_state_directory", "windows_config_relative_state_directory", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The Windows setup state directory must be absolute.", "";
        C::RelativeStateDirectory { path: path() }, cageforge_cli::CliError::WindowsConfig);
    report_case!("windows", "windows_config_relative_setup_helper", "windows_config_relative_setup_helper", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The Windows setup helper path must be absolute.", "";
        C::RelativeSetupHelper { path: path() });
    report_case!("windows", "windows_config_relative_command_runner", "windows_config_relative_command_runner", (Category::Configuration, Stage::ConfigLoad), "validate_backend_config", "The Windows command runner path must be absolute.", "";
        C::RelativeCommandRunner { path: path() });
    report_case!("windows", "windows_account_lookup_sid_size_query", "windows_account_lookup_sid_size_query", (Category::Setup, Stage::Prepare), "resolve_account", "A Windows setup account could not be resolved.", "win32";
        A::SidSizeQuery { account: secret.to_owned(), code: 5 });
    report_case!("windows", "windows_account_lookup_sid_read", "windows_account_lookup_sid_read", (Category::Setup, Stage::Prepare), "resolve_account", "A Windows setup account could not be resolved.", "win32";
        A::SidRead { account: secret.to_owned(), code: 5 });
    report_case!("windows", "windows_account_lookup_sid_format", "windows_account_lookup_sid_format", (Category::Setup, Stage::Prepare), "resolve_account", "A Windows setup account identity could not be represented.", "win32";
        A::SidFormat { account: secret.to_owned(), code: 5 });
    report_case!("windows", "windows_account_verify_user_record_read", "windows_account_verify_user_record_read", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account could not be inspected.", "net_api";
        V::UserRecordRead { account: secret.to_owned(), code: 5 });
    report_case!("windows", "windows_account_verify_not_regular_user", "windows_account_verify_not_regular_user", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account did not have the required user classification.", "";
        V::NotRegularUser { account: secret.to_owned(), actual: 0 });
    report_case!("windows", "windows_account_verify_disabled", "windows_account_verify_disabled", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account is disabled.", "";
        V::Disabled { account: secret.to_owned() });
    report_case!("windows", "windows_account_verify_locked", "windows_account_verify_locked", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account is locked.", "";
        V::Locked { account: secret.to_owned() });
    report_case!("windows", "windows_account_verify_group_enumeration", "windows_account_verify_group_enumeration", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account could not be inspected.", "net_api";
        V::GroupEnumeration { account: secret.to_owned(), code: 5 });
    report_case!("windows", "windows_account_verify_invalid_group_entry", "windows_account_verify_invalid_group_entry", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account group record was invalid.", "";
        V::InvalidGroupEntry { account: secret.to_owned() });
    report_case!("windows", "windows_account_verify_group_sid_lookup", "windows_account_verify_group_sid_lookup", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account group could not be resolved.", "account_cause";
        V::GroupSidLookup { account: secret.to_owned(), group: secret.to_owned(), source: cageforge::WindowsAccountLookupError::SidRead { account: secret.to_owned(), code: 5 } });
    report_case!("windows", "windows_account_verify_missing_managed_group", "windows_account_verify_missing_managed_group", (Category::Setup, Stage::Prepare), "verify_account", "A mandatory Windows setup account membership is missing.", "";
        V::MissingManagedGroup { account: secret.to_owned(), group: secret.to_owned() });
    report_case!("windows", "windows_account_verify_privileged_group_membership", "windows_account_verify_privileged_group_membership", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account failed membership verification.", "";
        V::PrivilegedGroupMembership { account: secret.to_owned(), group_sid: secret.to_owned() });
    report_case!("windows", "windows_account_verify_unexpected_group_membership", "windows_account_verify_unexpected_group_membership", (Category::Setup, Stage::Prepare), "verify_account", "A Windows setup account failed membership verification.", "";
        V::UnexpectedGroupMembership { account: secret.to_owned(), group_sid: secret.to_owned() });
}
