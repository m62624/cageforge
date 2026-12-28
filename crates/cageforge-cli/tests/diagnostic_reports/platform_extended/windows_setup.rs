// SPDX-License-Identifier: Apache-2.0

//! Typed setup report contracts; no setup operation is executed.

use cageforge::{DiagnosticCategory as Category, DiagnosticStage as Stage};

#[test]
fn windows_setup_reports_have_named_snapshots_and_typed_parity() {
    #[cfg(target_os = "windows")]
    use cageforge::{WindowsBackendError as E, WindowsSetupError as S};
    #[cfg(target_os = "windows")]
    use cageforge_cli::CliError;
    #[cfg(target_os = "windows")]
    let secret = "private-fixture-value";
    #[cfg(target_os = "windows")]
    let path = || std::path::PathBuf::from(secret);
    #[cfg(target_os = "windows")]
    let io = || std::io::Error::from_raw_os_error(5);
    #[cfg(target_os = "windows")]
    let json_error = || serde_json::from_str::<serde_json::Value>(secret).unwrap_err();
    report_case!("windows", "windows_setup_program_data_unavailable", "windows_setup_program_data_unavailable", (Category::Setup, Stage::Prepare), "locate_setup", "The Windows setup directory could not be resolved.", "hresult";
        S::ProgramDataUnavailable { code: 0x80004005u32 as i32 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_current_user_sid", "windows_setup_current_user_sid", (Category::Setup, Stage::Prepare), "verify_setup", "The current Windows user identity could not be read.", "io";
        S::CurrentUserSid { source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_missing", "windows_setup_missing", (Category::Setup, Stage::Prepare), "verify_setup", "The required Windows setup is missing.", "";
        S::Missing { path: path() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_maintenance_file", "windows_setup_maintenance_file", (Category::Setup, Stage::Prepare), "access_maintenance_settings", "The protected ACL maintenance file could not be verified or updated.", "io";
        S::MaintenanceFile { path: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_maintenance_conflict", "windows_setup_maintenance_conflict", (Category::Setup, Stage::Prepare), "update_maintenance_settings", "Another edit changed the ACL maintenance settings. Read them again and retry.", "";
        S::MaintenanceConflict, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_maintenance_invalid", "windows_setup_maintenance_invalid", (Category::Configuration, Stage::ConfigLoad), "validate_maintenance_settings", "Check the fields, units and database thresholds in maintenance.toml.", "";
        S::MaintenanceInvalid { detail: secret.to_owned() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_state_read", "windows_setup_state_read", (Category::Setup, Stage::Prepare), "read_setup", "The Windows setup state could not be read.", "io";
        S::StateRead { path: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_state_path_unsafe", "windows_setup_state_path_unsafe", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows setup state failed path validation.", "";
        S::StatePathUnsafe { path: path(), source: cageforge::SetupPinnedFileError::Relative { path: path() } }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_state_decode", "windows_setup_state_decode", (Category::Setup, Stage::Prepare), "read_setup", "The Windows setup state could not be decoded.", "";
        S::StateDecode { path: path(), source: json_error() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_version_mismatch", "windows_setup_version_mismatch", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows setup state version is incompatible with this build.", "";
        S::VersionMismatch { expected: 1, actual: 2 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_owner_mismatch", "windows_setup_owner_mismatch", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows setup belongs to a different owner.", "";
        S::OwnerMismatch { expected: secret.to_owned(), actual: secret.to_owned() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_legacy_acl", "windows_setup_legacy_acl", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows ACL installation predates backend selection.", "";
        S::LegacyAcl, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_account_identity_mismatch", "windows_setup_account_identity_mismatch", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows setup account identity could not be verified.", "";
        S::AccountIdentityMismatch, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_verification", "windows_setup_verification", (Category::Setup, Stage::Prepare), "verify_setup", "A mandatory Windows setup verification failed.", "io";
        S::Verification(cageforge::WindowsSetupVerificationError::CapabilityStateRead { path: path(), source: io() }), E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_account_lookup", "windows_setup_account_lookup", (Category::Setup, Stage::Prepare), "verify_setup", "A required Windows setup account could not be resolved.", "account_cause";
        S::AccountLookup { component: "fixture", source: cageforge::WindowsAccountLookupError::SidRead { account: secret.to_owned(), code: 5 } }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_account_verification", "windows_setup_account_verification", (Category::Setup, Stage::Prepare), "verify_setup", "A required Windows setup account failed verification.", "verification_cause";
        S::AccountVerification(cageforge::WindowsAccountVerificationError::Disabled { account: secret.to_owned() }), E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_current_executable", "windows_setup_current_executable", (Category::Setup, Stage::Prepare), "locate_resources", "The current executable path could not be resolved.", "io";
        S::CurrentExecutable { source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_bundled_resource_missing", "windows_setup_bundled_resource_missing", (Category::Setup, Stage::Prepare), "locate_resources", "A required Windows setup resource is unavailable.", "";
        S::BundledResourceMissing { resource: "fixture", executable: path() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_executable_directory_missing", "windows_setup_executable_directory_missing", (Category::Setup, Stage::Prepare), "locate_resources", "The executable directory could not be resolved.", "";
        S::ExecutableDirectoryMissing { executable: path() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_resource_read", "windows_setup_helper_resource_read", (Category::Setup, Stage::Prepare), "read_resource", "A required Windows setup resource could not be read.", "io";
        S::HelperResourceRead { path: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_resource_unsafe", "windows_setup_helper_resource_unsafe", (Category::Setup, Stage::Prepare), "verify_resource", "A required Windows setup resource failed validation.", "";
        S::HelperResourceUnsafe { path: path(), source: cageforge::ValidatedPathError::Relative { path: path() } }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_request_temporary_directory", "windows_setup_request_temporary_directory", (Category::Setup, Stage::Prepare), "prepare_setup_request", "A setup request resource could not be created.", "io";
        S::RequestTemporaryDirectory { parent: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_request_serialize", "windows_setup_request_serialize", (Category::Internal, Stage::Prepare), "prepare_setup_request", "The setup request could not be encoded.", "";
        S::RequestSerialize { path: path(), source: json_error() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_request_too_large", "windows_setup_request_too_large", (Category::Limit, Stage::Prepare), "prepare_setup_request", "The setup request exceeded the supported size limit.", "";
        S::RequestTooLarge { path: path(), actual: 2, maximum: 1 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_request_write", "windows_setup_request_write", (Category::Setup, Stage::Prepare), "prepare_setup_request", "The setup request could not be written.", "io";
        S::RequestWrite { path: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_launch", "windows_setup_helper_launch", (Category::Setup, Stage::Unknown), "run_setup_helper", "The Windows setup helper could not complete its operation.", "elevation_cause";
        S::HelperLaunch { path: path(), source: cageforge::WindowsElevationError::Wait { source: io() } }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_response_missing", "windows_setup_helper_response_missing", (Category::Setup, Stage::Wait), "read_setup_result", "The Windows setup helper did not report a result.", "exit_io";
        S::HelperResponseMissing { path: path(), exit_code: 0xc0000005, last_checkpoint: Some(secret.to_owned()), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_response_read", "windows_setup_response_read", (Category::Setup, Stage::Wait), "read_setup_result", "The Windows setup result could not be read.", "io";
        S::ResponseRead { path: path(), source: io() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_response_too_large", "windows_setup_response_too_large", (Category::Limit, Stage::Wait), "read_setup_result", "The Windows setup result exceeded the supported size limit.", "";
        S::ResponseTooLarge { path: path(), actual: 2, maximum: 1 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_response_decode", "windows_setup_response_decode", (Category::Setup, Stage::Wait), "read_setup_result", "The Windows setup result could not be decoded.", "";
        S::ResponseDecode { path: path(), source: json_error() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_response_version_mismatch", "windows_setup_response_version_mismatch", (Category::Setup, Stage::Wait), "read_setup_result", "The Windows setup result version is incompatible with this build.", "";
        S::ResponseVersionMismatch { expected: 1, actual: 2 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_exit_mismatch", "windows_setup_helper_exit_mismatch", (Category::Setup, Stage::Wait), "read_setup_result", "The Windows setup helper exit code disagreed with its reported result.", "exit";
        S::HelperExitMismatch { exit_code: 0xc0000005 }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_elevation_canceled", "windows_setup_elevation_canceled", (Category::Permission, Stage::Authorize), "request_setup_approval", "The Windows setup approval was canceled by the user.", "owner";
        S::ElevationCanceled, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_active_sandboxes", "windows_setup_active_sandboxes", (Category::Cleanup, Stage::Cleanup), "uninstall_setup", "Close open Cageforge runtimes and sessions and wait for their commands to finish before removing Windows setup.", "";
        S::ActiveSandboxes, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_owner_setup_conflict", "windows_setup_owner_setup_conflict", (Category::Setup, Stage::Prepare), "verify_setup", "The Windows setup is already associated with another state directory.", "";
        S::OwnerSetupConflict { detail: secret.to_owned() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_setup_lifecycle_active", "windows_setup_setup_lifecycle_active", (Category::Setup, Stage::Unknown), "manage_setup", "Another Windows setup operation is active.", "";
        S::SetupLifecycleActive, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_uninstall_coordination", "windows_setup_uninstall_coordination", (Category::Cleanup, Stage::Cleanup), "uninstall_setup", "The Windows setup removal could not be coordinated.", "io";
        S::UninstallCoordination { source: Box::new(io()) }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_uninstall_filesystem_cleanup", "windows_setup_uninstall_filesystem_cleanup", (Category::Cleanup, Stage::Cleanup), "uninstall_setup", "The Windows setup filesystem cleanup could not be completed.", "io";
        S::UninstallFilesystemCleanup { source: Box::new(io()) }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_failed", "windows_setup_helper_failed", (Category::Setup, Stage::Prepare), "run_setup_helper", "The Windows setup helper reported a failure. The native status namespace and exact authorization cause are not established.", "unclassified";
        S::HelperFailed { stage: cageforge::WindowsSetupStage::Request, code: cageforge::WindowsSetupFailureCode::RequestRead, native_code: Some(5), detail: secret.to_owned() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
    report_case!("windows", "windows_setup_helper_failed_uninstall", "windows_setup_helper_failed", (Category::Cleanup, Stage::Cleanup), "run_setup_helper", "The Windows setup helper reported a failure. The native status namespace and exact authorization cause are not established.", "unclassified";
        S::HelperFailed { stage: cageforge::WindowsSetupStage::Uninstall, code: cageforge::WindowsSetupFailureCode::Cleanup, native_code: Some(5), detail: secret.to_owned() }, E::Setup, CliError::Windows, CliError::WindowsSetup);
}
