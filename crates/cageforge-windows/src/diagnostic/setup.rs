// SPDX-License-Identifier: Apache-2.0

//! Windows setup, configuration and account error presentation. This module
//! classifies existing typed results; it changes no setup or native behavior.

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory as Category,
    DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage as Stage, NativeDiagnosticFact,
};

use crate::{
    WindowsAccountLookupError, WindowsAccountVerificationError, WindowsBackendConfigError,
    WindowsElevationError, WindowsSetupError, WindowsSetupStage,
};

use super::{windows_report, windows_with_io_fact};

const PREPARE_SETUP_REQUEST: &str = "prepare_setup_request";
const READ_SETUP: &str = "read_setup";
const READ_SETUP_RESULT: &str = "read_setup_result";
const REQUEST_SETUP_APPROVAL: &str = "request_setup_approval";
const RESOLVE_ACCOUNT: &str = "resolve_account";
const RUN_SETUP_HELPER: &str = "run_setup_helper";
const UNINSTALL_SETUP: &str = "uninstall_setup";
const VALIDATE_BACKEND_CONFIG: &str = "validate_backend_config";
const VERIFY_ACCOUNT: &str = "verify_account";
const VERIFY_SETUP: &str = "verify_setup";
const WAIT_SETUP_HELPER: &str = "wait_setup_helper";

impl BackendDiagnostic for WindowsSetupError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::NativeHelpers(error) => windows_report(
                error.code(),
                Category::Setup,
                Stage::Prepare,
                "verify_native_helpers",
                "Verify that the installed native helpers match this version.",
            ),
            Self::ProgramDataUnavailable { code } => windows_report(
                "windows_setup_program_data_unavailable",
                Category::Setup,
                Stage::Prepare,
                "locate_setup",
                "The Windows setup directory could not be resolved.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::Hresult {
                code: *code as u32,
                api: None,
            })),
            Self::CurrentUserSid { .. } => windows_report(
                "windows_setup_current_user_sid",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The current Windows user identity could not be read.",
            ),
            Self::MxcUnavailable => windows_report(
                "windows_setup_mxc_unavailable",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "Windows cannot confirm MXC support. Check the host or select ACL explicitly.",
            ),
            Self::BackendMissing { backend: "acl" } => windows_report(
                "windows_setup_acl_missing",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "Windows setup does not include ACL.",
            )
            .with_guidance(
                "setup",
                "Stop active sandboxes and call setup.install_for(WindowsSetupTarget::Acl).",
            ),
            Self::BackendMissing { .. } => windows_report(
                "windows_setup_mxc_missing",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "Windows setup does not include MXC Proxy.",
            )
            .with_guidance(
                "setup",
                "Stop active sandboxes and call setup.install_for(WindowsSetupTarget::Mxc).",
            ),
            Self::MaintenanceFile { .. } => windows_report(
                "windows_setup_maintenance_file",
                Category::Setup,
                Stage::Prepare,
                "access_maintenance_settings",
                "The protected ACL maintenance file could not be verified or updated.",
            ),
            Self::MaintenanceConflict => windows_report(
                "windows_setup_maintenance_conflict",
                Category::Setup,
                Stage::Prepare,
                "update_maintenance_settings",
                "Another edit changed the ACL maintenance settings. Read them again and retry.",
            ),
            Self::MaintenanceInvalid { .. } => windows_report(
                "windows_setup_maintenance_invalid",
                Category::Configuration,
                Stage::ConfigLoad,
                "validate_maintenance_settings",
                "Check the fields, units and database thresholds in maintenance.toml.",
            ),
            Self::Missing { .. } => windows_report(
                "windows_setup_missing",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The required Windows setup is missing.",
            ),
            Self::StateRead { .. } => windows_report(
                "windows_setup_state_read",
                Category::Setup,
                Stage::Prepare,
                READ_SETUP,
                "The Windows setup state could not be read.",
            ),
            Self::StatePathUnsafe { .. } => windows_report(
                "windows_setup_state_path_unsafe",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows setup state failed path validation.",
            ),
            Self::StateDecode { .. } => windows_report(
                "windows_setup_state_decode",
                Category::Setup,
                Stage::Prepare,
                READ_SETUP,
                "The Windows setup state could not be decoded.",
            ),
            Self::VersionMismatch { .. } => windows_report(
                "windows_setup_version_mismatch",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows setup state version is incompatible with this build.",
            ),
            Self::OwnerMismatch { .. } => windows_report(
                "windows_setup_owner_mismatch",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows setup belongs to a different owner.",
            ),
            Self::LegacyAcl => windows_report(
                "windows_setup_legacy_acl",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows ACL installation predates backend selection.",
            ),
            Self::AccountIdentityMismatch { .. } => windows_report(
                "windows_setup_account_identity_mismatch",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows setup account identity could not be verified.",
            ),
            Self::Verification { .. } => windows_report(
                "windows_setup_verification",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "A mandatory Windows setup verification failed.",
            ),
            Self::AccountLookup { .. } => windows_report(
                "windows_setup_account_lookup",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "A required Windows setup account could not be resolved.",
            ),
            Self::AccountVerification { .. } => windows_report(
                "windows_setup_account_verification",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "A required Windows setup account failed verification.",
            ),
            Self::CurrentExecutable { .. } => windows_report(
                "windows_setup_current_executable",
                Category::Setup,
                Stage::Prepare,
                "locate_resources",
                "The current executable path could not be resolved.",
            ),
            Self::BundledResourceMissing { .. } => windows_report(
                "windows_setup_bundled_resource_missing",
                Category::Setup,
                Stage::Prepare,
                "locate_resources",
                "A required Windows setup resource is unavailable.",
            ),
            Self::ExecutableDirectoryMissing { .. } => windows_report(
                "windows_setup_executable_directory_missing",
                Category::Setup,
                Stage::Prepare,
                "locate_resources",
                "The executable directory could not be resolved.",
            ),
            Self::HelperResourceRead { .. } => windows_report(
                "windows_setup_helper_resource_read",
                Category::Setup,
                Stage::Prepare,
                "read_resource",
                "A required Windows setup resource could not be read.",
            ),
            Self::HelperResourceUnsafe { .. } => windows_report(
                "windows_setup_helper_resource_unsafe",
                Category::Setup,
                Stage::Prepare,
                "verify_resource",
                "A required Windows setup resource failed validation.",
            ),
            Self::RequestTemporaryDirectory { .. } => windows_report(
                "windows_setup_request_temporary_directory",
                Category::Setup,
                Stage::Prepare,
                PREPARE_SETUP_REQUEST,
                "A setup request resource could not be created.",
            ),
            Self::RequestSerialize { .. } => windows_report(
                "windows_setup_request_serialize",
                Category::Internal,
                Stage::Prepare,
                PREPARE_SETUP_REQUEST,
                "The setup request could not be encoded.",
            ),
            Self::RequestTooLarge { .. } => windows_report(
                "windows_setup_request_too_large",
                Category::Limit,
                Stage::Prepare,
                PREPARE_SETUP_REQUEST,
                "The setup request exceeded the supported size limit.",
            ),
            Self::RequestWrite { .. } => windows_report(
                "windows_setup_request_write",
                Category::Setup,
                Stage::Prepare,
                PREPARE_SETUP_REQUEST,
                "The setup request could not be written.",
            ),
            Self::HelperLaunch { .. } => windows_report(
                "windows_setup_helper_launch",
                Category::Setup,
                Stage::Unknown,
                RUN_SETUP_HELPER,
                "The Windows setup helper could not complete its operation.",
            ),
            Self::HelperResponseMissing { exit_code, .. } => windows_report(
                "windows_setup_helper_response_missing",
                Category::Setup,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup helper did not report a result.",
            )
            .with_native_fact(Some(NativeDiagnosticFact::ProcessExit { code: *exit_code })),
            Self::ResponseRead { .. } => windows_report(
                "windows_setup_response_read",
                Category::Setup,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup result could not be read.",
            ),
            Self::ResponseTooLarge { .. } => windows_report(
                "windows_setup_response_too_large",
                Category::Limit,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup result exceeded the supported size limit.",
            ),
            Self::ResponseDecode { .. } => windows_report(
                "windows_setup_response_decode",
                Category::Setup,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup result could not be decoded.",
            ),
            Self::ResponseVersionMismatch { .. } => windows_report(
                "windows_setup_response_version_mismatch",
                Category::Setup,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup result version is incompatible with this build.",
            ),
            Self::HelperExitMismatch { exit_code, .. } => windows_report(
                "windows_setup_helper_exit_mismatch",
                Category::Setup,
                Stage::Wait,
                READ_SETUP_RESULT,
                "The Windows setup helper exit code disagreed with its reported result.",
            )
            .with_native_fact(Some(NativeDiagnosticFact::ProcessExit { code: *exit_code })),
            Self::ElevationCanceled => windows_report(
                "windows_setup_elevation_canceled",
                Category::Permission,
                Stage::Authorize,
                REQUEST_SETUP_APPROVAL,
                "The Windows setup approval was canceled by the user.",
            )
            .with_decision_source(DiagnosticDecisionSource::Owner),
            Self::ActiveSandboxes { .. } => windows_report(
                "windows_setup_active_sandboxes",
                Category::Cleanup,
                Stage::Cleanup,
                UNINSTALL_SETUP,
                "Close open Cageforge runtimes and sessions and wait for their commands to finish before removing Windows setup.",
            ),
            Self::OwnerSetupConflict { .. } => windows_report(
                "windows_setup_owner_setup_conflict",
                Category::Setup,
                Stage::Prepare,
                VERIFY_SETUP,
                "The Windows setup is already associated with another state directory.",
            ),
            Self::SetupLifecycleActive { .. } => windows_report(
                "windows_setup_setup_lifecycle_active",
                Category::Setup,
                Stage::Unknown,
                "manage_setup",
                "Another Windows setup operation is active.",
            ),
            Self::UninstallCoordination { .. } => windows_report(
                "windows_setup_uninstall_coordination",
                Category::Cleanup,
                Stage::Cleanup,
                UNINSTALL_SETUP,
                "The Windows setup removal could not be coordinated.",
            ),
            Self::ProjectCleanup { .. } => windows_report(
                "windows_setup_project_cleanup",
                Category::Cleanup,
                Stage::Cleanup,
                "manage_projects",
                "Windows could not complete the project operation. Keep the permissions journal.",
            ),
            Self::UninstallFilesystemCleanup { .. } => windows_report(
                "windows_setup_uninstall_filesystem_cleanup",
                Category::Cleanup,
                Stage::Cleanup,
                UNINSTALL_SETUP,
                "The Windows setup filesystem cleanup could not be completed.",
            ),
            Self::HelperFailed {
                stage, native_code, ..
            } => {
                let (category, phase) = match stage {
                    WindowsSetupStage::Uninstall => (Category::Cleanup, Stage::Cleanup),
                    WindowsSetupStage::Request
                    | WindowsSetupStage::Elevation
                    | WindowsSetupStage::StateDirectory
                    | WindowsSetupStage::CapabilityState
                    | WindowsSetupStage::ManagedGroup
                    | WindowsSetupStage::OfflineAccount
                    | WindowsSetupStage::OnlineAccount
                    | WindowsSetupStage::AccountRights
                    | WindowsSetupStage::Credentials
                    | WindowsSetupStage::Firewall
                    | WindowsSetupStage::Wfp
                    | WindowsSetupStage::Marker => (Category::Setup, Stage::Prepare),
                };
                windows_report("windows_setup_helper_failed", category, phase, RUN_SETUP_HELPER, "The Windows setup helper reported a failure. The native status namespace and exact authorization cause are not established.")
                    .with_native_fact(native_code.map(|code| NativeDiagnosticFact::Unclassified { code }))
            }
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let mut report = windows_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self);
        let cause = match self {
            Self::ProjectCleanup { source }
            | Self::Verification(crate::WindowsSetupVerificationError::CapabilityStateInvalid {
                source,
                ..
            }) => project_cause(source.as_ref()),
            Self::Verification(crate::WindowsSetupVerificationError::VolumeSync(_)) => {
                Some(DiagnosticReport::new(
                    Category::Setup,
                    "windows_volume_sync_unavailable",
                    Stage::Prepare,
                    "The Windows volume synchronization rule is unavailable.",
                ))
            }
            Self::AccountLookup { source, .. } => Some(source.diagnostic_report()),
            Self::AccountVerification(source) => Some(source.diagnostic_report()),
            Self::HelperLaunch { source, .. } => Some(source.diagnostic_report()),
            _ => None,
        };
        if let Some(cause) = cause {
            // Retain the numeric facts from the typed source, without
            // assigning its status to a specific authorization decision.
            for fact in cause.native.iter().copied() {
                if !report.native.contains(&fact) {
                    report.native.push(fact);
                }
            }
            if !cause.native.is_empty()
                && cause.decision_source == Some(DiagnosticDecisionSource::Os)
            {
                report.decision_source = Some(DiagnosticDecisionSource::Os);
            }
            report = report.with_cause(&cause);
        }
        report
    }
}

// Only report facts established by the boxed journal or ACL error. Its
// Display may contain host paths or identifiers that do not belong in JSON.
fn project_cause(source: &(dyn std::error::Error + 'static)) -> Option<DiagnosticReport> {
    use crate::capability::state::database::DatabaseError;
    use crate::capability::store::CapabilityStateStoreError as Store;
    use crate::filesystem::acl::FilesystemAclError as Acl;

    let (code, message) = match source.downcast_ref::<Acl>() {
        Some(Acl::UnknownProject) => (
            "windows_project_unknown",
            "The selected project does not exist.",
        ),
        Some(Acl::UnassignedProject) => (
            "windows_project_unassigned",
            "Windows cannot attribute all permissions to a single project.",
        ),
        Some(
            Acl::AclRestoreDependency { .. }
            | Acl::AclApply { .. }
            | Acl::ProtectionMismatch { .. }
            | Acl::DescriptorSnapshotMismatch { .. },
        ) => (
            "windows_project_restore_failed",
            "Windows could not safely restore the recorded permissions.",
        ),
        Some(Acl::CapabilityState(store)) => return project_cause(store),
        _ => match source.downcast_ref::<Store>()? {
            Store::Lock(_) | Store::UninstallInProgress | Store::ActiveChildren => (
                "windows_project_journal_locked",
                "The permissions journal could not be locked.",
            ),
            Store::Database(DatabaseError::Engine(error))
                if matches!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                (
                    "windows_project_journal_locked",
                    "The permissions journal is busy.",
                )
            }
            Store::Database(DatabaseError::Io(_) | DatabaseError::Engine(_))
            | Store::ProtectedHandleClone { .. } => (
                "windows_project_journal_io",
                "Windows could not access the permissions journal.",
            ),
            Store::ReadBackMismatch | Store::Database(_) | Store::Model(_) => (
                "windows_project_journal_invalid",
                "The permissions journal could not be read or verified.",
            ),
            Store::Write { .. } => (
                "windows_project_journal_write_failed",
                "The permissions journal could not be updated.",
            ),
            _ => return None,
        },
    };
    Some(DiagnosticReport::new(
        Category::Cleanup,
        code,
        Stage::Cleanup,
        message,
    ))
}

impl BackendDiagnostic for WindowsElevationError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::CurrentProcessToken { .. } => windows_report(
                "windows_elevation_current_process_token",
                Category::Setup,
                Stage::Prepare,
                REQUEST_SETUP_APPROVAL,
                "The Windows setup approval context could not be read.",
            ),
            Self::TokenElevation { .. } => windows_report(
                "windows_elevation_token_elevation",
                Category::Setup,
                Stage::Prepare,
                REQUEST_SETUP_APPROVAL,
                "The Windows setup approval state could not be read.",
            ),
            Self::TokenElevationRecordTruncated { .. } => windows_report(
                "windows_elevation_token_elevation_record_truncated",
                Category::Setup,
                Stage::Prepare,
                REQUEST_SETUP_APPROVAL,
                "The Windows setup approval record was incomplete.",
            ),
            Self::ShellExecute { .. } => windows_report(
                "windows_elevation_shell_execute",
                Category::Setup,
                Stage::Spawn,
                RUN_SETUP_HELPER,
                "Windows could not start the setup helper.",
            ),
            Self::DirectLaunch { .. } => windows_report(
                "windows_elevation_direct_launch",
                Category::Setup,
                Stage::Unknown,
                RUN_SETUP_HELPER,
                "The Windows setup helper could not complete its operation.",
            ),
            Self::MissingProcessHandle { .. } => windows_report(
                "windows_elevation_missing_process_handle",
                Category::Setup,
                Stage::Spawn,
                RUN_SETUP_HELPER,
                "Windows did not return a setup helper process handle.",
            ),
            Self::Wait { .. } => windows_report(
                "windows_elevation_wait",
                Category::Setup,
                Stage::Wait,
                WAIT_SETUP_HELPER,
                "Waiting for the Windows setup helper failed.",
            ),
            Self::UnexpectedWaitResult { .. } => windows_report(
                "windows_elevation_unexpected_wait_result",
                Category::Setup,
                Stage::Wait,
                WAIT_SETUP_HELPER,
                "The Windows setup helper returned an unexpected wait result.",
            ),
            Self::ExitCode { .. } => windows_report(
                "windows_elevation_exit_code",
                Category::Setup,
                Stage::Wait,
                WAIT_SETUP_HELPER,
                "The Windows setup helper exit code could not be read.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        windows_with_io_fact(self.diagnostic_metadata().diagnostic_report(), self)
    }
}

impl BackendDiagnostic for WindowsBackendConfigError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::ZeroDefaultTimeout { .. } => windows_report(
                "windows_config_zero_default_timeout",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The default workload timeout must be nonzero.",
            ),
            Self::RelativeStateDirectory { .. } => windows_report(
                "windows_config_relative_state_directory",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The Windows setup state directory must be absolute.",
            ),
            Self::RelativeSetupHelper { .. } => windows_report(
                "windows_config_relative_setup_helper",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The Windows setup helper path must be absolute.",
            ),
            Self::RelativeCommandRunner { .. } => windows_report(
                "windows_config_relative_command_runner",
                Category::Configuration,
                Stage::ConfigLoad,
                VALIDATE_BACKEND_CONFIG,
                "The Windows command runner path must be absolute.",
            ),
        }
    }
}

impl BackendDiagnostic for WindowsAccountLookupError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::SidSizeQuery { code, .. } => windows_report(
                "windows_account_lookup_sid_size_query",
                Category::Setup,
                Stage::Prepare,
                RESOLVE_ACCOUNT,
                "A Windows setup account could not be resolved.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::Win32 {
                code: *code,
                api: None,
            })),
            Self::SidRead { code, .. } => windows_report(
                "windows_account_lookup_sid_read",
                Category::Setup,
                Stage::Prepare,
                RESOLVE_ACCOUNT,
                "A Windows setup account could not be resolved.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::Win32 {
                code: *code,
                api: None,
            })),
            Self::SidFormat { code, .. } => windows_report(
                "windows_account_lookup_sid_format",
                Category::Setup,
                Stage::Prepare,
                RESOLVE_ACCOUNT,
                "A Windows setup account identity could not be represented.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::Win32 {
                code: *code,
                api: None,
            })),
        }
    }
}

impl BackendDiagnostic for WindowsAccountVerificationError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::UserRecordRead { code, .. } => windows_report(
                "windows_account_verify_user_record_read",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account could not be inspected.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::NetApi { code: *code })),
            Self::NotRegularUser { .. } => windows_report(
                "windows_account_verify_not_regular_user",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account did not have the required user classification.",
            ),
            Self::Disabled { .. } => windows_report(
                "windows_account_verify_disabled",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account is disabled.",
            ),
            Self::Locked { .. } => windows_report(
                "windows_account_verify_locked",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account is locked.",
            ),
            Self::GroupEnumeration { code, .. } => windows_report(
                "windows_account_verify_group_enumeration",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account could not be inspected.",
            )
            .with_decision_source(DiagnosticDecisionSource::Os)
            .with_native_fact(Some(NativeDiagnosticFact::NetApi { code: *code })),
            Self::InvalidGroupEntry { .. } => windows_report(
                "windows_account_verify_invalid_group_entry",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account group record was invalid.",
            ),
            Self::GroupSidLookup { .. } => windows_report(
                "windows_account_verify_group_sid_lookup",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account group could not be resolved.",
            ),
            Self::MissingManagedGroup { .. } => windows_report(
                "windows_account_verify_missing_managed_group",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A mandatory Windows setup account membership is missing.",
            ),
            Self::PrivilegedGroupMembership { .. } => windows_report(
                "windows_account_verify_privileged_group_membership",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account failed membership verification.",
            ),
            Self::UnexpectedGroupMembership { .. } => windows_report(
                "windows_account_verify_unexpected_group_membership",
                Category::Setup,
                Stage::Prepare,
                VERIFY_ACCOUNT,
                "A Windows setup account failed membership verification.",
            ),
        }
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let mut report = self.diagnostic_metadata().diagnostic_report();
        if let Self::GroupSidLookup { source, .. } = self {
            let cause = source.diagnostic_report();
            report.native = cause.native.clone();
            report.decision_source = cause.decision_source;
            report = report.with_cause(&cause);
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::store::CapabilityStateStoreError as Store;
    use crate::filesystem::acl::FilesystemAclError as Acl;

    #[test]
    fn verification_preserves_the_journal_cause_before_cleanup() {
        use crate::capability::state::database::DatabaseError;
        for (source, code) in [
            (Store::UninstallInProgress, "windows_project_journal_locked"),
            (
                Store::Database(DatabaseError::Io(std::io::Error::other(
                    "private-fixture-value",
                ))),
                "windows_project_journal_io",
            ),
            (
                Store::Database(DatabaseError::Engine(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    None,
                ))),
                "windows_project_journal_locked",
            ),
        ] {
            let error = WindowsSetupError::Verification(
                crate::WindowsSetupVerificationError::CapabilityStateInvalid {
                    path: "private-fixture-value".into(),
                    source: Box::new(source),
                },
            );
            let report = error.diagnostic_report();
            assert_eq!(report.code, "windows_setup_verification");
            assert_eq!(report.causes[0].code, code);
            assert!(!report.to_json().unwrap().contains("private-fixture-value"));
        }
    }

    #[test]
    fn project_failures_keep_the_actual_cause_and_protect_the_journal() {
        type Source = Box<dyn std::error::Error + Send + Sync>;
        let cases: [(Source, Option<&str>); 7] = [
            (
                Box::new(Acl::UnknownProject),
                Some("windows_project_unknown"),
            ),
            (
                Box::new(Acl::UnassignedProject),
                Some("windows_project_unassigned"),
            ),
            (
                Box::new(Store::UninstallInProgress),
                Some("windows_project_journal_locked"),
            ),
            (
                Box::new(Store::ReadBackMismatch),
                Some("windows_project_journal_invalid"),
            ),
            (
                Box::new(Acl::CapabilityState(Store::ReadBackMismatch)),
                Some("windows_project_journal_invalid"),
            ),
            (
                Box::new(Acl::AclApply {
                    path: "private-fixture-value".into(),
                    code: 5,
                }),
                Some("windows_project_restore_failed"),
            ),
            (
                Box::new(std::io::Error::other("private-fixture-value")),
                None,
            ),
        ];
        for (source, expected) in cases {
            let error = WindowsSetupError::ProjectCleanup { source };
            let report = error.diagnostic_report();
            assert_eq!(report.code, "windows_setup_project_cleanup");
            assert!(report.message.contains("Keep the permissions journal"));
            assert_eq!(
                report.causes.first().map(|cause| cause.code.as_str()),
                expected
            );
            let json = report.to_json().unwrap();
            assert!(!json.contains("private-fixture-value"));
            for text in [error.to_string(), report.render_human(), json] {
                assert!(!text.contains("cageforge-cli"));
                assert!(!text.contains("setup stats"));
            }
        }
    }
}
