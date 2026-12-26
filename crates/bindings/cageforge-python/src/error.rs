// SPDX-License-Identifier: Apache-2.0

//! Translate typed failures and related diagnostics at the Python boundary.

use cageforge::{BackendDiagnostic, ProcessAccessError};
use pyo3::prelude::{PyAnyMethods, PyErr, PyResult, Python};

#[cfg(target_os = "windows")]
use super::CageforgeWindowsSetupError;
use super::{
    CageforgeConfigurationError, CageforgeEscalationError, CageforgeGrantNotFoundError,
    CageforgeInitializationError, CageforgeInvalidCursorError, CageforgeInvalidGrantIdError,
    CageforgeInvalidPageSizeError, CageforgeLaunchError, CageforgeListingSnapshotExpiredError,
    CageforgePermissionError, CageforgeProcessError, CageforgeStoreError,
    CageforgeStoreFormatError, CageforgeStoreLockedError, CageforgeStorePathError,
    CageforgeStoreReadError, CageforgeStoreWriteError, CageforgeStreamError, ProcessCallError,
    display_command,
};

pub(super) fn configuration_error(error: impl ToString) -> PyErr {
    CageforgeConfigurationError::new_err(error.to_string())
}

pub(super) fn runtime_input_error(error: cageforge::RuntimeInputError) -> PyErr {
    let report = error.diagnostic_report();
    let exception = CageforgeConfigurationError::new_err(report.render_human());
    let result = Python::attach(|py| -> PyResult<()> {
        let value = exception.value(py);
        let category = serde_json::to_value(report.category).ok();
        value.setattr("diagnostic_json", report.to_json().ok())?;
        value.setattr("code", &report.code)?;
        value.setattr(
            "category",
            category.as_ref().and_then(serde_json::Value::as_str),
        )?;
        value.setattr("field", report.field.as_deref())?;
        value.setattr("profile", report.profile.as_deref())?;
        value.setattr("config_path", report.config_path.as_deref())?;
        value.setattr("platform", report.platform.as_deref())?;
        value.setattr("command", report.command.as_deref())?;
        value.setattr("line", report.location.as_ref().map(|l| l.line))?;
        value.setattr("column", report.location.as_ref().map(|l| l.column))?;
        value.setattr("hint", py.None())
    });
    result.err().unwrap_or(exception)
}

pub(super) fn configuration_diagnostic_error(
    error: impl Into<cageforge::ReportedConfigError>,
) -> PyErr {
    let error = error.into();
    let diagnostic = error.error().diagnostic();
    let report = error.report();
    let exception = CageforgeConfigurationError::new_err(report.render_human());
    Python::attach(|py| {
        let value = exception.value(py);
        let set_result = (|| -> PyResult<()> {
            value.setattr("diagnostic_json", report.to_json().ok())?;
            value.setattr("code", diagnostic.code())?;
            value.setattr("category", diagnostic.category())?;
            value.setattr("hint", diagnostic.hint())?;
            value.setattr(
                "config_path",
                diagnostic
                    .config_path()
                    .map(|path| path.display().to_string()),
            )?;
            value.setattr("profile", diagnostic.profile())?;
            value.setattr(
                "platform",
                diagnostic.platform().map(|platform| platform.as_str()),
            )?;
            value.setattr("field", diagnostic.field())?;
            value.setattr("command", diagnostic.command())?;
            value.setattr("line", diagnostic.location().map(|location| location.line))?;
            value.setattr(
                "column",
                diagnostic.location().map(|location| location.column),
            )?;
            Ok(())
        })();
        if let Err(attribute_error) = set_result {
            return attribute_error;
        }
        exception
    })
}

pub(super) fn initialization_error(error: impl ToString) -> PyErr {
    CageforgeInitializationError::new_err(error.to_string())
}

// Adapt both the structured report and the exception to the caller's API.
pub(super) fn windows_advice(report: &mut cageforge::DiagnosticReport) {
    if let Some(hint) = cageforge::BindingWindowsSetupStatus::stale_hint(report) {
        report.hint = Some(hint.into());
        return;
    }
    let hint = match report.code.as_str() {
        "windows_setup_acl_missing" => {
            r#"Stop active sandboxes and call WindowsSetup.install(backend="acl")."#
        }
        "windows_setup_mxc_missing" => {
            r#"Stop active sandboxes and call WindowsSetup.install(backend="mxc")."#
        }
        "windows_mxc_private_temp_proxy" => {
            r#"Set backend = "acl" in the Windows profile (slower) to keep both. Or set temp = "disabled" or disable networking in the profile."#
        }
        "windows_mxc_private_temp_sockets" => {
            r#"For offline use, select windows_backend="acl" (slower). Or allow OS socket access with windows_os_sockets=True. To keep MXC and block sockets, use temp=Temp.DISABLED and remove all writable paths."#
        }
        _ => return,
    };
    report.hint = Some(hint.to_owned());
}

// During status, verify and runtime initialization the digests come from
// the protected installation. Install and uninstall check the package itself.
fn checked_setup_report(mut report: cageforge::DiagnosticReport) -> cageforge::DiagnosticReport {
    if report.platform.as_deref() != Some("windows") {
        return report;
    }
    windows_advice(&mut report);
    match (report.operation.as_deref(), report.code.as_str()) {
        (Some("verify_setup"), "windows_setup_missing") => {}
        (Some("verify_native_helpers"), "helper_checksum_mismatch") => {
            report.message = "Windows sandbox setup requires an update.".into();
        }
        _ => return report,
    }
    report.hint = Some("Stop active sandboxes and call WindowsSetup.install().".into());
    report
}

pub(super) fn initialization_diagnostic_error(error: cageforge::NativeSandboxError) -> PyErr {
    let report = checked_setup_report(cageforge::native_diagnostic_report(&error));
    attach_diagnostic_report(
        CageforgeInitializationError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn launch_error(error: impl ToString) -> PyErr {
    CageforgeLaunchError::new_err(error.to_string())
}

pub(super) fn launch_diagnostic_error(
    source: &cageforge::ProfileSourceContext,
    command: &cageforge::CommandRequest,
    error: &(dyn std::error::Error + 'static),
) -> PyErr {
    let mut report = cageforge::native_diagnostic_report_with_source(
        source,
        Some(command.command().program()),
        error,
    );
    windows_advice(&mut report);
    let command = display_command(command);
    let diagnostic =
        cageforge::config_diagnostic_for_runtime_failure(source, Some(&command), error);
    let exception = CageforgeLaunchError::new_err(report.render_human());
    Python::attach(|py| {
        let value = exception.value(py);
        let set_result = (|| -> PyResult<()> {
            value.setattr("diagnostic_json", report.to_json().ok())?;
            value.setattr("code", diagnostic.code())?;
            value.setattr("category", diagnostic.category())?;
            value.setattr("hint", report.hint.as_deref().or(diagnostic.hint()))?;
            value.setattr(
                "config_path",
                diagnostic
                    .config_path()
                    .map(|path| path.display().to_string()),
            )?;
            value.setattr("profile", diagnostic.profile())?;
            value.setattr(
                "platform",
                diagnostic.platform().map(|platform| platform.as_str()),
            )?;
            value.setattr("field", diagnostic.field())?;
            value.setattr("command", diagnostic.command())?;
            value.setattr("line", diagnostic.location().map(|location| location.line))?;
            value.setattr(
                "column",
                diagnostic.location().map(|location| location.column),
            )?;
            Ok(())
        })();
        if let Err(attribute_error) = set_result {
            return attribute_error;
        }
        exception
    })
}

pub(super) fn permission_error(error: impl ToString) -> PyErr {
    CageforgePermissionError::new_err(error.to_string())
}

pub(super) fn permission_model_error(error: cageforge::PermissionError) -> PyErr {
    let report = cageforge::permission_diagnostic_report(&error);
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn preflight_permission_error(error: cageforge::PreflightError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn preflight_permission_access_error(error: cageforge::PreflightAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn preflight_escalation_access_error(error: cageforge::PreflightAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn escalation_model_error(error: cageforge::PermissionError) -> PyErr {
    let report = cageforge::permission_diagnostic_report(&error);
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn preflight_escalation_error(error: cageforge::PreflightError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn escalation_error(error: impl ToString) -> PyErr {
    CageforgeEscalationError::new_err(error.to_string())
}

pub(super) fn store_error(error: cageforge::StoreError) -> PyErr {
    let report = cageforge::store_diagnostic_report(&error);
    let message = report.render_human();
    let exception = match error {
        cageforge::StoreError::PathNotAbsolute { .. } => CageforgeStorePathError::new_err(message),
        cageforge::StoreError::GrantNotFound => CageforgeGrantNotFoundError::new_err(message),
        cageforge::StoreError::ListingSnapshotExpired => {
            CageforgeListingSnapshotExpiredError::new_err(message)
        }
        cageforge::StoreError::InvalidGrantId => CageforgeInvalidGrantIdError::new_err(message),
        cageforge::StoreError::InvalidCursor => CageforgeInvalidCursorError::new_err(message),
        cageforge::StoreError::InvalidPageSize { .. } => {
            CageforgeInvalidPageSizeError::new_err(message)
        }
        cageforge::StoreError::StoreLocked { .. } => CageforgeStoreLockedError::new_err(message),
        cageforge::StoreError::Read { .. } => CageforgeStoreReadError::new_err(message),
        cageforge::StoreError::Write { .. } => CageforgeStoreWriteError::new_err(message),
        cageforge::StoreError::Format { .. } => CageforgeStoreFormatError::new_err(message),
        cageforge::StoreError::UnsupportedSchema(_)
        | cageforge::StoreError::Poisoned
        | cageforge::StoreError::GrantMismatch
        | cageforge::StoreError::NonPersistentGrant => CageforgeStoreError::new_err(message),
    };
    attach_diagnostic_report(exception, &report)
}

pub(super) fn attach_diagnostic_report(
    exception: PyErr,
    report: &cageforge::DiagnosticReport,
) -> PyErr {
    Python::attach(|py| {
        match exception
            .value(py)
            .setattr("diagnostic_json", report.to_json().ok())
        {
            Ok(()) => exception,
            Err(error) => error,
        }
    })
}

pub(super) fn process_call_error(error: ProcessCallError) -> PyErr {
    let report = process_call_report(&error);
    let message = report.render_human();
    let exception = if matches!(error, ProcessCallError::Stream(_)) {
        CageforgeStreamError::new_err(message)
    } else {
        CageforgeProcessError::new_err(message)
    };
    attach_diagnostic_report(exception, &report)
}

pub(super) fn process_call_report(error: &ProcessCallError) -> cageforge::DiagnosticReport {
    match error {
        ProcessCallError::Process(error) | ProcessCallError::Stream(error) => {
            error.diagnostic_report()
        }
        ProcessCallError::Native(error) => cageforge::native_diagnostic_report(error),
        ProcessCallError::CloseWithRelated { primary, secondary } => {
            process_call_report(primary).with_related(secondary.diagnostic_report())
        }
    }
}

pub(super) fn process_error(error: ProcessAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeProcessError::new_err(report.render_human()),
        &report,
    )
}

#[cfg(target_os = "windows")]
pub(super) fn setup_check_error(error: impl cageforge::BackendDiagnostic) -> PyErr {
    setup_exception(checked_setup_report(error.diagnostic_report()))
}

#[cfg(target_os = "windows")]
pub(super) fn setup_error(error: impl cageforge::BackendDiagnostic) -> PyErr {
    let mut report = error.diagnostic_report();
    if report.operation.as_deref() == Some("verify_native_helpers") {
        report.message =
            "The native helpers in the Cageforge package could not be verified.".into();
    }
    setup_exception(report)
}

#[cfg(target_os = "windows")]
fn setup_exception(report: cageforge::DiagnosticReport) -> PyErr {
    attach_diagnostic_report(
        CageforgeWindowsSetupError::new_err(report.render_human()),
        &report,
    )
}

#[cfg(test)]
mod tests {
    use super::checked_setup_report;
    use cageforge::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};

    #[test]
    fn private_temp_hints_use_the_binding_api_and_preserve_codes() {
        for (code, option) in [
            ("windows_mxc_private_temp_proxy", r#"backend = "acl""#),
            (
                "windows_mxc_private_temp_sockets",
                r#"windows_os_sockets=True"#,
            ),
        ] {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Unsupported,
                code,
                DiagnosticStage::Prepare,
                "Rejected.",
            );
            report.hint = Some("Temp::Private".into());
            super::windows_advice(&mut report);
            assert_eq!(report.code, code);
            let hint = report.hint.as_deref().unwrap();
            assert!(hint.contains(option) && hint.contains("slower"));
            assert!(!hint.contains("--") && !hint.contains("::"));
            assert!(report.render_human().contains(hint));
            assert!(!report.to_json().unwrap().contains("Temp::"));
        }
    }

    #[test]
    fn missing_backend_advice_uses_the_binding_api() {
        for (code, expected) in [
            (
                "windows_setup_acl_missing",
                r#"WindowsSetup.install(backend="acl")"#,
            ),
            (
                "windows_setup_mxc_missing",
                r#"WindowsSetup.install(backend="mxc")"#,
            ),
        ] {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Setup,
                code,
                DiagnosticStage::Prepare,
                "Missing component.",
            );
            report.platform = Some("windows".into());
            report.operation = Some("verify_setup".into());
            report.hint = Some("WindowsSetupTarget::Acl".into());
            let report = checked_setup_report(report);
            assert_eq!(
                report.hint.unwrap(),
                format!("Stop active sandboxes and call {expected}.")
            );
        }
    }

    #[test]
    fn stale_setup_advice_is_specific_and_does_not_reinstall_on_identity_errors() {
        for (reason, action) in [
            ("version", "WindowsSetup.install()"),
            ("owner", "Sign in with the Windows account"),
            ("account_identity", "administrator"),
        ] {
            let code = format!("windows_setup_{reason}_mismatch");
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Setup,
                &code,
                DiagnosticStage::Prepare,
                "Stale.",
            );
            report.platform = Some("windows".into());
            report.operation = Some("verify_setup".into());
            let checked = checked_setup_report(report.clone());
            let hint = checked.hint.as_deref().unwrap();
            assert!(hint.contains(action));
            assert_eq!(hint.contains("WindowsSetup.install"), reason == "version");
            assert!(checked.render_human().contains(hint));
            let json: serde_json::Value =
                serde_json::from_str(&checked.to_json().unwrap()).unwrap();
            assert_eq!(json["code"], code);
            assert_eq!(json["hint"], hint);
            report.operation = Some("install_setup".into());
            assert_eq!(checked_setup_report(report.clone()), report);
        }
    }

    #[test]
    fn helper_mismatch_suggests_install_only_for_the_windows_setup_check() {
        let mut report = DiagnosticReport::new(
            DiagnosticCategory::Setup,
            "helper_checksum_mismatch",
            DiagnosticStage::Prepare,
            "Verification failed.",
        );
        report.platform = Some("windows".into());
        report.operation = Some("verify_native_helpers".into());
        let update = checked_setup_report(report.clone());
        assert_eq!(update.code, report.code);
        assert_eq!(update.message, "Windows sandbox setup requires an update.");
        assert_eq!(
            update.hint.as_deref(),
            Some("Stop active sandboxes and call WindowsSetup.install().")
        );

        report.platform = Some("linux".into());
        assert_eq!(checked_setup_report(report.clone()), report);
        report.platform = Some("windows".into());
        report.code = "helper_unsafe_path".into();
        assert_eq!(checked_setup_report(report.clone()), report);
    }
}
