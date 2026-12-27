// SPDX-License-Identifier: Apache-2.0

use cageforge::DiagnosticReport;
use jni::errors::ErrorPolicy;
use jni::objects::{JClass, JObject, JThrowable, JValue};
use jni::{Env, EnvUnowned};

#[derive(Debug)]
pub(crate) struct BindingError {
    pub(crate) kind: BindingErrorKind,
    message: String,
    diagnostic: Option<Box<BindingDiagnostic>>,
    plain_report: Option<Box<DiagnosticReport>>,
}

/// Stable exception categories exposed by the JVM binding.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BindingErrorKind {
    Internal,
    Configuration,
    Initialization,
    Launch,
    Permission,
    Escalation,
    OwnerDirectory,
    PermissionStore,
    StorePath,
    GrantNotFound,
    ListingSnapshotExpired,
    InvalidGrantId,
    InvalidCursor,
    InvalidPageSize,
    StoreLocked,
    StoreRead,
    StoreWrite,
    StoreFormat,
    Process,
    Stream,
    WindowsSetup,
}

#[derive(Debug)]
pub(crate) struct BindingDiagnostic {
    report: Box<DiagnosticReport>,
    pub(crate) code: String,
    pub(crate) category: Option<String>,
    pub(crate) hint: Option<String>,
    pub(crate) config_path: Option<String>,
    pub(crate) profile: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) field: Option<String>,
    pub(crate) command: Option<String>,
    pub(crate) line: Option<i32>,
    pub(crate) column: Option<i32>,
}

pub(crate) struct ThrowCageforgeException;

impl BindingError {
    pub(crate) fn new(kind: BindingErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            diagnostic: None,
            plain_report: None,
        }
    }

    pub(crate) fn initialization(error: cageforge::NativeSandboxError) -> Self {
        Self::with_report(
            BindingErrorKind::Initialization,
            checked_setup_report(cageforge::native_diagnostic_report(&error)),
        )
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn setup_check(error: impl cageforge::BackendDiagnostic) -> Self {
        Self::with_report(
            BindingErrorKind::WindowsSetup,
            checked_setup_report(error.diagnostic_report()),
        )
    }

    pub(crate) fn with_report(
        kind: BindingErrorKind,
        mut report: cageforge::DiagnosticReport,
    ) -> Self {
        windows_advice(&mut report);
        Self {
            kind,
            message: report.render_human(),
            diagnostic: None,
            plain_report: Some(Box::new(report)),
        }
    }

    pub(crate) fn configuration(error: cageforge::ReportedConfigError) -> Self {
        let report = error.report();
        Self {
            kind: BindingErrorKind::Configuration,
            message: report.render_human(),
            diagnostic: Some(Box::new(BindingDiagnostic::from_config(&error))),
            plain_report: None,
        }
    }

    pub(crate) fn runtime(
        kind: BindingErrorKind,
        source: &cageforge::ProfileSourceContext,
        command: &cageforge::CommandRequest,
        error: &(dyn std::error::Error + 'static),
    ) -> Self {
        let (diagnostic, rendered) = BindingDiagnostic::from_runtime(source, command, error);
        Self {
            message: rendered,
            kind,
            diagnostic: Some(Box::new(diagnostic)),
            plain_report: None,
        }
    }

    pub(crate) fn with_default_kind(mut self, kind: BindingErrorKind) -> Self {
        if matches!(self.kind, BindingErrorKind::Internal) {
            self.kind = kind;
        }
        self
    }
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BindingError {}

impl From<String> for BindingError {
    fn from(message: String) -> Self {
        Self {
            kind: BindingErrorKind::Internal,
            message,
            diagnostic: None,
            plain_report: None,
        }
    }
}

impl From<jni::errors::Error> for BindingError {
    fn from(error: jni::errors::Error) -> Self {
        Self::from(error.to_string())
    }
}

impl BindingErrorKind {
    fn class<'local>(self, env: &mut Env<'local>) -> jni::errors::Result<JClass<'local>> {
        match self {
            Self::Internal => env.find_class(jni::jni_str!("ai/cageforge/CageforgeException")),
            Self::Configuration => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeConfigurationException"
            )),
            Self::Initialization => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeInitializationException"
            )),
            Self::Launch => env.find_class(jni::jni_str!("ai/cageforge/CageforgeLaunchException")),
            Self::Permission => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgePermissionException"))
            }
            Self::Escalation => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeEscalationException"))
            }
            Self::OwnerDirectory => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeOwnerDirectoryException"
            )),
            Self::PermissionStore => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgePermissionStoreException"
            )),
            Self::StorePath => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeStorePathException"))
            }
            Self::GrantNotFound => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeGrantNotFoundException"
            )),
            Self::ListingSnapshotExpired => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeListingSnapshotExpiredException"
            )),
            Self::InvalidGrantId => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeInvalidGrantIdException"
            )),
            Self::InvalidCursor => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeInvalidCursorException"
            )),
            Self::InvalidPageSize => env.find_class(jni::jni_str!(
                "ai/cageforge/CageforgeInvalidPageSizeException"
            )),
            Self::StoreLocked => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeStoreLockedException"))
            }
            Self::StoreRead => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeStoreReadException"))
            }
            Self::StoreWrite => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeStoreWriteException"))
            }
            Self::StoreFormat => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeStoreFormatException"))
            }
            Self::Process => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeProcessException"))
            }
            Self::Stream => env.find_class(jni::jni_str!("ai/cageforge/CageforgeStreamException")),
            Self::WindowsSetup => {
                env.find_class(jni::jni_str!("ai/cageforge/CageforgeWindowsSetupException"))
            }
        }
    }
}

impl BindingDiagnostic {
    pub(crate) fn from_config(error: &cageforge::ReportedConfigError) -> Self {
        let diagnostic = error.error().diagnostic();
        let location = diagnostic.location();
        Self {
            report: Box::new(error.report().clone()),
            code: diagnostic.code().to_owned(),
            category: diagnostic.category().map(str::to_owned),
            hint: diagnostic.hint().map(str::to_owned),
            config_path: diagnostic
                .config_path()
                .map(|path| path.display().to_string()),
            profile: diagnostic.profile().map(str::to_owned),
            platform: diagnostic
                .platform()
                .map(|platform| platform.as_str().to_owned()),
            field: diagnostic.field().map(str::to_owned),
            command: diagnostic.command().map(str::to_owned),
            line: location.and_then(|value| i32::try_from(value.line).ok()),
            column: location.and_then(|value| i32::try_from(value.column).ok()),
        }
    }

    pub(crate) fn from_runtime(
        source: &cageforge::ProfileSourceContext,
        command: &cageforge::CommandRequest,
        error: &(dyn std::error::Error + 'static),
    ) -> (Self, String) {
        let mut report = cageforge::native_diagnostic_report_with_source(
            source,
            Some(command.command().program()),
            error,
        );
        windows_advice(&mut report);
        let command = command.command().program().to_string_lossy();
        let diagnostic =
            cageforge::config_diagnostic_for_runtime_failure(source, Some(&command), error);
        let location = diagnostic.location();
        (
            Self {
                report: Box::new(report.clone()),
                code: diagnostic.code().to_owned(),
                category: diagnostic.category().map(str::to_owned),
                hint: report
                    .hint
                    .as_deref()
                    .or(diagnostic.hint())
                    .map(str::to_owned),
                config_path: diagnostic
                    .config_path()
                    .map(|path| path.display().to_string()),
                profile: diagnostic.profile().map(str::to_owned),
                platform: diagnostic
                    .platform()
                    .map(|platform| platform.as_str().to_owned()),
                field: diagnostic.field().map(str::to_owned),
                command: diagnostic.command().map(str::to_owned),
                line: location.and_then(|value| i32::try_from(value.line).ok()),
                column: location.and_then(|value| i32::try_from(value.column).ok()),
            },
            report.render_human(),
        )
    }
}

impl<T: Default> ErrorPolicy<T, BindingError> for ThrowCageforgeException {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        error: BindingError,
    ) -> jni::errors::Result<T> {
        if !env.exception_check() {
            let class = error.kind.class(env)?;
            if let Some(diagnostic) = error.diagnostic.as_ref() {
                // jni::Env::throw returns JavaException even when it has
                // successfully installed the requested exception. Never
                // replace that pending exception with a category-only one.
                if throw_diagnostic_exception(env, &class, &error.message, diagnostic).is_err()
                    && !env.exception_check()
                {
                    let message = jni::strings::JNIString::new(error.to_string());
                    let _ = env.throw_new(class, message);
                }
            } else if let Some(report) = error.plain_report.as_deref() {
                if throw_report_exception(env, &class, &error.message, report).is_err()
                    && !env.exception_check()
                {
                    let message = jni::strings::JNIString::new(error.to_string());
                    let _ = env.throw_new(class, message);
                }
            } else {
                let message = jni::strings::JNIString::new(error.to_string());
                let _ = env.throw_new(class, message);
            }
        }
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        if !env.exception_check() {
            let class = BindingErrorKind::Internal.class(env)?;
            let message = jni::strings::JNIString::new("Cageforge native binding panicked");
            let _ = env.throw_new(class, message);
        }
        Ok(T::default())
    }
}

impl From<BindingError> for String {
    fn from(error: BindingError) -> Self {
        error.message
    }
}

// Adapt both the structured report and the exception to the caller's API.
pub(super) fn windows_advice(report: &mut cageforge::DiagnosticReport) {
    if let Some(hint) = cageforge::BindingWindowsSetupStatus::stale_hint(report) {
        report.hint = Some(hint.into());
        return;
    }
    let hint = match report.code.as_str() {
        "windows_setup_acl_missing" => {
            r#"Stop active sandboxes and call WindowsSetup.install(WindowsSetupTarget.ACL)."#
        }
        "windows_setup_mxc_missing" => {
            r#"Stop active sandboxes and call WindowsSetup.install(WindowsSetupTarget.MXC)."#
        }
        "windows_mxc_private_temp_proxy" => {
            r#"Set backend = "acl" in the Windows profile (slower) to keep both. Or set temp = "disabled" or disable networking in the profile."#
        }
        "windows_mxc_private_temp_sockets" => {
            r#"For offline use, select .windowsBackend(WindowsBackendMode.ACL) (slower). Or allow OS socket access with .windowsOsSockets(). To keep MXC and block sockets, use .temp(Temp.DISABLED) and remove all writable paths."#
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

fn attach_report(
    env: &mut Env<'_>,
    object: &JObject<'_>,
    report: &DiagnosticReport,
) -> jni::errors::Result<()> {
    if let Ok(json) = report.to_json() {
        let json = env.new_string(json)?;
        env.set_field(
            object,
            jni::jni_str!("diagnosticJson"),
            jni::jni_sig!("Ljava/lang/String;"),
            JValue::Object(json.as_ref()),
        )?;
    }
    // Use the report schema for enum and OS domain labels. No exception text
    // or native error message is parsed to reconstruct a category.
    let value = serde_json::to_value(report).unwrap_or_default();
    let field = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let mut fields: Vec<String> = ["code", "category", "stage", "field", "hint", "operation"]
        .iter()
        .map(|key| field(&value[*key]))
        .collect();
    if let Some(facts) = value["native"].as_array() {
        for fact in facts {
            fields.extend([
                "native".to_owned(),
                field(&fact["domain"]),
                fact["code"].to_string(),
                field(&fact["api"]),
            ]);
        }
    }
    if let Some(causes) = value["causes"].as_array() {
        for cause in causes {
            fields.extend([
                "cause".to_owned(),
                field(&cause["category"]),
                field(&cause["code"]),
                field(&cause["message"]),
            ]);
        }
    }
    let fields = super::java_strings(env, fields)?;
    let diagnostic = env.new_object(
        jni::jni_str!("ai/cageforge/Diagnostic"),
        jni::jni_sig!("([Ljava/lang/String;)V"),
        &[JValue::Object(&fields)],
    )?;
    env.set_field(
        object,
        jni::jni_str!("diagnostic"),
        jni::jni_sig!("Lai/cageforge/Diagnostic;"),
        JValue::Object(&diagnostic),
    )?;
    Ok(())
}

fn throw_diagnostic_exception(
    env: &mut Env<'_>,
    class: &JClass<'_>,
    message: &str,
    diagnostic: &BindingDiagnostic,
) -> jni::errors::Result<()> {
    let message = env.new_string(message)?;
    let code = env.new_string(&diagnostic.code)?;
    // Some configuration errors omit the legacy category. Preserve the
    // public report category in the Java getter in that case.
    let reported = serde_json::to_value(diagnostic.report.category).ok();
    let category = diagnostic
        .category
        .as_deref()
        .or_else(|| reported.as_ref()?.as_str())
        .map(|value| env.new_string(value))
        .transpose()?;
    let hint = diagnostic
        .hint
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let config_path = diagnostic
        .config_path
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let profile = diagnostic
        .profile
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let platform = diagnostic
        .platform
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let field = diagnostic
        .field
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let command = diagnostic
        .command
        .as_deref()
        .map(|value| env.new_string(value))
        .transpose()?;
    let line = match diagnostic.line {
        Some(value) => env.new_object(
            jni::jni_str!("java/lang/Integer"),
            jni::jni_sig!("(I)V"),
            &[JValue::Int(value)],
        )?,
        None => JObject::null(),
    };
    let column = match diagnostic.column {
        Some(value) => env.new_object(
            jni::jni_str!("java/lang/Integer"),
            jni::jni_sig!("(I)V"),
            &[JValue::Int(value)],
        )?,
        None => JObject::null(),
    };
    let object = env.new_object(
        class,
        jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/Integer;Ljava/lang/Integer;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"),
        &[
            JValue::Object(message.as_ref()),
            JValue::Object(code.as_ref()),
            JValue::Object(config_path.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(profile.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(platform.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(field.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(&line),
            JValue::Object(&column),
            JValue::Object(command.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(category.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
            JValue::Object(hint.as_ref().map_or(JObject::null().as_ref(), |value| value.as_ref())),
        ],
    )?;
    attach_report(env, &object, &diagnostic.report)?;
    let throwable = unsafe { JThrowable::from_raw(env, object.into_raw()) };
    env.throw(throwable)
}

fn throw_report_exception(
    env: &mut Env<'_>,
    class: &JClass<'_>,
    message: &str,
    report: &DiagnosticReport,
) -> jni::errors::Result<()> {
    let message = env.new_string(message)?;
    let object = env.new_object(
        class,
        jni::jni_sig!("(Ljava/lang/String;)V"),
        &[JValue::Object(message.as_ref())],
    )?;
    attach_report(env, &object, report)?;
    let throwable = unsafe { JThrowable::from_raw(env, object.into_raw()) };
    env.throw(throwable)
}

pub(crate) fn ffi_call_kind<'local, T: Default>(
    env: &mut EnvUnowned<'local>,
    kind: BindingErrorKind,
    operation: impl FnOnce(&mut Env<'local>) -> Result<T, BindingError>,
) -> T {
    env.with_env(|env| operation(env).map_err(|error| error.with_default_kind(kind)))
        .resolve::<ThrowCageforgeException>()
}

#[cfg(test)]
mod tests {
    use super::checked_setup_report;
    use cageforge::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};

    #[test]
    fn private_temp_hints_use_the_binding_api_and_preserve_codes() {
        for (code, option) in [
            ("windows_mxc_private_temp_proxy", r#"backend = "acl""#),
            ("windows_mxc_private_temp_sockets", r#".windowsOsSockets()"#),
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
                r#"WindowsSetup.install(WindowsSetupTarget.ACL)"#,
            ),
            (
                "windows_setup_mxc_missing",
                r#"WindowsSetup.install(WindowsSetupTarget.MXC)"#,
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
        for (code, action, reinstall) in [
            ("windows_setup_legacy_acl", "WindowsSetup.install()", true),
            (
                "windows_setup_version_mismatch",
                "WindowsSetup.install()",
                true,
            ),
            (
                "windows_setup_owner_mismatch",
                "Sign in with the Windows account",
                false,
            ),
            (
                "windows_setup_account_identity_mismatch",
                "administrator",
                false,
            ),
        ] {
            let mut report = DiagnosticReport::new(
                DiagnosticCategory::Setup,
                code,
                DiagnosticStage::Prepare,
                "Stale.",
            );
            report.platform = Some("windows".into());
            report.operation = Some("verify_setup".into());
            let checked = checked_setup_report(report.clone());
            let hint = checked.hint.as_deref().unwrap();
            assert!(hint.contains(action));
            assert_eq!(hint.contains("WindowsSetup.install"), reinstall);
            assert!(!hint.contains("WindowsSetup.uninstall"));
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
