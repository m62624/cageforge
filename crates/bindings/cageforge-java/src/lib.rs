// SPDX-License-Identifier: Apache-2.0

//! JNI implementation for the JVM Cageforge binding.
//!
//! This crate is deliberately private and is not a second Rust API. It owns
//! only the JVM handle translation and delegates policy parsing, composition,
//! native backend construction, and process lifecycle to `cageforge`.

#![deny(missing_docs)]

mod error;
mod grants;
mod process;
mod setup;

use std::path::{Path, PathBuf};

use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jlong, jobjectArray, jstring};
use jni::{Env, EnvUnowned};

use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};
pub use grants::{
    Java_ai_cageforge_NativeBridge_nativeApprovePermissionEscalation,
    Java_ai_cageforge_NativeBridge_nativeApprovePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionEscalation,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionGrant,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionStore,
    Java_ai_cageforge_NativeBridge_nativeOpenPermissionStore,
    Java_ai_cageforge_NativeBridge_nativePermissionEscalationFilesystem,
    Java_ai_cageforge_NativeBridge_nativePermissionEscalationJson,
    Java_ai_cageforge_NativeBridge_nativePermissionEscalationNetwork,
    Java_ai_cageforge_NativeBridge_nativePermissionEscalationReason,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantExpiresAt,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantRequestDigest,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantScope,
    Java_ai_cageforge_NativeBridge_nativePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestDigest,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestFilesystem,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestGrantId,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestJson,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestNetwork,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestPlatform,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolId,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolVersion,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreGet,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreListPage,
    Java_ai_cageforge_NativeBridge_nativePermissionStorePut,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreRevoke,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreRevokeAll,
    Java_ai_cageforge_NativeBridge_nativeRequestPermissionEscalation,
    Java_ai_cageforge_NativeBridge_nativeVerifyOwnerDirectory,
};
pub use process::{
    Java_ai_cageforge_NativeBridge_nativeCloseProcess,
    Java_ai_cageforge_NativeBridge_nativeCloseStdin,
    Java_ai_cageforge_NativeBridge_nativeClosedProcessError,
    Java_ai_cageforge_NativeBridge_nativeHasStderr, Java_ai_cageforge_NativeBridge_nativeHasStdin,
    Java_ai_cageforge_NativeBridge_nativeHasStdout, Java_ai_cageforge_NativeBridge_nativeId,
    Java_ai_cageforge_NativeBridge_nativeKill, Java_ai_cageforge_NativeBridge_nativeReadStderr,
    Java_ai_cageforge_NativeBridge_nativeReadStdout, Java_ai_cageforge_NativeBridge_nativeTryWait,
    Java_ai_cageforge_NativeBridge_nativeWait, Java_ai_cageforge_NativeBridge_nativeWarnings,
    Java_ai_cageforge_NativeBridge_nativeWriteStdin,
};
pub use setup::{
    Java_ai_cageforge_NativeBridge_nativeWindowsInstall,
    Java_ai_cageforge_NativeBridge_nativeWindowsPrune,
    Java_ai_cageforge_NativeBridge_nativeWindowsSetupStatus,
    Java_ai_cageforge_NativeBridge_nativeWindowsStats,
    Java_ai_cageforge_NativeBridge_nativeWindowsUninstall,
    Java_ai_cageforge_NativeBridge_nativeWindowsVerify,
};

#[derive(Clone)]
struct RuntimeState {
    backend: std::sync::Arc<dyn cageforge::Backend>,
    session: Option<std::sync::Arc<cageforge::BackendSession>>,
    allow_expansion: bool,
    context: cageforge::PathResolutionContext,
    effective: cageforge::EffectiveSandbox,
    profile_command: Option<cageforge::CommandRequest>,
    preflight_required: bool,
    approved_program: Option<String>,
    preflight_plan: Option<cageforge::PreflightPlan>,
    source: cageforge::ProfileSourceContext,
}

type ChildState = cageforge::SharedChild;

fn java_string(env: &mut Env<'_>, value: JString<'_>, name: &str) -> Result<String, BindingError> {
    value
        .try_to_string(env)
        .map_err(|error| format!("invalid {name}: {error}").into())
}

fn optional_profile(env: &mut Env<'_>, value: JString<'_>) -> Result<Option<String>, BindingError> {
    if value.is_null() {
        return Ok(None);
    }
    java_string(env, value, "profile name").map(Some)
}

fn optional_path(
    env: &mut Env<'_>,
    value: JString<'_>,
    name: &str,
) -> Result<Option<PathBuf>, BindingError> {
    if value.is_null() {
        return Ok(None);
    }
    path(java_string(env, value, name)?, name).map(Some)
}

fn open_journal(
    env: &mut Env<'_>,
    path: JString<'_>,
) -> Result<Option<cageforge::TraceJournal>, BindingError> {
    optional_path(env, path, "diagnostic log")?
        .as_deref()
        .map(cageforge::TraceJournal::open)
        .transpose()
        .map_err(|error| {
            BindingError::with_report(
                BindingErrorKind::Stream,
                cageforge::diagnostic_log_open_report(&error),
            )
        })
}

fn path(value: String, name: &str) -> Result<PathBuf, BindingError> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("{name} must be absolute: {path:?}").into());
    }
    Ok(path)
}

fn runtime_from_toml(
    toml: String,
    profile_name: Option<String>,
    current_directory: String,
    native_directory: String,
    minimal_directory: Option<String>,
    grant_handle: jlong,
    request_handle: jlong,
) -> Result<jlong, BindingError> {
    let current_directory = path(current_directory, "current directory")?;
    let native_directory = path(native_directory, "native resource directory")?;
    let minimal_directory = minimal_directory
        .map(|value| path(value, "minimal directory"))
        .transpose()?;
    let config = config_from_toml(&toml)?;
    let profile = resolve_profile(&config, profile_name.as_deref())?;
    let inputs = cageforge::ProfileInputs::resolve(
        &profile,
        &current_directory,
        minimal_directory.as_deref(),
    )
    .map_err(runtime_input_binding_error)?;
    let context = inputs.context().clone();
    if profile.approval().mode() == cageforge::PermissionMode::Disabled {
        let backend = cageforge::packaged_sandbox_with_backend(
            &native_directory,
            profile.network_gateway().clone(),
            profile.windows_backend(),
        )
        .map_err(BindingError::initialization)?;
        let state = RuntimeState {
            backend: backend.into(),
            session: None,
            allow_expansion: matches!(
                profile.approval().mode(),
                cageforge::PermissionMode::OnDemand
                    | cageforge::PermissionMode::PreflightAndOnDemand
            ),
            context,
            effective: inputs.into_base().map_err(|error| {
                BindingError::with_report(BindingErrorKind::Permission, error.diagnostic_report())
            })?,
            profile_command: profile.command().cloned(),
            preflight_required: false,
            approved_program: None,
            preflight_plan: None,
            source: profile.source_context().clone(),
        };
        return Ok(Box::into_raw(Box::new(state)) as jlong);
    }
    let identity = preflight_identity(request_handle, &toml)?;
    let plan = inputs.preflight(identity).map_err(|error| {
        BindingError::with_report(BindingErrorKind::Permission, error.diagnostic_report())
    })?;
    let mode = profile.approval().mode();
    let requires_grant = matches!(
        mode,
        cageforge::PermissionMode::Preflight | cageforge::PermissionMode::PreflightAndOnDemand
    );
    let effective = if grant_handle != 0 {
        plan.authorize(grant_ref(grant_handle)?.clone())
            .map_err(|error| {
                BindingError::with_report(BindingErrorKind::Permission, error.diagnostic_report())
            })?
            .effective()
            .clone()
    } else {
        inputs.into_base().map_err(|error| {
            BindingError::with_report(BindingErrorKind::Permission, error.diagnostic_report())
        })?
    };
    let approved_program = profile
        .command()
        .map(|command| command.command().program().to_string_lossy().into_owned());
    let backend = cageforge::packaged_sandbox_with_backend(
        &native_directory,
        profile.network_gateway().clone(),
        profile.windows_backend(),
    )
    .map_err(BindingError::initialization)?;
    let state = RuntimeState {
        backend: backend.into(),
        session: None,
        allow_expansion: matches!(
            profile.approval().mode(),
            cageforge::PermissionMode::OnDemand | cageforge::PermissionMode::PreflightAndOnDemand
        ),
        context,
        effective,
        profile_command: profile.command().cloned(),
        preflight_required: requires_grant,
        approved_program,
        preflight_plan: Some(plan),
        source: profile.source_context().clone(),
    };
    Ok(Box::into_raw(Box::new(state)) as jlong)
}

fn preflight_identity(
    request_handle: jlong,
    toml: &str,
) -> Result<cageforge::PreflightIdentity, BindingError> {
    if request_handle != 0 {
        let request = request_ref(request_handle)?.clone();
        return Ok(cageforge::PreflightIdentity::new(
            request.tool_id(),
            request.tool_version(),
            request.manifest_digest(),
            request.config_digest(),
            request.platform(),
            request.architecture(),
        ));
    }
    Ok(cageforge::PreflightIdentity::new(
        "cageforge-java",
        env!("CARGO_PKG_VERSION"),
        cageforge::sha256_digest(b"cageforge-java"),
        cageforge::sha256_digest(toml.as_bytes()),
        cageforge::PlatformId::current().map_err(|error| {
            BindingError::new(BindingErrorKind::Configuration, error.to_string())
        })?,
        std::env::consts::ARCH,
    ))
}

fn config_from_toml(toml: &str) -> Result<cageforge::Config, BindingError> {
    cageforge::Config::from_toml_reported(toml).map_err(BindingError::configuration)
}

fn permission_request_from_toml(
    toml: &str,
    profile_name: Option<&str>,
    current_directory: &Path,
    minimal_directory: Option<&Path>,
    identity: cageforge::PreflightIdentity,
) -> Result<cageforge::PermissionRequest, BindingError> {
    let config = config_from_toml(toml)?;
    let profile = resolve_profile(&config, profile_name)?;
    let inputs = cageforge::ProfileInputs::resolve(&profile, current_directory, minimal_directory)
        .map_err(runtime_input_binding_error)?;
    let plan = inputs.preflight(identity).map_err(|error| {
        BindingError::with_report(BindingErrorKind::Configuration, error.diagnostic_report())
    })?;
    Ok(plan.request().clone())
}

fn resolve_profile(
    config: &cageforge::Config,
    profile_name: Option<&str>,
) -> Result<cageforge::ResolvedProfile, BindingError> {
    let platform = cageforge::PlatformId::current()
        .map_err(|error| BindingError::new(BindingErrorKind::Configuration, error.to_string()))?;
    match profile_name {
        Some(name) if !name.is_empty() => config.resolve_for_platform(name, platform),
        _ => config.resolve_default_for_platform(platform),
    }
    .map_err(|error| BindingError::configuration(config.report_error(error)))
}

fn runtime_input_binding_error(error: cageforge::RuntimeInputError) -> BindingError {
    BindingError::with_report(BindingErrorKind::Configuration, error.diagnostic_report())
}

fn java_string_array<'local>(
    env: &mut Env<'local>,
    values: impl IntoIterator<Item = String>,
) -> Result<jobjectArray, BindingError> {
    let values: Vec<String> = values.into_iter().collect();
    let empty = env.new_string("")?;
    let array = JObjectArray::<JString>::new(env, values.len(), &empty)?;
    for (index, value) in values.into_iter().enumerate() {
        let value = env.new_string(value)?;
        array.set_element(env, index, &value)?;
    }
    Ok(array.into_raw())
}

fn string_values<'local>(
    env: &mut Env<'local>,
    values: JObjectArray<'local, JString<'local>>,
) -> Result<Vec<String>, BindingError> {
    let count = values.len(env)?;
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let value = values.get_element(env, index)?;
        if value.is_null() {
            return Err(BindingError::new(
                BindingErrorKind::Configuration,
                "Missing path or access",
            ));
        }
        let text = value.try_to_string(env)?;
        env.delete_local_ref(value);
        result.push(text);
    }
    Ok(result)
}

/// Return one published configuration template without starting a backend.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeTemplateToml<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    name: JString<'caller>,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let name = java_string(env, name, "template")?;
        let (_, source) = cageforge::CONFIG_TEMPLATES
            .iter()
            .find(|(key, _)| *key == name)
            .ok_or_else(|| {
                BindingError::new(
                    BindingErrorKind::Configuration,
                    "Unknown configuration template",
                )
            })?;
        Ok(env.new_string(*source)?.into_raw())
    })
}

/// Return the optional description of a named or default profile.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeProfileDescription<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    toml: JString<'caller>,
    profile: JString<'caller>,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let config = config_from_toml(&java_string(env, toml, "TOML")?)?;
        let profile = resolve_profile(&config, optional_profile(env, profile)?.as_deref())?;
        match profile.description() {
            Some(text) => Ok(env.new_string(text)?.into_raw()),
            None => Ok(std::ptr::null_mut()),
        }
    })
}

/// Serialize one path per rule. Reject missing access values.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeConfigToml<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    paths: JObjectArray<'caller, JString<'caller>>,
    accesses: JObjectArray<'caller, JString<'caller>>,
    system: JString<'caller>,
    system_paths: JObjectArray<'caller, JString<'caller>>,
    temp: JString<'caller>,
    description: JString<'caller>,
    backend: JString<'caller>,
    os_pipes: jni::sys::jboolean,
    os_sockets: jni::sys::jboolean,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let paths = string_values(env, paths)?;
        let accesses = string_values(env, accesses)?;
        if paths.len() != accesses.len() {
            return Err(BindingError::new(
                BindingErrorKind::Configuration,
                "Each path requires one access mode.",
            ));
        }
        let profile = cageforge::BindingProfile {
            paths: paths.into_iter().zip(accesses).collect(),
            system: if system.is_null() {
                None
            } else {
                Some(java_string(env, system, "system")?)
            },
            system_paths: if system_paths.is_null() {
                None
            } else {
                Some(string_values(env, system_paths)?)
            },
            temp: java_string(env, temp, "temporary storage")?,
            description: if description.is_null() {
                None
            } else {
                Some(java_string(env, description, "description")?)
            },
            windows_backend: java_string(env, backend, "Windows backend")?,
            windows_os_pipes: os_pipes == jni::sys::JNI_TRUE,
            windows_os_sockets: os_sockets == jni::sys::JNI_TRUE,
        };
        let toml = profile.into_toml().map_err(BindingError::configuration)?;
        Ok(env.new_string(toml)?.into_raw())
    })
}

/// Returns validated profile names from an in-memory TOML document.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeProfileNames<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    toml: JString<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let config = config_from_toml(&java_string(env, toml, "TOML")?)?;
        java_string_array(env, config.profile_names().map(str::to_owned))
    })
}

/// Validates TOML parsing, profile resolution, and policy composition.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCheckToml<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    toml: JString<'caller>,
    profile: JString<'caller>,
    current_directory: JString<'caller>,
    minimal_directory: JString<'caller>,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let config = config_from_toml(&java_string(env, toml, "TOML")?)?;
        let profile = resolve_profile(&config, optional_profile(env, profile)?.as_deref())?;
        let current_directory = path(
            java_string(env, current_directory, "current directory")?,
            "current directory",
        )?;
        let minimal_directory = optional_path(env, minimal_directory, "minimal directory")?;
        let _ = cageforge::ProfileInputs::resolve(
            &profile,
            &current_directory,
            minimal_directory.as_deref(),
        )
        .map_err(runtime_input_binding_error)?;
        Ok(())
    });
}

fn request_ref(handle: jlong) -> Result<&'static cageforge::PermissionRequest, BindingError> {
    if handle == 0 {
        return Err(BindingError::new(
            BindingErrorKind::Permission,
            "permission request handle is closed",
        ));
    }
    // SAFETY: the handle is created by nativePermissionRequest and reclaimed
    // exactly once by nativeClosePermissionRequest.
    Ok(unsafe { &*(handle as *const cageforge::PermissionRequest) })
}

fn escalation_ref(
    handle: jlong,
) -> Result<&'static cageforge::PermissionEscalationPlan, BindingError> {
    if handle == 0 {
        return Err(BindingError::new(
            BindingErrorKind::Escalation,
            "permission escalation handle is closed",
        ));
    }
    // SAFETY: the handle is created by nativePermissionRequestEscalation and
    // reclaimed exactly once by nativeClosePermissionEscalation.
    Ok(unsafe { &*(handle as *const cageforge::PermissionEscalationPlan) })
}

/// Returns the shared collector availability for this native target.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeTraceSupportJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Initialization, |env| {
        let json = cageforge::DiagnosticTraceSupport::current()
            .to_json()
            .map_err(|error| BindingError::from(error.to_string()))?;
        Ok(env.new_string(json)?.into_raw())
    })
}

fn command_from_array<'local>(
    env: &mut Env<'local>,
    argv: JObjectArray<'local, JString<'local>>,
) -> Result<Vec<String>, String> {
    let length = argv
        .len(env)
        .map_err(|error| format!("cannot read command arguments: {error}"))?;
    let mut values = Vec::with_capacity(length);
    for index in 0..length {
        let value = argv
            .get_element(env, index)
            .map_err(|error| format!("cannot read command argument {index}: {error}"))?;
        values.push(java_string(env, value, "command argument").map_err(String::from)?);
    }
    Ok(values)
}

fn command_request(
    state: &RuntimeState,
    argv: Vec<String>,
) -> Result<cageforge::CommandRequest, String> {
    if argv.is_empty() {
        return state
            .profile_command
            .clone()
            .ok_or_else(|| "profile has no command; pass a non-empty argv".to_string());
    }
    match &state.profile_command {
        Some(template) => template.with_argv(argv),
        None => cageforge::CommandRequest::from_argv(argv),
    }
    .map_err(|error| error.to_string())
}

fn runtime_ref(handle: jlong) -> Result<&'static RuntimeState, String> {
    if handle == 0 {
        return Err("runtime handle is closed".to_string());
    }
    // SAFETY: handles are created from Box::into_raw and reclaimed exactly
    // once by `native_close_runtime`; Java treats the value as opaque.
    Ok(unsafe { &*(handle as *const RuntimeState) })
}

fn grant_ref(handle: jlong) -> Result<&'static cageforge::PermissionGrant, BindingError> {
    if handle == 0 {
        return Err(BindingError::new(
            BindingErrorKind::Permission,
            "preflight approval grant is required",
        ));
    }
    // SAFETY: the handle is created by nativeApprovePermissionRequest and is
    // reclaimed exactly once by nativeClosePermissionGrant.
    Ok(unsafe { &*(handle as *const cageforge::PermissionGrant) })
}

/// Creates a native runtime from an in-memory TOML document.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCreate<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    toml: JString<'caller>,
    profile: JString<'caller>,
    current_directory: JString<'caller>,
    native_directory: JString<'caller>,
    minimal_directory: JString<'caller>,
    grant: jlong,
    request: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Initialization, |env| {
        runtime_from_toml(
            java_string(env, toml, "TOML")?,
            optional_profile(env, profile)?,
            java_string(env, current_directory, "current directory")?,
            java_string(env, native_directory, "native resource directory")?,
            if minimal_directory.is_null() {
                None
            } else {
                Some(java_string(env, minimal_directory, "minimal directory")?)
            },
            grant,
            request,
        )
    })
}

/// Create a session with its own child registry and native lease.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeStartSession<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Launch, |_| {
        let mut runtime = runtime_ref(handle)?.clone();
        let scope = cageforge::BackendSession::start(runtime.backend.clone()).map_err(|e| {
            BindingError::with_report(
                BindingErrorKind::Launch,
                cageforge::native_diagnostic_report(&e),
            )
        })?;
        runtime.session = Some(std::sync::Arc::new(scope));
        Ok(Box::into_raw(Box::new(runtime)) as jlong)
    })
}

/// Stop a session before releasing its JVM handle. Retry on failure.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeShutdownSession<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Launch, |_| {
        if let Some(session) = &runtime_ref(handle)?.session {
            session.shutdown().map_err(|e| {
                BindingError::with_report(
                    BindingErrorKind::Launch,
                    cageforge::native_diagnostic_report(&e),
                )
            })?;
        }
        Ok(())
    })
}

/// Launches a process from a runtime handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeLaunch<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    runtime: jlong,
    argv: JObjectArray<'caller, JString<'caller>>,
    diagnostic_log: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Launch, |env| {
        let runtime = runtime_ref(runtime)?;
        let request = command_request(runtime, command_from_array(env, argv)?)?;
        if runtime.preflight_required {
            let program = request.command().program().to_string_lossy();
            if runtime.approved_program.as_deref() != Some(program.as_ref()) {
                return Err(BindingError::with_report(
                    BindingErrorKind::Launch,
                    cageforge::PreflightAccessError::CommandMismatch.diagnostic_report(),
                ));
            }
        }
        let backend_request = cageforge::BackendRequest::new(&request, &runtime.effective);
        let journal = open_journal(env, diagnostic_log)?;
        let child = match &runtime.session {
            Some(session) => session.launch(backend_request, &runtime.context, journal),
            None => cageforge::launch_with_journal(
                runtime.backend.as_ref(),
                backend_request,
                &runtime.context,
                journal,
            ),
        }
        .map_err(|error| {
            BindingError::runtime(BindingErrorKind::Launch, &runtime.source, &request, &error)
        })?;
        Ok(Box::into_raw(Box::new(ChildState::new(child))) as jlong)
    })
}

/// Relaunches a command in the immutable sandbox authorized by an escalation.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeLaunchEscalated<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    runtime: jlong,
    escalation: jlong,
    grant: jlong,
    argv: JObjectArray<'caller, JString<'caller>>,
    diagnostic_log: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let runtime = runtime_ref(runtime)?;
        let escalation = escalation_ref(escalation)?;
        let base = runtime
            .preflight_plan
            .as_ref()
            .filter(|_| runtime.allow_expansion)
            .ok_or_else(|| {
                BindingError::with_report(
                    BindingErrorKind::Escalation,
                    cageforge::PreflightAccessError::EscalationDisabled.diagnostic_report(),
                )
            })?;
        let authorized = base
            .authorize_expansion(escalation, grant_ref(grant)?.clone())
            .map_err(|error| {
                BindingError::with_report(BindingErrorKind::Escalation, error.diagnostic_report())
            })?;
        let request = command_request(runtime, command_from_array(env, argv)?)?;
        if runtime.preflight_required || runtime.approved_program.is_some() {
            let program = request.command().program().to_string_lossy();
            if runtime.approved_program.as_deref() != Some(program.as_ref()) {
                return Err(BindingError::with_report(
                    BindingErrorKind::Escalation,
                    cageforge::PreflightAccessError::CommandMismatch.diagnostic_report(),
                ));
            }
        }
        let context = authorized
            .context()
            .cloned()
            .unwrap_or_else(|| runtime.context.clone());
        let backend_request = cageforge::BackendRequest::new(&request, authorized.effective());
        let journal = open_journal(env, diagnostic_log)?;
        let child = cageforge::launch_with_journal(
            runtime.backend.as_ref(),
            backend_request,
            &context,
            journal,
        )
        .map_err(|error| {
            BindingError::runtime(
                BindingErrorKind::Escalation,
                &runtime.source,
                &request,
                &error,
            )
        })?;
        Ok(Box::into_raw(Box::new(ChildState::new(child))) as jlong)
    })
}

/// Closes a runtime handle and drops its backend.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCloseRuntime<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    runtime: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Internal, |_env| {
        if runtime == 0 {
            return Ok(());
        }
        // SAFETY: Java owns each handle exactly once; close is idempotent at
        // the facade, which zeroes its field before calling this function.
        unsafe { drop(Box::from_raw(runtime as *mut RuntimeState)) };
        Ok(())
    });
}
