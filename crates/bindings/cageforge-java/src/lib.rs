// SPDX-License-Identifier: Apache-2.0

//! JNI implementation for the JVM Cageforge binding.
//!
//! This crate is deliberately private and is not a second Rust API. It owns
//! only the JVM handle translation and delegates policy parsing, composition,
//! native backend construction, and process lifecycle to `cageforge`.

#![deny(missing_docs)]

mod access;
mod ceiling;
mod command;
mod error;
mod grants;
mod handles;
mod helpers;
mod policy;
mod process;
mod review;
mod setup;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use jni::objects::{JClass, JLongArray, JObjectArray, JString};
use jni::sys::{jboolean, jlong, jobjectArray, jstring};
use jni::{Env, EnvUnowned};

use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};
pub use grants::{
    Java_ai_cageforge_NativeBridge_nativeApprovePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionGrant,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativeClosePermissionStore,
    Java_ai_cageforge_NativeBridge_nativeGrantValidAt,
    Java_ai_cageforge_NativeBridge_nativeOpenPermissionStore,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantExpiresAt,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantRequestDigest,
    Java_ai_cageforge_NativeBridge_nativePermissionGrantScope,
    Java_ai_cageforge_NativeBridge_nativePermissionRequest,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestDigest,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestFilesystem,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestGrantId,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestJson,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestLinuxGui,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestNetwork,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestPlatform,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolId,
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolVersion,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreGet,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreListPage,
    Java_ai_cageforge_NativeBridge_nativePermissionStorePut,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreRevoke,
    Java_ai_cageforge_NativeBridge_nativePermissionStoreRevokeAll,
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
    Java_ai_cageforge_NativeBridge_nativeWindowsMaintenance,
    Java_ai_cageforge_NativeBridge_nativeWindowsPrune,
    Java_ai_cageforge_NativeBridge_nativeWindowsPruneRecovery,
    Java_ai_cageforge_NativeBridge_nativeWindowsSetupStatus,
    Java_ai_cageforge_NativeBridge_nativeWindowsStats,
    Java_ai_cageforge_NativeBridge_nativeWindowsUninstall,
    Java_ai_cageforge_NativeBridge_nativeWindowsUpdateMaintenance,
    Java_ai_cageforge_NativeBridge_nativeWindowsVerify,
};

use cageforge_bindings_core::Runtime as RuntimeState;

type ChildState = cageforge::SharedChild;

fn java_string(env: &mut Env<'_>, value: JString<'_>, name: &str) -> Result<String, BindingError> {
    if value.is_null() {
        return Err(BindingError::new(
            BindingErrorKind::Configuration,
            format!("Missing {name}"),
        ));
    }
    let chars = value
        .mutf8_chars(env)
        .map_err(|_| format!("invalid {name}"))?;
    let text = chars.to_str();
    // JNI accepts unpaired surrogates. Reject a lossy modified UTF-8 decode
    // before it can select a different file, argument or environment name.
    if text.contains('\u{fffd}')
        && jni::strings::JNIString::new(text.as_ref()).to_bytes() != chars.to_bytes()
    {
        return Err(BindingError::new(
            BindingErrorKind::Encoding,
            format!("Cannot decode {name} as Unicode"),
        ));
    }
    if text.contains('\0') {
        return Err(BindingError::new(
            BindingErrorKind::Configuration,
            format!("invalid {name}"),
        ));
    }
    let owned = text.into_owned();
    drop(chars);
    env.delete_local_ref(value);
    Ok(owned)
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

fn runtime_from_config(
    config: cageforge::Config,
    profile_name: Option<String>,
    current_directory: Option<PathBuf>,
    native_directory: String,
    minimal_directory: Option<PathBuf>,
    ceiling: jlong,
    helpers: jlong,
) -> Result<jlong, BindingError> {
    let native_directory = path(native_directory, "native resource directory")?;
    let ceiling = policy::ceiling_ref(ceiling)?;
    let profile = resolve_profile(&config, profile_name.as_deref())?;
    let current_directory = policy::profile_base(&config, &profile, current_directory)?;
    let helpers = if helpers == 0 {
        None
    } else {
        Some(helpers::helper_ref(helpers)?)
    };
    let state = RuntimeState::new_checked(
        &profile,
        &current_directory,
        minimal_directory.as_deref(),
        &native_directory,
        ceiling.as_deref(),
        helpers.as_deref(),
        policy::check_limits,
    )?;
    handles::RUNTIMES.insert(state)
}

fn config_source(source: &str, file: bool) -> Result<cageforge::Config, BindingError> {
    if file {
        cageforge::Config::from_file_reported(source).map_err(BindingError::configuration)
    } else {
        config_from_toml(source)
    }
}

fn config_from_toml(toml: &str) -> Result<cageforge::Config, BindingError> {
    cageforge::Config::from_toml_reported(toml).map_err(BindingError::configuration)
}

fn permission_request_from_toml(
    toml: &str,
    profile_name: Option<&str>,
    current_directory: Option<PathBuf>,
    minimal_directory: Option<&Path>,
    identity: cageforge::PreflightIdentity,
    ceiling: Option<&cageforge::PolicyCeiling>,
) -> Result<cageforge::PermissionRequest, BindingError> {
    let config = config_from_toml(toml)?;
    let profile = resolve_profile(&config, profile_name)?;
    let current_directory = policy::profile_base(&config, &profile, current_directory)?;
    let inputs = checked_inputs(&profile, &current_directory, minimal_directory, ceiling)?;
    let plan = inputs.preflight(identity).map_err(|error| {
        BindingError::with_report(BindingErrorKind::Configuration, error.diagnostic_report())
    })?;
    Ok(plan.request().clone())
}

fn checked_inputs<'a>(
    profile: &'a cageforge::ResolvedProfile,
    directory: &Path,
    minimal: Option<&Path>,
    ceiling: Option<&cageforge::PolicyCeiling>,
) -> Result<cageforge::ProfileInputs<'a>, BindingError> {
    let inputs =
        cageforge::ProfileInputs::resolve_with_ceiling(profile, directory, minimal, ceiling)
            .map_err(runtime_input_binding_error)?;
    policy::check_limits(inputs.network_limits())?;
    Ok(inputs)
}

fn resolve_profile(
    config: &cageforge::Config,
    profile_name: Option<&str>,
) -> Result<cageforge::ResolvedProfile, BindingError> {
    let resolved = cageforge_bindings_core::resolve_profile(config, profile_name)
        .map_err(BindingError::configuration)?;
    policy::check_limits(resolved.policy().network().network_limits())?;
    policy::gateway_fields(resolved.network_gateway())?;
    Ok(resolved)
}

fn runtime_input_binding_error(error: cageforge::RuntimeInputError) -> BindingError {
    BindingError::with_report(BindingErrorKind::Configuration, error.diagnostic_report())
}

fn java_string_array<'local>(
    env: &mut Env<'local>,
    values: impl IntoIterator<Item = String>,
) -> Result<jobjectArray, BindingError> {
    Ok(java_strings(env, values)?.into_raw())
}

fn java_strings<'local>(
    env: &mut Env<'local>,
    values: impl IntoIterator<Item = String>,
) -> jni::errors::Result<JObjectArray<'local, JString<'local>>> {
    let values: Vec<String> = values.into_iter().collect();
    let empty = env.new_string("")?;
    let array = JObjectArray::<JString>::new(env, values.len(), &empty)?;
    for (index, value) in values.into_iter().enumerate() {
        let value = env.new_string(value)?;
        array.set_element(env, index, &value)?;
        env.delete_local_ref(value);
    }
    Ok(array)
}

fn string_values<'local>(
    env: &mut Env<'local>,
    values: JObjectArray<'local, JString<'local>>,
    field: &'static str,
) -> Result<Vec<String>, BindingError> {
    let count = values.len(env)?;
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let value = values.get_element(env, index)?;
        if value.is_null() {
            return Err(BindingError::new(
                BindingErrorKind::Configuration,
                format!("Missing {field} element at index {index}"),
            ));
        }
        let text = java_string(env, value, &format!("{field}[{index}]"))?;
        result.push(text);
    }
    Ok(result)
}

/// List the names of the shared TOML examples in catalog order.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeTemplateNames<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let names = cageforge::CONFIG_TEMPLATES
            .iter()
            .map(|&(name, _)| name.to_owned());
        java_string_array(env, names)
    })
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
    current_directory: JString<'caller>,
    environment: JObjectArray<'caller, JString<'caller>>,
    temp: JString<'caller>,
    description: JString<'caller>,
    linux_gui: JString<'caller>,
    backend: JString<'caller>,
    os_pipes: jni::sys::jboolean,
    os_sockets: jni::sys::jboolean,
    domains: JObjectArray<'caller, JString<'caller>>,
    offline: jni::sys::jboolean,
    limits: JLongArray<'caller>,
    approval: JString<'caller>,
    timeout: jlong,
    persistence: JString<'caller>,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let paths = string_values(env, paths, "paths")?;
        let accesses = string_values(env, accesses, "access modes")?;
        if paths.len() != accesses.len() {
            return Err(BindingError::new(
                BindingErrorKind::Configuration,
                "Each path requires one access mode.",
            ));
        }
        let environment = string_values(env, environment, "environment")?;
        let (pairs, rest) = environment.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(BindingError::new(
                BindingErrorKind::Configuration,
                "Expected environment name/value pairs",
            ));
        }
        let profile = cageforge_bindings_core::BindingProfile {
            current_dir: if current_directory.is_null() {
                None
            } else {
                Some(java_string(env, current_directory, "current directory")?)
            },
            env: pairs
                .iter()
                .map(|[name, value]| (name.clone(), value.clone()))
                .collect(),
            domains: policy::domains(string_values(env, domains, "domain rules")?)?,
            network_limits: policy::network_limits(env, limits)?,
            offline,
            approval: policy::approval(
                java_string(env, approval, "approval mode")?,
                timeout,
                java_string(env, persistence, "approval persistence")?,
            )?,
            paths: paths.into_iter().zip(accesses).collect(),
            system: if system.is_null() {
                None
            } else {
                Some(java_string(env, system, "system")?)
            },
            system_paths: if system_paths.is_null() {
                None
            } else {
                Some(string_values(env, system_paths, "system paths")?)
            },
            temp: java_string(env, temp, "temporary storage")?,
            description: if description.is_null() {
                None
            } else {
                Some(java_string(env, description, "description")?)
            },
            linux_gui: java_string(env, linux_gui, "Linux private display mode")?,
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
    file: jboolean,
    profile: JString<'caller>,
    current_directory: JString<'caller>,
    minimal_directory: JString<'caller>,
    ceiling: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let config = config_source(&java_string(env, toml, "TOML")?, file)?;
        let profile = resolve_profile(&config, optional_profile(env, profile)?.as_deref())?;
        let current_directory = policy::profile_base(
            &config,
            &profile,
            optional_path(env, current_directory, "current directory")?,
        )?;
        let ceiling = policy::ceiling_ref(ceiling)?;
        let minimal_directory = optional_path(env, minimal_directory, "minimal directory")?;
        checked_inputs(
            &profile,
            &current_directory,
            minimal_directory.as_deref(),
            ceiling.as_deref(),
        )?;
        Ok(())
    });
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

fn runtime_ref(handle: jlong) -> Result<Arc<RuntimeState>, BindingError> {
    handles::RUNTIMES
        .get(handle)
        .ok_or_else(|| BindingError::new(BindingErrorKind::Launch, "runtime handle is closed"))
}

/// Creates a native runtime from TOML in memory or a selected file.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCreate<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    source: JString<'caller>,
    file: jni::sys::jboolean,
    profile: JString<'caller>,
    current_directory: JString<'caller>,
    native_directory: JString<'caller>,
    minimal_directory: JString<'caller>,
    ceiling: jlong,
    helpers: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Initialization, |env| {
        runtime_from_config(
            config_source(&java_string(env, source, "configuration source")?, file)?,
            optional_profile(env, profile)?,
            optional_path(env, current_directory, "current directory")?,
            java_string(env, native_directory, "native resource directory")?,
            optional_path(env, minimal_directory, "minimal directory")?,
            ceiling,
            helpers,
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
        let runtime = runtime_ref(handle)?
            .start()
            .map_err(access::runtime_error)?;
        handles::RUNTIMES.insert(runtime)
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
        runtime_ref(handle)?
            .session()
            .and_then(cageforge::Session::shutdown)
            .map_err(access::runtime_error)?;
        Ok(())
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
        handles::RUNTIMES.remove(runtime);
        Ok(())
    });
}
