// SPDX-License-Identifier: Apache-2.0

//! Convert JVM enum names and host paths. Let the shared resolver compose
//! trusted owner limits independently from the selected profile.

use std::{path::PathBuf, sync::Arc};

use cageforge::{
    Access, ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, DomainAccess,
    PermissionMode, PolicyCeiling, ResolvedProfile, RunError, RuntimeInputError, SystemPaths, Temp,
};
use jni::{
    EnvUnowned,
    objects::{JClass, JObjectArray, JString},
    sys::{jboolean, jlong, jstring},
};

use super::{
    access::runtime_error,
    config_source,
    error::{BindingError, BindingErrorKind, ffi_call_kind},
    handles::CEILINGS,
    java_string, optional_path, path, runtime_input_binding_error, runtime_ref, string_values,
};

fn invalid(message: &str) -> BindingError {
    BindingError::new(BindingErrorKind::Configuration, message)
}

pub(super) fn profile_base(
    profile: &ResolvedProfile,
    base: Option<PathBuf>,
) -> Result<PathBuf, BindingError> {
    match base {
        Some(path) => Ok(path),
        None if profile.requires_base() => Err(runtime_error(RunError::MissingBase)),
        None => std::env::current_dir().map_err(|_| invalid("Current directory unavailable")),
    }
}

pub(super) fn ceiling_ref(id: jlong) -> Result<Option<Arc<PolicyCeiling>>, BindingError> {
    if id == 0 {
        return Ok(None);
    }
    CEILINGS
        .get(id)
        .map(Some)
        .ok_or_else(|| invalid("Policy ceiling is closed"))
}

pub(super) fn approval(
    mode: String,
    timeout: jlong,
    persistence: String,
) -> Result<ApprovalConfig, BindingError> {
    let mode = match mode.as_str() {
        "disabled" => PermissionMode::Disabled,
        "preflight" => PermissionMode::Preflight,
        "on-demand" => PermissionMode::OnDemand,
        "preflight-and-on-demand" => PermissionMode::PreflightAndOnDemand,
        _ => return Err(invalid("Invalid approval mode")),
    };
    let persistence = match persistence.as_str() {
        "launch" => ApprovalPersistence::Launch,
        "session" => ApprovalPersistence::Session,
        "persistent" => ApprovalPersistence::Persistent,
        _ => return Err(invalid("Invalid approval persistence")),
    };
    let millis = u64::try_from(timeout).map_err(|_| runtime_error(RunError::InvalidTimeout))?;
    ApprovalConfig::new(mode, millis, ApprovalTimeoutAction::Deny, persistence).map_err(|error| {
        BindingError::with_report(
            BindingErrorKind::Configuration,
            cageforge::permission_diagnostic_report(&error),
        )
    })
}

pub(super) fn paths(values: Vec<String>) -> Result<Vec<(PathBuf, Access)>, BindingError> {
    let (pairs, rest) = values.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(invalid("Expected a path with each access"));
    }
    pairs
        .iter()
        .map(|[access, path]| {
            let access = match access.as_str() {
                "read" => Access::Read,
                "read-write" => Access::ReadWrite,
                "deny" => Access::Deny,
                _ => return Err(invalid("Invalid path access")),
            };
            Ok((path.into(), access))
        })
        .collect()
}

pub(super) fn domains(values: Vec<String>) -> Result<Vec<(String, DomainAccess)>, BindingError> {
    let (pairs, rest) = values.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(invalid("Expected a domain with each access"));
    }
    pairs
        .iter()
        .map(|[access, domain]| {
            let access = match access.as_str() {
                "allow" => DomainAccess::Allow,
                "deny" => DomainAccess::Deny,
                _ => return Err(invalid("Invalid domain access")),
            };
            Ok((domain.clone(), access))
        })
        .collect()
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeReadCeiling<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    source: JString<'a>,
    file: jboolean,
    name: JString<'a>,
    base: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let config = config_source(&java_string(env, source, "owner policy")?, file)?;
        let name = java_string(env, name, "ceiling name")?;
        let base = optional_path(env, base, "ceiling base")?;
        let limits = config
            .resolve_ceiling(&name, base.as_deref())
            .map_err(|error| BindingError::configuration(config.report_error(error)))?;
        CEILINGS.insert(limits)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeBuildCeiling<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    files: JObjectArray<'a, JString<'a>>,
    network: JObjectArray<'a, JString<'a>>,
    offline: jboolean,
    system: JString<'a>,
    custom: JObjectArray<'a, JString<'a>>,
    temp: JString<'a>,
    pipes: jboolean,
    sockets: jboolean,
    base: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let base = path(java_string(env, base, "ceiling base")?, "ceiling base")?;
        let mut builder = PolicyCeiling::builder();
        for (file, access) in paths(string_values(env, files, "filesystem rules")?)? {
            let file = cageforge::resolve_lexical_path(&base, &file)
                .map_err(|e| runtime_input_binding_error(RuntimeInputError::WorkspaceRoot(e)))?;
            builder = builder.path(file, access);
        }
        for (domain, access) in domains(string_values(env, network, "domain rules")?)? {
            builder = builder.net(domain, access);
        }
        if offline {
            builder = builder.offline();
        }
        if !system.is_null() {
            if !custom.is_null() {
                return Err(invalid("Conflicting system paths"));
            }
            builder = builder.system(match java_string(env, system, "system paths")?.as_str() {
                "minimal" => SystemPaths::Minimal,
                "standard" => SystemPaths::Standard,
                _ => return Err(invalid("Invalid system paths")),
            });
        } else if !custom.is_null() {
            builder = builder.system(SystemPaths::custom(string_values(
                env,
                custom,
                "system paths",
            )?));
        }
        if !temp.is_null() {
            builder = builder.temp(
                match java_string(env, temp, "temporary storage")?.as_str() {
                    "disabled" => Temp::Disabled,
                    "private" => Temp::Private,
                    _ => return Err(invalid("Invalid temporary storage")),
                },
            );
        }
        if pipes {
            builder = builder.windows_os_pipes();
        }
        if sockets {
            builder = builder.windows_os_sockets();
        }
        let limits = builder
            .build()
            .map_err(|e| runtime_input_binding_error(RuntimeInputError::Composition(e)))?;
        CEILINGS.insert(limits)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeExplain<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jstring {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let text = runtime_ref(runtime)?.explain().map_err(runtime_error)?;
        Ok(env.new_string(text)?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeGateway<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jni::sys::jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let gateway = runtime_ref(runtime)?.gateway().map_err(runtime_error)?;
        // All JVM durations and limits are positive signed 64-bit numbers.
        let number = |value: u128| {
            i64::try_from(value)
                .map(|n| n.to_string())
                .map_err(|_| invalid("Gateway limit exceeds signed 64-bit range"))
        };
        super::java_string_array(
            env,
            [
                number(gateway.handshake_timeout().as_millis())?,
                number(gateway.dns_timeout().as_millis())?,
                number(gateway.connect_timeout().as_millis())?,
                number(gateway.response_header_timeout().as_millis())?,
                number(gateway.relay_idle_timeout().as_millis())?,
                number(gateway.max_concurrent_connections().get() as u128)?,
                number(gateway.max_requests_per_connection().get() as u128)?,
                number(gateway.max_resolved_addresses().get() as u128)?,
                number(gateway.http_header_bytes().get() as u128)?,
                gateway
                    .relay_byte_limit()
                    .map(|n| number(n.get().into()))
                    .transpose()?
                    .unwrap_or_default(),
            ],
        )
    })
}
