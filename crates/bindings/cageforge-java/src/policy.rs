// SPDX-License-Identifier: Apache-2.0

//! Convert JVM enum names and host paths. Let the shared resolver compose
//! trusted owner limits independently from the selected profile.

use std::{
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    sync::Arc,
};

use cageforge::{
    Access, ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, DomainAccess,
    NetworkLimits, PermissionMode, PolicyCeiling, ResolvedProfile, RunError, RuntimeInputError,
    SystemPaths, Temp,
};
use jni::{
    Env, EnvUnowned,
    objects::{JClass, JLongArray, JObjectArray, JString},
    sys::{jboolean, jlong, jobjectArray, jstring},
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

// Only an absent array omits a change. A zero in the validated JVM pair
// denotes a null (unlimited) field, including when both fields are null.
pub(super) fn network_limits<'a>(
    env: &mut Env<'a>,
    limits: JLongArray<'a>,
) -> Result<Option<NetworkLimits>, BindingError> {
    if limits.is_null() {
        return Ok(None);
    }
    if limits.len(env)? != 2 {
        return Err(invalid("Expected byte and connection limits"));
    }
    let mut pair = [0; 2];
    limits.get_region(env, 0, &mut pair)?;
    let bytes = u64::try_from(pair[0]).map_err(|_| invalid("Negative network byte limit"))?;
    let connections = u32::try_from(pair[1])
        .ok()
        .filter(|n| i32::try_from(*n).is_ok())
        .ok_or_else(|| invalid("Network connection limit exceeds JVM range"))?;
    Ok(Some(NetworkLimits {
        bytes: NonZeroU64::new(bytes),
        connections: NonZeroU32::new(connections),
    }))
}

// TOML may contain unsigned values that callers cannot represent in the JVM API.
pub(super) fn check_limits(limits: NetworkLimits) -> Result<(), BindingError> {
    if limits
        .bytes
        .is_some_and(|n| i64::try_from(n.get()).is_err())
    {
        return Err(invalid("Network byte limit exceeds JVM range"));
    }
    if limits
        .connections
        .is_some_and(|n| i32::try_from(n.get()).is_err())
    {
        return Err(invalid("Network connection limit exceeds JVM range"));
    }
    Ok(())
}

pub(super) fn limit_fields(limits: NetworkLimits) -> Result<[String; 2], BindingError> {
    check_limits(limits)?;
    Ok([
        limits.bytes.map(|n| n.to_string()).unwrap_or_default(),
        limits
            .connections
            .map(|n| n.to_string())
            .unwrap_or_default(),
    ])
}

pub(super) fn profile_base(
    config: &cageforge::Config,
    profile: &ResolvedProfile,
    base: Option<PathBuf>,
) -> Result<PathBuf, BindingError> {
    cageforge_bindings_core::profile_base(config, profile, base.as_deref()).map_err(|error| {
        match error {
            RunError::Io(_) => invalid("Current directory unavailable"),
            _ => runtime_error(error),
        }
    })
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
        for layer in limits.layers() {
            check_limits(layer.policy().network().network_limits())?;
        }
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
    limits: JLongArray<'a>,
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
        if !files.is_null() {
            let rules = paths(string_values(env, files, "filesystem rules")?)?;
            // Only null omits the owner's filesystem restriction.
            if rules.is_empty() {
                builder = builder.paths(std::iter::empty::<PathBuf>(), Access::Read);
            }
            for (file, access) in rules {
                let file = cageforge::resolve_lexical_path(&base, &file).map_err(|e| {
                    runtime_input_binding_error(RuntimeInputError::WorkspaceRoot(e))
                })?;
                builder = builder.path(file, access);
            }
        }
        for (domain, access) in domains(string_values(env, network, "domain rules")?)? {
            builder = builder.net(domain, access);
        }
        if offline {
            builder = builder.offline();
        }
        if let Some(limits) = network_limits(env, limits)? {
            builder = builder.network_limits(limits);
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
extern "system" fn Java_ai_cageforge_NativeBridge_nativeLinuxGui<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jstring {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let mode = runtime_ref(runtime)?.linux_gui().map_err(runtime_error)?;
        Ok(env.new_string(mode.as_str())?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeNetworkRoute<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jstring {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let route = runtime_ref(runtime)?
            .network_route()
            .map_err(runtime_error)?;
        Ok(env.new_string(route.as_str())?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeNetworkLimits<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let limits = runtime_ref(runtime)?
            .network_limits()
            .map_err(runtime_error)?;
        super::java_string_array(env, limit_fields(limits)?)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeNetworkUsage<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let usage = runtime_ref(runtime)?
            .network_usage()
            .map_err(runtime_error)?;
        let bytes =
            i64::try_from(usage.bytes).map_err(|_| invalid("Network bytes exceed JVM range"))?;
        let connections = i32::try_from(usage.connections)
            .map_err(|_| invalid("Network connections exceed JVM range"))?;
        super::java_string_array(env, [bytes.to_string(), connections.to_string()])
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
        super::java_string_array(env, gateway_fields(&gateway)?)
    })
}

// Validation and the public getter use the same checked conversions.
pub(super) fn gateway_fields(
    gateway: &cageforge::GatewayConfig,
) -> Result<[String; 10], BindingError> {
    // All JVM durations and limits are positive signed 64-bit numbers.
    let number = |value: u128| {
        i64::try_from(value)
            .map(|n| n.to_string())
            .map_err(|_| invalid("Gateway limit exceeds signed 64-bit range"))
    };
    Ok([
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
    ])
}
