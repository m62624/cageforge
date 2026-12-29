// SPDX-License-Identifier: Apache-2.0

//! Owner snapshots have no authority. Keep variable values and identity
//! tokens on the Rust side. Lists carry lengths so rules stay unambiguous
//! even when paths contain whitespace or punctuation.

use std::path::Path;

use cageforge::{CeilingLayer, EnvironmentOverride, PolicyCeiling, SystemPaths};
use cageforge_bindings_core::ceiling_paths;
use jni::{
    EnvUnowned,
    objects::{JClass, JLongArray},
    sys::{jlong, jobjectArray},
};

use super::{
    error::{BindingError, BindingErrorKind, ffi_call_kind},
    handles::CEILINGS,
    java_string_array,
    policy::limit_fields,
    review::{domain_access, native_text, path_access},
};

fn limit(id: jlong) -> Result<std::sync::Arc<PolicyCeiling>, BindingError> {
    CEILINGS.get(id).ok_or_else(|| {
        BindingError::new(BindingErrorKind::Configuration, "Policy ceiling is closed")
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeIntersectCeilings<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    limits: JLongArray<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let mut ids = vec![0; limits.len(env)?];
        limits.get_region(env, 0, &mut ids)?;
        let sources = ids.into_iter().map(limit).collect::<Result<Vec<_>, _>>()?;
        let combined = PolicyCeiling::intersection(sources.into_iter().map(|c| (*c).clone()))
            .ok_or_else(|| BindingError::new(BindingErrorKind::Configuration, "No owner limits"))?;
        CEILINGS.insert(combined)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCeilingNetworkLimits<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        java_string_array(env, limit_fields(limit(id)?.network_limits())?)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCeilingRoots<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let limits = limit(id)?;
        let Some(roots) = limits.workspace_roots() else {
            return Ok(std::ptr::null_mut());
        };
        java_string_array(
            env,
            roots
                .iter()
                .map(|root| path(root))
                .collect::<Result<Vec<_>, _>>()?,
        )
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCeilingLayers<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let mut fields = Vec::new();
        for layer in limit(id)?.layers() {
            append_layer(&mut fields, layer)?;
        }
        java_string_array(env, fields)
    })
}

fn path(value: &Path) -> Result<String, BindingError> {
    native_text(value.as_os_str(), "owner path")
}

// Keep the section order identical to CeilingLayer.read.
fn append_layer(fields: &mut Vec<String>, layer: &CeilingLayer) -> Result<(), BindingError> {
    let source = layer.source();
    let fs = layer.policy().filesystem();
    let net = layer.policy().network();
    let environment = layer.environment();
    fields.extend([
        source.name().unwrap_or_default().to_owned(),
        source
            .base_directory()
            .map(path)
            .transpose()?
            .unwrap_or_default(),
        source.filesystem().to_string(),
        source.network().to_string(),
        source.local_ipc().to_string(),
        source.environment().to_string(),
        match layer.system() {
            Some(SystemPaths::Standard) => "standard",
            Some(SystemPaths::Minimal) => "minimal",
            // Custom roots are resolved into ordinary path declarations.
            Some(SystemPaths::Custom(_)) | None => "",
        }
        .to_owned(),
        layer
            .temp()
            .map(|mode| format!("{mode:?}"))
            .unwrap_or_default(),
        format!("{:?}", fs.mode()),
        fs.glob_scan_max_depth()
            .map(|depth| depth.to_string())
            .unwrap_or_default(),
    ]);
    let paths = ceiling_paths(layer);
    fields.push(paths.len().to_string());
    for (kind, target, access) in paths {
        fields.extend([
            kind.to_owned(),
            target.map(path).transpose()?.unwrap_or_default(),
            path_access(access),
        ]);
    }
    fields.push(fs.protected_relative_paths().len().to_string());
    for target in fs.protected_relative_paths() {
        fields.push(path(target)?);
    }
    fields.extend([
        format!("{:?}", net.mode()),
        format!("{:?}", net.domain_mode()),
        format!("{:?}", net.local_network_access()),
    ]);
    fields.extend(limit_fields(net.network_limits())?);
    fields.push(net.domains().len().to_string());
    for domain in net.domains() {
        fields.extend([domain.pattern().to_owned(), domain_access(domain.access())]);
    }
    fields.extend([
        format!("{:?}", net.unix_socket_mode()),
        net.windows_named_pipe_mode().as_str().to_owned(),
        net.unix_sockets().len().to_string(),
    ]);
    for endpoint in net.unix_sockets() {
        fields.extend([path(endpoint.path())?, domain_access(endpoint.access())]);
    }
    fields.extend([
        format!("{:?}", environment.base()),
        environment.filters().len().to_string(),
    ]);
    for (pattern, action) in environment.filters() {
        fields.extend([pattern.as_str().to_owned(), format!("{action:?}")]);
    }
    let removed = environment
        .overrides()
        .iter()
        .filter(|(_, value)| matches!(value, EnvironmentOverride::Remove));
    fields.push(removed.clone().count().to_string());
    for (name, _) in removed {
        fields.push(native_text(name, "variable name")?);
    }
    Ok(())
}
