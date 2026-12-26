// SPDX-License-Identifier: Apache-2.0

//! JNI handles for permission requests, grants, escalation and the store.

macro_rules! permission_request_string_getter {
    ($name:ident, $getter:ident) => {
        /// Returns one string field from an opaque permission request.
        #[unsafe(no_mangle)]
        pub extern "system" fn $name<'caller>(
            mut unowned_env: EnvUnowned<'caller>,
            _class: JClass<'caller>,
            request: jlong,
        ) -> jstring {
            ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
                let value = request_ref(request)?.$getter();
                Ok(env.new_string(value)?.into_raw())
            })
        }
    };
}

use std::path::{Path, PathBuf};

use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jint, jlong, jobjectArray, jstring};
use jni::{Env, EnvUnowned};

use super::{
    escalation_ref, grant_ref, java_string, java_string_array, optional_path, optional_profile,
    path, permission_request_from_toml, request_ref, runtime_ref,
};
use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};

fn permission_set_from_arrays<'local>(
    env: &mut Env<'local>,
    filesystem: JObjectArray<'local, JString<'local>>,
    network: JObjectArray<'local, JString<'local>>,
) -> Result<cageforge::PermissionSet, BindingError> {
    let filesystem_length = filesystem
        .len(env)
        .map_err(|error| BindingError::new(BindingErrorKind::Permission, error.to_string()))?;
    if filesystem_length % 2 != 0 {
        return Err(permission_model_binding_error(
            cageforge::PermissionError::InvalidCapability {
                value: "filesystem operation/path pairs are incomplete".to_owned(),
            },
        ));
    }
    let mut permissions = cageforge::PermissionSet::new();
    for index in (0..filesystem_length).step_by(2) {
        let operation_value = filesystem
            .get_element(env, index)
            .map_err(|error| BindingError::new(BindingErrorKind::Permission, error.to_string()))?;
        let path_value = filesystem
            .get_element(env, index + 1)
            .map_err(|error| BindingError::new(BindingErrorKind::Permission, error.to_string()))?;
        let operation = java_string(env, operation_value, "filesystem operation")?;
        let path = java_string(env, path_value, "filesystem path")?;
        let operation = match operation.as_str() {
            "read" => cageforge::FilesystemOperation::Read,
            "write" => cageforge::FilesystemOperation::Write,
            "map-executable" => cageforge::FilesystemOperation::MapExecutable,
            _ => {
                return Err(permission_model_binding_error(
                    cageforge::PermissionError::InvalidCapability {
                        value: "unknown filesystem operation".to_owned(),
                    },
                ));
            }
        };
        permissions = permissions.with_filesystem(
            cageforge::FilesystemCapability::new(operation, path)
                .map_err(permission_model_binding_error)?,
        );
    }
    let network_length = network
        .len(env)
        .map_err(|error| BindingError::new(BindingErrorKind::Permission, error.to_string()))?;
    for index in 0..network_length {
        let endpoint_value = network
            .get_element(env, index)
            .map_err(|error| BindingError::new(BindingErrorKind::Permission, error.to_string()))?;
        let endpoint = java_string(env, endpoint_value, "network endpoint")?;
        permissions = permissions.with_network(
            cageforge::NetworkCapability::new(endpoint).map_err(permission_model_binding_error)?,
        );
    }
    Ok(permissions)
}

fn permission_model_binding_error(error: cageforge::PermissionError) -> BindingError {
    BindingError::with_report(
        BindingErrorKind::Permission,
        cageforge::permission_diagnostic_report(&error),
    )
}

fn store_binding_error(error: cageforge::StoreError) -> BindingError {
    let report = cageforge::store_diagnostic_report(&error);
    let kind = match &error {
        cageforge::StoreError::PathNotAbsolute { .. } => BindingErrorKind::StorePath,
        cageforge::StoreError::GrantNotFound => BindingErrorKind::GrantNotFound,
        cageforge::StoreError::ListingSnapshotExpired => BindingErrorKind::ListingSnapshotExpired,
        cageforge::StoreError::InvalidGrantId => BindingErrorKind::InvalidGrantId,
        cageforge::StoreError::InvalidCursor => BindingErrorKind::InvalidCursor,
        cageforge::StoreError::InvalidPageSize { .. } => BindingErrorKind::InvalidPageSize,
        cageforge::StoreError::StoreLocked { .. } => BindingErrorKind::StoreLocked,
        cageforge::StoreError::Read { .. } => BindingErrorKind::StoreRead,
        cageforge::StoreError::Write { .. } => BindingErrorKind::StoreWrite,
        cageforge::StoreError::Format { .. } => BindingErrorKind::StoreFormat,
        cageforge::StoreError::UnsupportedSchema(_)
        | cageforge::StoreError::Poisoned
        | cageforge::StoreError::GrantMismatch
        | cageforge::StoreError::NonPersistentGrant => BindingErrorKind::PermissionStore,
    };
    BindingError::with_report(kind, report)
}

/// Creates an opaque native preflight request handle for the JVM API.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequest<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    toml: JString<'caller>,
    profile: JString<'caller>,
    current_directory: JString<'caller>,
    minimal_directory: JString<'caller>,
    tool_id: JString<'caller>,
    tool_version: JString<'caller>,
    manifest_digest: JString<'caller>,
    config_digest: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let toml = java_string(env, toml, "TOML")?;
        let profile = optional_profile(env, profile)?;
        let current_directory = path(
            java_string(env, current_directory, "current directory")?,
            "current directory",
        )?;
        let minimal_directory = optional_path(env, minimal_directory, "minimal directory")?;
        let tool_id = java_string(env, tool_id, "tool id")?;
        let tool_version = if tool_version.is_null() {
            env!("CARGO_PKG_VERSION").to_owned()
        } else {
            java_string(env, tool_version, "tool version")?
        };
        let manifest_digest = if manifest_digest.is_null() {
            cageforge::sha256_digest(b"cageforge-java")
        } else {
            java_string(env, manifest_digest, "manifest digest")?
        };
        let config_digest = if config_digest.is_null() {
            cageforge::sha256_digest(toml.as_bytes())
        } else {
            java_string(env, config_digest, "config digest")?
        };
        let identity = cageforge::PreflightIdentity::new(
            tool_id,
            tool_version,
            manifest_digest,
            config_digest,
            cageforge::PlatformId::current().map_err(|error| {
                BindingError::new(BindingErrorKind::Configuration, error.to_string())
            })?,
            std::env::consts::ARCH,
        );
        let request = permission_request_from_toml(
            &toml,
            profile.as_deref(),
            &current_directory,
            minimal_directory.as_deref(),
            identity,
        )?;
        Ok(Box::into_raw(Box::new(request)) as jlong)
    })
}

/// Returns a read-only JSON representation of an opaque request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let request = request_ref(request)?;
        let json = serde_json::to_string(request)
            .map_err(|error| BindingError::from(error.to_string()))?;
        Ok(env.new_string(json)?.into_raw())
    })
}

permission_request_string_getter!(
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolId,
    tool_id
);

permission_request_string_getter!(
    Java_ai_cageforge_NativeBridge_nativePermissionRequestToolVersion,
    tool_version
);

/// Returns the target platform from an opaque permission request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestPlatform<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let value = request_ref(request)?.platform().as_str();
        Ok(env.new_string(value)?.into_raw())
    })
}

/// Returns the canonical digest of an opaque permission request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestDigest<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let digest = request_ref(request)?.digest();
        Ok(env.new_string(digest)?.into_raw())
    })
}

/// Returns the stable grant ID bound to an opaque JVM permission request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestGrantId<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        Ok(env
            .new_string(request_ref(request)?.grant_id().to_hex())?
            .into_raw())
    })
}

/// Returns filesystem capabilities from an opaque permission request. Operation
/// labels are `read`, `write`, `deny`, and `map-executable`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestFilesystem<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let values = request_ref(request)?
            .capabilities()
            .filesystem()
            .iter()
            .flat_map(|capability| {
                [
                    capability.operation().as_str().to_owned(),
                    capability.path().to_owned(),
                ]
            });
        java_string_array(env, values)
    })
}

/// Returns network capabilities from an opaque permission request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestNetwork<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let values = request_ref(request)?
            .capabilities()
            .network()
            .iter()
            .map(|capability| capability.endpoint().to_owned());
        java_string_array(env, values)
    })
}

/// Releases an opaque JVM permission request handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionRequest(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    request: jlong,
) {
    if request != 0 {
        // SAFETY: the handle is owned by PermissionRequest and is closed once.
        unsafe { drop(Box::from_raw(request as *mut cageforge::PermissionRequest)) };
    }
}

/// Creates an opaque JVM escalation plan from the active runtime.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeRequestPermissionEscalation<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    runtime: jlong,
    filesystem: JObjectArray<'caller, JString<'caller>>,
    network: JObjectArray<'caller, JString<'caller>>,
    reason: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let runtime = runtime_ref(runtime)?;
        let plan = runtime
            .preflight_plan
            .clone()
            .filter(|_| runtime.allow_expansion)
            .ok_or_else(|| {
                BindingError::with_report(
                    BindingErrorKind::Escalation,
                    cageforge::PreflightAccessError::EscalationDisabled.diagnostic_report(),
                )
            })?;
        let additional = permission_set_from_arrays(env, filesystem, network)?;
        let reason = java_string(env, reason, "escalation reason")?;
        let escalation = plan
            .request_escalation(additional, reason)
            .map_err(|error| {
                BindingError::with_report(BindingErrorKind::Escalation, error.diagnostic_report())
            })?;
        Ok(Box::into_raw(Box::new(escalation)) as jlong)
    })
}

/// Returns the expanded request JSON for an opaque escalation plan.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionEscalationJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    escalation: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let json = serde_json::to_string(escalation_ref(escalation)?.request().request())
            .map_err(|error| BindingError::new(BindingErrorKind::Escalation, error.to_string()))?;
        Ok(env.new_string(json)?.into_raw())
    })
}

/// Returns the reason attached to an opaque escalation plan.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionEscalationReason<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    escalation: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        Ok(env
            .new_string(escalation_ref(escalation)?.reason())?
            .into_raw())
    })
}

/// Returns additional filesystem capabilities from an escalation plan.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionEscalationFilesystem<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    escalation: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let values = escalation_ref(escalation)?
            .additional()
            .filesystem()
            .iter()
            .flat_map(|capability| {
                [
                    capability.operation().as_str().to_owned(),
                    capability.path().to_owned(),
                ]
            });
        java_string_array(env, values)
    })
}

/// Returns additional network capabilities from an escalation plan.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionEscalationNetwork<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    escalation: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let values = escalation_ref(escalation)?
            .additional()
            .network()
            .iter()
            .map(|capability| capability.endpoint().to_owned());
        java_string_array(env, values)
    })
}

/// Releases an opaque JVM escalation plan handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionEscalation(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    escalation: jlong,
) {
    if escalation != 0 {
        // SAFETY: the handle is owned by PermissionEscalationRequest and is
        // closed at most once by that object.
        unsafe {
            drop(Box::from_raw(
                escalation as *mut cageforge::PermissionEscalationPlan,
            ))
        };
    }
}

/// Issues an opaque session grant from a request presented by the JVM host.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeApprovePermissionRequest<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
    scope: JString<'caller>,
    expires_at: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let request = request_ref(request)?.clone();
        let scope_value = java_string(env, scope, "permission scope")?;
        let scope = cageforge::PermissionScope::parse(&scope_value).map_err(|error| {
            BindingError::with_report(
                BindingErrorKind::Permission,
                cageforge::permission_diagnostic_report(&error),
            )
        })?;
        let expires_at = (expires_at >= 0).then_some(expires_at as u64);
        let grant = cageforge::GrantAuthority::new()
            .approve_with(&request, request.capabilities().clone(), scope, expires_at)
            .map_err(|error| {
                BindingError::with_report(
                    BindingErrorKind::Permission,
                    cageforge::permission_diagnostic_report(&error),
                )
            })?;
        Ok(Box::into_raw(Box::new(grant)) as jlong)
    })
}

/// Issues a grant for all or a subset of an escalation plan.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeApprovePermissionEscalation<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    escalation: jlong,
    filesystem: JObjectArray<'caller, JString<'caller>>,
    network: JObjectArray<'caller, JString<'caller>>,
    scope: JString<'caller>,
    expires_at: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Escalation, |env| {
        let escalation = escalation_ref(escalation)?;
        let approved = permission_set_from_arrays(env, filesystem, network)?;
        let scope_value = java_string(env, scope, "permission scope")?;
        let scope = cageforge::PermissionScope::parse(&scope_value).map_err(|error| {
            BindingError::with_report(
                BindingErrorKind::Escalation,
                cageforge::permission_diagnostic_report(&error),
            )
        })?;
        let expires_at = (expires_at >= 0).then_some(expires_at as u64);
        let grant = cageforge::GrantAuthority::new()
            .approve_escalation(escalation.request(), approved, scope, expires_at)
            .map_err(|error| {
                BindingError::with_report(
                    BindingErrorKind::Escalation,
                    cageforge::permission_diagnostic_report(&error),
                )
            })?;
        Ok(Box::into_raw(Box::new(grant)) as jlong)
    })
}

/// Returns the request digest bound to an opaque JVM permission grant.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantRequestDigest<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    grant: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        Ok(env
            .new_string(grant_ref(grant)?.request_digest())?
            .into_raw())
    })
}

/// Returns the lifetime of an opaque JVM permission grant.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantScope<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    grant: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let scope = format!("{:?}", grant_ref(grant)?.scope()).to_lowercase();
        Ok(env.new_string(scope)?.into_raw())
    })
}

/// Returns a grant's expiration timestamp, or `-1` when it has no expiry.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantExpiresAt(
    mut unowned_env: EnvUnowned<'_>,
    _class: JClass<'_>,
    grant: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |_env| {
        Ok(grant_ref(grant)?
            .expires_at()
            .map_or(-1, |value| value as jlong))
    })
}

/// Releases an opaque JVM permission grant handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionGrant(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    grant: jlong,
) {
    if grant != 0 {
        // SAFETY: the handle is owned by the JVM PermissionGrant object and is
        // closed at most once by that object.
        unsafe { drop(Box::from_raw(grant as *mut cageforge::PermissionGrant)) };
    }
}

/// Verifies an absolute local directory using the shared Rust owner policy.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeVerifyOwnerDirectory<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    value: JString<'caller>,
    private: jni::sys::jboolean,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::OwnerDirectory, |env| {
        let path = java_string(env, value, "owner directory")?;
        let policy = if private {
            cageforge::OwnerDirectoryPolicy::ExclusiveAccess
        } else {
            cageforge::OwnerDirectoryPolicy::ExclusiveWrite
        };
        cageforge::open_owner_directory(Path::new(&path), policy)
            .map(drop)
            .map_err(|error| {
                BindingError::with_report(
                    BindingErrorKind::OwnerDirectory,
                    cageforge::owner_directory_diagnostic_report(&error),
                )
            })
    })
}

/// Opens a host-owned permission store at an absolute path.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeOpenPermissionStore<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    path_value: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let value = java_string(env, path_value, "permission store path")?;
        let store =
            cageforge::PermissionStore::open(PathBuf::from(value)).map_err(store_binding_error)?;
        Ok(Box::into_raw(Box::new(store)) as jlong)
    })
}

/// Looks up a persisted grant for an exact request; zero means no match.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionStoreGet<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    store: jlong,
    request: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |_env| {
        let store = store_ref(store)?;
        let request = request_ref(request)?;
        let Some(grant) = store.get(request).map_err(store_binding_error)? else {
            return Ok(0);
        };
        Ok(Box::into_raw(Box::new(grant)) as jlong)
    })
}

/// Persists a grant after validating it against the exact request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionStorePut<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    store: jlong,
    grant: jlong,
    request: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |_env| {
        store_ref(store)?
            .put(grant_ref(grant)?, request_ref(request)?)
            .map_err(store_binding_error)?;
        Ok(())
    });
}

/// Returns one flattened, typed page of safe grant summaries.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionStoreListPage<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    store: jlong,
    page_size: jint,
    cursor: JString<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::PermissionStore, |env| {
        let cursor = if cursor.is_null() {
            None
        } else {
            Some(
                cageforge::GrantPageCursor::from_token(&java_string(
                    env,
                    cursor,
                    "permission listing cursor",
                )?)
                .map_err(store_binding_error)?,
            )
        };
        let page_size = if page_size < 0 { 0 } else { page_size as usize };
        let request =
            cageforge::GrantPageRequest::new(page_size, cursor).map_err(store_binding_error)?;
        let page = store_ref(store)?
            .list_page(request)
            .map_err(store_binding_error)?;
        let next = page
            .next_cursor()
            .map_or_else(String::new, cageforge::GrantPageCursor::to_token);
        let mut values = vec![next];
        for entry in page.entries() {
            values.extend([
                entry.id.to_hex(),
                entry.tool_id.clone(),
                entry.tool_version.clone(),
                entry.platform.as_str().to_owned(),
                entry.architecture.clone(),
                format!("{:?}", entry.scope).to_lowercase(),
                entry.issued_at.to_string(),
                entry
                    .expires_at
                    .map_or_else(|| "-1".to_owned(), |value| value.to_string()),
            ]);
        }
        java_string_array(env, values)
    })
}

/// Revokes one persistent grant for future launches.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionStoreRevoke<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    store: jlong,
    id: JString<'caller>,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::PermissionStore, |env| {
        let id = cageforge::GrantId::from_hex(&java_string(env, id, "grant id")?)
            .map_err(|_| BindingError::new(BindingErrorKind::InvalidGrantId, "invalid grant id"))?;
        let result = store_ref(store)?.revoke(id).map_err(store_binding_error)?;
        Ok(env
            .new_string(match result {
                cageforge::RevokeResult::Revoked => "revoked",
                cageforge::RevokeResult::NotFound => "not-found",
            })?
            .into_raw())
    })
}

/// Revokes all persistent grants while retaining the store file.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionStoreRevokeAll(
    mut unowned_env: EnvUnowned<'_>,
    _class: JClass<'_>,
    store: jlong,
) {
    ffi_call_kind(
        &mut unowned_env,
        BindingErrorKind::PermissionStore,
        |_env| {
            store_ref(store)?
                .revoke_all()
                .map_err(store_binding_error)?;
            Ok(())
        },
    );
}

/// Releases an opaque JVM permission store handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionStore(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    store: jlong,
) {
    if store != 0 {
        // SAFETY: the handle is created by nativeOpenPermissionStore and is
        // closed at most once by PermissionStore.close().
        unsafe { drop(Box::from_raw(store as *mut cageforge::PermissionStore)) };
    }
}

fn store_ref(handle: jlong) -> Result<&'static cageforge::PermissionStore, BindingError> {
    if handle == 0 {
        return Err(BindingError::new(
            BindingErrorKind::Permission,
            "permission store handle is closed",
        ));
    }
    // SAFETY: the handle is created by nativeOpenPermissionStore and
    // reclaimed exactly once by nativeClosePermissionStore.
    Ok(unsafe { &*(handle as *const cageforge::PermissionStore) })
}
