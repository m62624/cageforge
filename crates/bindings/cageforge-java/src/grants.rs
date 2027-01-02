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
                let request = request_ref(request)?;
                let value = request.$getter();
                Ok(env.new_string(value)?.into_raw())
            })
        }
    };
}

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jint, jlong, jobjectArray, jstring};
use jni::{Env, EnvUnowned};

use super::{
    handles::{GRANTS, PREFLIGHT, STORES},
    java_string, java_string_array, optional_path, optional_profile, permission_request_from_toml,
};
use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};

pub(super) fn permission_set_from_arrays<'local>(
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
            "deny" => cageforge::FilesystemOperation::Deny,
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
    ceiling: jlong,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Configuration, |env| {
        let toml = java_string(env, toml, "TOML")?;
        let profile = optional_profile(env, profile)?;
        let current_directory = optional_path(env, current_directory, "current directory")?;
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
            cageforge::Config::source_digest(&toml)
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
            current_directory,
            minimal_directory.as_deref(),
            identity,
            super::policy::ceiling_ref(ceiling)?.as_deref(),
        )?;
        PREFLIGHT.insert(request)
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
        let json = serde_json::to_string(request.as_ref())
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

permission_request_string_getter!(
    Java_ai_cageforge_NativeBridge_nativePermissionRequestArchitecture,
    architecture
);

permission_request_string_getter!(
    Java_ai_cageforge_NativeBridge_nativePermissionRequestManifestDigest,
    manifest_digest
);

permission_request_string_getter!(
    Java_ai_cageforge_NativeBridge_nativePermissionRequestConfigDigest,
    config_digest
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

/// Returns the immutable private display mode that is part of this request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestLinuxGui<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jstring {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let display = request_ref(request)?.private_display();
        let mode = cageforge_bindings_core::review_linux_gui(display);
        Ok(env.new_string(mode.as_str())?.into_raw())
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
/// labels are `read`, `write`, and `deny`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionRequestFilesystem<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let request = request_ref(request)?;
        let values = request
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
        let request = request_ref(request)?;
        let values = request
            .capabilities()
            .network()
            .iter()
            .map(|capability| capability.endpoint().to_owned());
        java_string_array(env, values)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantApproved<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    grant: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        java_string_array(
            env,
            super::review::permissions(grant_ref(grant)?.approved()),
        )
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantIssuedAt<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    grant: jlong,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        i64::try_from(grant_ref(grant)?.issued_at()).map_err(|_| {
            BindingError::new(
                BindingErrorKind::Permission,
                "Grant timestamp exceeds JVM range",
            )
        })
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativePermissionGrantMatches<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    grant: jlong,
    request: jlong,
) -> jni::sys::jboolean {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        Ok(grant_ref(grant)?.matches(request_ref(request)?.as_ref()))
    })
}

/// Releases an opaque JVM permission request handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionRequest(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    request: jlong,
) {
    ffi_call_kind(&mut env, BindingErrorKind::Permission, |_| {
        PREFLIGHT.remove(request);
        Ok(())
    });
}

/// Issues an opaque session grant from a request presented by the JVM host.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeApprovePermissionRequest<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    request: jlong,
    scope: JString<'caller>,
) -> jlong {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Permission, |env| {
        let request = request_ref(request)?;
        let scope_value = java_string(env, scope, "permission scope")?;
        let scope = cageforge::PermissionScope::parse(&scope_value).map_err(|error| {
            BindingError::with_report(
                BindingErrorKind::Permission,
                cageforge::permission_diagnostic_report(&error),
            )
        })?;
        let grant = cageforge::GrantAuthority::new()
            .approve(request.as_ref(), scope)
            .map_err(super::access::runtime_error)?;
        GRANTS.insert(grant)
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
        let scope = grant_ref(grant)?.scope().as_str();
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
        grant_ref(grant)?
            .expires_at()
            .map(i64::try_from)
            .transpose()
            .map(|value| value.unwrap_or(-1))
            .map_err(|_| super::access::runtime_error(cageforge::RunError::InvalidTimeout))
    })
}

/// Checks the stored decision's timestamp through the shared Rust grant.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeGrantValidAt<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    timestamp: jlong,
) -> jni::sys::jboolean {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        let now = u64::try_from(timestamp)
            .map_err(|_| super::access::runtime_error(cageforge::RunError::InvalidTimeout))?;
        Ok(grant_ref(id)?.is_valid_at(now))
    })
}

/// Releases an opaque JVM permission grant handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosePermissionGrant(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    grant: jlong,
) {
    ffi_call_kind(&mut env, BindingErrorKind::Permission, |_| {
        GRANTS.remove(grant);
        Ok(())
    });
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
        let store = cageforge::HostPermissionStore::open(PathBuf::from(value))
            .map_err(store_binding_error)?;
        STORES.insert(store)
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
        let Some(grant) = store.get(&request).map_err(store_binding_error)? else {
            return Ok(0);
        };
        GRANTS.insert(grant)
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
            .put(grant_ref(grant)?.as_ref(), request_ref(request)?.as_ref())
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
                entry.scope.as_str().to_owned(),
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
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    store: jlong,
) {
    ffi_call_kind(&mut env, BindingErrorKind::Permission, |_| {
        STORES.remove(store);
        Ok(())
    });
}

fn request_ref(handle: jlong) -> Result<Arc<cageforge::PermissionRequest>, BindingError> {
    PREFLIGHT.get(handle).ok_or_else(|| {
        BindingError::new(
            BindingErrorKind::Permission,
            "permission request handle is closed",
        )
    })
}

fn grant_ref(handle: jlong) -> Result<Arc<cageforge::PermissionGrant>, BindingError> {
    GRANTS.get(handle).ok_or_else(|| {
        BindingError::new(
            BindingErrorKind::Permission,
            "permission grant handle is closed",
        )
    })
}

pub(super) fn store_ref(
    handle: jlong,
) -> Result<Arc<cageforge::HostPermissionStore>, BindingError> {
    STORES.get(handle).ok_or_else(|| {
        BindingError::new(
            BindingErrorKind::PermissionStore,
            "permission store handle is closed",
        )
    })
}
