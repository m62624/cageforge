// SPDX-License-Identifier: Apache-2.0

//! Session and launch approvals share Rust's admission checks. The JVM can
//! retain a reference across calls, so new request and grant handles use
//! checked slots. Never dereference an approval ID as a native pointer.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use cageforge::{
    Access, PermissionScope, RunError,
    binding::{Grant, Request, Rules},
};
use jni::{
    EnvUnowned,
    objects::{JClass, JObject, JObjectArray, JString, JValue},
    sys::{jboolean, jint, jlong, jobject, jobjectArray, jstring},
};

use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};
use crate::grants::{permission_set_from_arrays, store_ref};
use crate::{
    ChildState, command_from_array, java_string, java_string_array, open_journal, optional_profile,
    runtime_ref, string_values,
};

enum Entry {
    Review(Arc<Request>),
    Decision(Arc<Grant>),
}

#[derive(Default)]
struct Registry {
    next: i64,
    slots: HashMap<i64, Entry>,
}
static ENTRIES: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);

fn register(entry: Entry) -> Result<jlong, BindingError> {
    let mut registry = ENTRIES
        .lock()
        .map_err(|_| "permission handles unavailable".to_string())?;
    let id = registry
        .next
        .checked_add(1)
        .ok_or_else(|| "permission handles exhausted".to_string())?;
    registry.next = id;
    registry.slots.insert(id, entry);
    Ok(id)
}

fn review(id: jlong) -> Result<Arc<Request>, BindingError> {
    match ENTRIES
        .lock()
        .map_err(|_| "permission handles unavailable".to_string())?
        .slots
        .get(&id)
    {
        Some(Entry::Review(r)) => Ok(r.clone()),
        _ => Err(runtime_error(RunError::ForeignGrant)),
    }
}

fn decision(id: jlong) -> Result<Arc<Grant>, BindingError> {
    match ENTRIES
        .lock()
        .map_err(|_| "permission handles unavailable".to_string())?
        .slots
        .get(&id)
    {
        Some(Entry::Decision(g)) => Ok(g.clone()),
        _ => Err(runtime_error(RunError::ForeignGrant)),
    }
}

pub(super) fn runtime_error(error: RunError) -> BindingError {
    if let Some(report) = error.approval_diagnostic() {
        let kind = if matches!(error, RunError::SessionClosed | RunError::CloseTimeout) {
            BindingErrorKind::Launch
        } else {
            BindingErrorKind::Permission
        };
        return BindingError::with_report(kind, report);
    }
    match error {
        RunError::Inputs(e) => super::runtime_input_binding_error(e),
        RunError::Native(e) => BindingError::initialization(e),
        RunError::Execution(e) => BindingError::with_report(
            BindingErrorKind::Launch,
            cageforge::native_diagnostic_report(&e),
        ),
        other => BindingError::new(BindingErrorKind::Launch, other.to_string()),
    }
}

fn launch_error(request: &Request, error: RunError) -> BindingError {
    match (error, request.command()) {
        (RunError::Execution(e), Ok(command)) => BindingError::runtime(
            BindingErrorKind::Launch,
            &request.source,
            command.command(),
            &e,
        ),
        (e, _) => runtime_error(e),
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeFreeAccess(
    _: EnvUnowned<'_>,
    _: JClass<'_>,
    handle: jlong,
) {
    // Drop resources after releasing the registry lock.
    let removed = ENTRIES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .slots
        .remove(&handle);
    drop(removed);
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeAccessRequest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    argv: JObjectArray<'a, JString<'a>>,
    paths: JObjectArray<'a, JString<'a>>,
    domains: JObjectArray<'a, JString<'a>>,
    reason: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let args = if argv.is_null() {
            None
        } else {
            Some(command_from_array(env, argv)?)
        };
        let values = string_values(env, paths)?;
        if values.len() % 2 != 0 {
            return Err(runtime_error(RunError::AccessConflict));
        }
        let paths = values
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                let access = match p[0].as_str() {
                    "read" => Access::Read,
                    "read-write" => Access::ReadWrite,
                    _ => {
                        return Err(BindingError::with_report(
                            BindingErrorKind::Escalation,
                            cageforge::permission_diagnostic_report(
                                &cageforge::PermissionError::InvalidCapability {
                                    value: "invalid requested access".into(),
                                },
                            ),
                        ));
                    }
                };
                Ok((p[1].clone().into(), access))
            })
            .collect::<Result<Vec<_>, BindingError>>()?;
        let rules = Rules {
            paths,
            domains: string_values(env, domains)?,
            reason: optional_profile(env, reason)?,
        };
        let request = runtime_ref(runtime)?
            .request(args, rules)
            .map_err(runtime_error)?;
        register(Entry::Review(Arc::new(request)))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCanRemember<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jboolean {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        Ok(review(id)?.command().map_err(runtime_error)?.can_remember())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeLaunchScope<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jstring {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let scope = decision(id)?.launch_scope().map_err(runtime_error)?;
        Ok(env.new_string(scope.as_str())?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeAccessFields<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    index: jint,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let request = review(id)?;
        let values: Vec<String> = match index {
            0 => request.reason().map(str::to_owned).into_iter().collect(),
            1 => request
                .permissions()
                .filesystem()
                .iter()
                .flat_map(|p| [p.operation().as_str().to_owned(), p.path().to_owned()])
                .collect(),
            2 => request
                .permissions()
                .network()
                .iter()
                .map(|n| n.endpoint().to_owned())
                .collect(),
            3 => {
                let cmd = request
                    .command()
                    .map_err(runtime_error)?
                    .command()
                    .command();
                std::iter::once(cmd.program())
                    .chain(cmd.args().iter().map(|a| a.as_os_str()))
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect()
            }
            4 => vec![request.review_json().map_err(runtime_error)?],
            _ => return Err(runtime_error(RunError::ScopeMismatch)),
        };
        java_string_array(env, values)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeNarrow<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    paths: JObjectArray<'a, JString<'a>>,
    domains: JObjectArray<'a, JString<'a>>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let subset = permission_set_from_arrays(env, paths, domains)?;
        let request = review(id)?.narrow(subset).map_err(runtime_error)?;
        register(Entry::Review(Arc::new(request)))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeWithExpiry<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    expires_at: jlong,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        let req = review(id)?
            .with_expiry(u64::try_from(expires_at).unwrap_or_default())
            .map_err(runtime_error)?;
        register(Entry::Review(Arc::new(req)))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeApproveAccess<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    scope: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let scope = PermissionScope::parse(&java_string(env, scope, "scope")?)
            .map_err(|_| runtime_error(RunError::ScopeMismatch))?;
        let grant = review(id)?.approve(scope).map_err(runtime_error)?;
        register(Entry::Decision(Arc::new(grant)))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeExtend<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    grant: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        runtime_ref(runtime)?
            .extend(decision(grant)?.as_ref())
            .map_err(runtime_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeSpawn<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    grant: jlong,
    log: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let r = review(id)?;
        let child = r
            .spawn(decision(grant)?.as_ref(), open_journal(env, log)?)
            .map_err(|e| launch_error(&r, e))?;
        Ok(Box::into_raw(Box::new(ChildState::new(child))) as jlong)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeRun<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    grant: jlong,
) -> jobject {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let r = review(id)?;
        let output = r
            .run(decision(grant)?.as_ref())
            .map_err(|e| launch_error(&r, e))?;
        let code = match output.status.code() {
            Some(code) => env.new_object(
                jni::jni_str!("java/lang/Integer"),
                jni::jni_sig!("(I)V"),
                &[JValue::Int(code)],
            )?,
            None => JObject::null(),
        };
        let stdout = env.byte_array_from_slice(&output.stdout)?;
        let stderr = env.byte_array_from_slice(&output.stderr)?;
        Ok(env
            .new_object(
                jni::jni_str!("ai/cageforge/Output"),
                jni::jni_sig!("(Ljava/lang/Integer;[B[BZZ)V"),
                &[
                    JValue::Object(&code),
                    JValue::Object(&stdout),
                    JValue::Object(&stderr),
                    JValue::Bool(output.stdout_truncated),
                    JValue::Bool(output.stderr_truncated),
                ],
            )?
            .into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeSessionIdle<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    ms: jlong,
) -> jboolean {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |_| {
        let s = runtime_ref(runtime)?.session().map_err(runtime_error)?;
        match ms {
            -1 => s.is_idle(),
            0.. => s.wait_idle(Duration::from_millis(ms as u64)),
            _ => return Err(runtime_error(RunError::ScopeMismatch)),
        }
        .map_err(runtime_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeSessionClose<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    ms: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |_| {
        let millis = u64::try_from(ms).map_err(|_| runtime_error(RunError::ScopeMismatch))?;
        runtime_ref(runtime)?
            .session()
            .and_then(|s| s.close(Duration::from_millis(millis)))
            .map_err(runtime_error)
    })
}

fn access_store(handle: jlong) -> Result<cageforge::PermissionStore, BindingError> {
    cageforge::PermissionStore::open(store_ref(handle)?.path()).map_err(|e| runtime_error(e.into()))
}
#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeGetAccess<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    store: jlong,
    id: jlong,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::PermissionStore, |_| {
        let grant = review(id)?
            .get(&access_store(store)?)
            .map_err(runtime_error)?;
        grant
            .map(|g| register(Entry::Decision(Arc::new(g))))
            .unwrap_or(Ok(0))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativePutAccess<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    store: jlong,
    grant: jlong,
    id: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::PermissionStore, |_| {
        review(id)?
            .put(&access_store(store)?, decision(grant)?.as_ref())
            .map_err(runtime_error)
    })
}
