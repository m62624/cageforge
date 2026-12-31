// SPDX-License-Identifier: Apache-2.0

//! Session and launch approvals share Rust's admission checks. The JVM can
//! retain a reference across calls, so new request and grant handles use
//! checked slots. Never dereference an approval ID as a native pointer.

use std::{sync::Arc, time::Duration};

use cageforge::{BackendDiagnostic, PermissionScope, RunError};
use cageforge_bindings_core::{Grant, Request, Rules};
use jni::{
    Env, EnvUnowned,
    objects::{JClass, JLongArray, JObject, JObjectArray, JString},
    sys::{jboolean, jint, jlong, jobject, jobjectArray, jstring},
};

use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};
use crate::grants::{permission_set_from_arrays, store_ref};
use crate::{
    ChildState, command,
    handles::{CEILINGS, CHILDREN, DECISIONS, REVIEWS},
    java_string, java_string_array, open_journal, optional_profile, policy, runtime_ref,
    string_values,
};

fn review(id: jlong) -> Result<Arc<Request>, BindingError> {
    REVIEWS
        .get(id)
        .ok_or_else(|| runtime_error(RunError::ForeignGrant))
}

fn decision(id: jlong) -> Result<Arc<Grant>, BindingError> {
    DECISIONS
        .get(id)
        .ok_or_else(|| runtime_error(RunError::ForeignGrant))
}

impl From<RunError> for BindingError {
    fn from(error: RunError) -> Self {
        runtime_error(error)
    }
}

pub(super) fn runtime_error(error: RunError) -> BindingError {
    if let Some(report) = error.approval_diagnostic() {
        let kind = match error {
            RunError::SessionClosed | RunError::CloseTimeout => BindingErrorKind::Launch,
            RunError::MissingBase | RunError::InvalidTimeout | RunError::IncompatibleStreams => {
                BindingErrorKind::Configuration
            }
            RunError::CeilingExceeded { .. } => BindingErrorKind::Escalation,
            _ => BindingErrorKind::Permission,
        };
        return BindingError::with_report(kind, report);
    }
    match error {
        RunError::Policy(e) => super::runtime_input_binding_error(e.into()),
        RunError::Command(e) => {
            BindingError::with_report(BindingErrorKind::Configuration, e.diagnostic_report())
        }
        RunError::Config(e) => {
            BindingError::with_report(BindingErrorKind::Configuration, e.diagnostic_report())
        }
        RunError::Inputs(e) => super::runtime_input_binding_error(e),
        RunError::Helpers(e) => super::helpers::helper_error(e),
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
    mut raw: EnvUnowned<'_>,
    _: JClass<'_>,
    handle: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        REVIEWS.remove(handle);
        DECISIONS.remove(handle);
        CEILINGS.remove(handle);
        Ok(())
    });
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeAccessRequest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    command: JObject<'a>,
    paths: JObjectArray<'a, JString<'a>>,
    domains: JObjectArray<'a, JString<'a>>,
    offline: jboolean,
    limits: JLongArray<'a>,
    reason: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |env| {
        let args = if command.is_null() {
            None
        } else {
            Some(command::options(env, &command)?)
        };
        let rules = Rules {
            paths: policy::paths(string_values(env, paths, "paths")?)?,
            domains: policy::domains(string_values(env, domains, "domain rules")?)?,
            network_limits: policy::network_limits(env, limits)?,
            offline,
            reason: optional_profile(env, reason)?,
        };
        let request = runtime_ref(runtime)?
            .request(args, rules)
            .map_err(runtime_error)?;
        REVIEWS.insert(request)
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
extern "system" fn Java_ai_cageforge_NativeBridge_nativeLaunchExpiry<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        decision(id)?
            .launch_expiry()
            .map_err(runtime_error)?
            .map(i64::try_from)
            .transpose()
            .map(|value| value.unwrap_or(-1))
            .map_err(|_| runtime_error(RunError::InvalidTimeout))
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
                    .map(|s| super::review::native_text(s, "command argument"))
                    .collect::<Result<_, _>>()?
            }
            4 => vec![request.review_json().map_err(runtime_error)?],
            other => super::review::fields(&request, other)?,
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
        REVIEWS.insert(request)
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
            .with_expiry(
                u64::try_from(expires_at).map_err(|_| runtime_error(RunError::InvalidTimeout))?,
            )
            .map_err(runtime_error)?;
        REVIEWS.insert(req)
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
        DECISIONS.insert(grant)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeApply<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    grant: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        runtime_ref(runtime)?
            .apply(decision(grant)?.as_ref())
            .map_err(runtime_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCheckRequest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Permission, |_| {
        review(id)?.check().map_err(runtime_error)
    })
}

// Opening an optional journal can fail before the shared adapter owns the
// grant. Such an attempt still consumes the host's decision.
fn grant_journal(
    env: &mut Env<'_>,
    log: JString<'_>,
    request: &Request,
    grant: &Grant,
) -> Result<Option<cageforge::TraceJournal>, BindingError> {
    match open_journal(env, log) {
        Ok(journal) => Ok(journal),
        Err(error) => {
            request.discard_launch(grant).map_err(runtime_error)?;
            Err(error)
        }
    }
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
        let grant = decision(grant)?;
        let child = r
            .spawn(&grant, grant_journal(env, log, &r, &grant)?)
            .map_err(|e| launch_error(&r, e))?;
        CHILDREN.insert(ChildState::new(child))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeRun<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    grant: jlong,
    log: JString<'a>,
) -> jobject {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let r = review(id)?;
        let grant = decision(grant)?;
        let output = r
            .run(&grant, grant_journal(env, log, &r, &grant)?)
            .map_err(|e| launch_error(&r, e))?;
        command::java_output(env, output)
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
        let runtime = runtime_ref(runtime)?;
        let s = runtime.session().map_err(runtime_error)?;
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
        grant.map(|g| DECISIONS.insert(g)).unwrap_or(Ok(0))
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
