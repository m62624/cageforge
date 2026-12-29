// SPDX-License-Identifier: Apache-2.0

//! Convert a snapshot of one command. The Rust plan resolves the template,
//! composes limits and decides whether each operation can use its streams.

use std::time::Duration;

use cageforge::{
    ChildCompletion, EnvironmentBase, EnvironmentFilterAction, LaunchPlan, LaunchWarning, RunError,
    StdioMode, TimeoutPolicy, binding::CommandOptions,
};
use jni::{
    Env, EnvUnowned,
    objects::{JClass, JObject, JObjectArray, JString, JValue},
    sys::{jlong, jobject},
};

use super::{
    ChildState, RuntimeState,
    access::runtime_error,
    error::{BindingError, BindingErrorKind, ffi_call_kind},
    handles::CHILDREN,
    java_string, java_strings, open_journal, runtime_ref, string_values,
};

pub(super) fn options<'a>(
    env: &mut Env<'a>,
    command: &JObject<'a>,
) -> Result<CommandOptions, BindingError> {
    macro_rules! field {
        ($name:literal) => {{
            let object = env
                .get_field(
                    command,
                    jni::jni_str!($name),
                    jni::jni_sig!("Ljava/lang/String;"),
                )?
                .l()?;
            if object.is_null() {
                None
            } else {
                let value = JString::cast_local(env, object)?;
                Some(java_string(env, value, $name)?)
            }
        }};
    }
    macro_rules! array {
        ($name:literal) => {{
            let object = env
                .get_field(
                    command,
                    jni::jni_str!($name),
                    jni::jni_sig!("[Ljava/lang/String;"),
                )?
                .l()?;
            JObjectArray::<JString>::cast_local(env, object)?
        }};
    }
    let argv = array!("argv");
    let argv = string_values(env, argv, "argv")?;
    let names = array!("names");
    let values = array!("values");
    let environment = environment_edits(env, names, values)?;
    let millis = env
        .get_field(command, jni::jni_str!("timeoutMillis"), jni::jni_sig!("J"))?
        .j()?;
    let timeout = match (field!("timeoutMode").as_deref(), millis) {
        (None, 0) => None,
        (Some("backend-default"), 0) => Some(TimeoutPolicy::BackendDefault),
        (Some("disabled"), 0) => Some(TimeoutPolicy::Disabled),
        (Some("limit"), 1..) => Some(TimeoutPolicy::Limit(Duration::from_millis(millis as u64))),
        _ => return Err(runtime_error(RunError::InvalidTimeout)),
    };
    let invalid = || {
        BindingError::new(
            BindingErrorKind::Configuration,
            "Invalid command environment",
        )
    };
    let base = match field!("base").as_deref() {
        None => None,
        Some("ALL") => Some(EnvironmentBase::All),
        Some("CORE") => Some(EnvironmentBase::Core),
        Some("NONE") => Some(EnvironmentBase::None),
        _ => return Err(invalid()),
    };
    let filters = array!("filters");
    let filters = environment_filters(env, filters)?;
    if (base.is_none() && !filters.is_empty()) || (base.is_some() && argv.is_empty()) {
        return Err(invalid());
    }
    Ok(CommandOptions {
        argv,
        base,
        filters,
        cwd: field!("cwd").map(Into::into),
        env: environment,
        stdin: stdio(field!("stdin"))?,
        stdout: stdio(field!("stdout"))?,
        stderr: stdio(field!("stderr"))?,
        timeout,
        ..Default::default()
    })
}

fn environment_edits<'a>(
    env: &mut Env<'a>,
    names: JObjectArray<'a, JString<'a>>,
    values: JObjectArray<'a, JString<'a>>,
) -> Result<Vec<(String, Option<String>)>, BindingError> {
    let names = string_values(env, names, "environment names")?;
    if names.len() != values.len(env)? {
        return Err(BindingError::new(
            BindingErrorKind::Configuration,
            "Inconsistent command environment",
        ));
    }
    let mut environment = Vec::with_capacity(names.len());
    for (index, name) in names.into_iter().enumerate() {
        let value = values.get_element(env, index)?;
        let value = if value.is_null() {
            None
        } else {
            Some(java_string(env, value, "environment value")?)
        };
        environment.push((name, value));
    }
    Ok(environment)
}

fn environment_filters<'a>(
    env: &mut Env<'a>,
    filters: JObjectArray<'a, JString<'a>>,
) -> Result<Vec<(String, EnvironmentFilterAction)>, BindingError> {
    let raw = string_values(env, filters, "environment filters")?;
    let (entries, remaining) = raw.as_chunks::<2>();
    if !remaining.is_empty() {
        return Err(BindingError::new(
            BindingErrorKind::Configuration,
            "Invalid environment filter",
        ));
    }
    let mut filters = Vec::with_capacity(entries.len());
    for [pattern, action] in entries {
        let action = match action.as_str() {
            "INCLUDE" => EnvironmentFilterAction::Include,
            "EXCLUDE" => EnvironmentFilterAction::Exclude,
            _ => {
                return Err(BindingError::new(
                    BindingErrorKind::Configuration,
                    "Invalid environment filter",
                ));
            }
        };
        filters.push((pattern.clone(), action));
    }
    Ok(filters)
}

// Use the Rust name identities for both inspection and execution, including
// repeated assignments and removals with different spelling.
#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeEnvironmentOverrides<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    names: JObjectArray<'a, JString<'a>>,
    values: JObjectArray<'a, JString<'a>>,
) -> jni::sys::jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let mut spec = cageforge::EnvironmentSpec::empty();
        for (key, value) in environment_edits(env, names, values)? {
            spec = match value {
                Some(value) => spec.with_var(key, value),
                None => spec.without_var(key),
            }
            .map_err(|e| runtime_error(e.into()))?;
        }
        super::java_string_array(env, super::review::overrides(&spec)?)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeEnvironmentFilters<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    filters: JObjectArray<'a, JString<'a>>,
) -> jni::sys::jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Configuration, |env| {
        let mut spec = cageforge::EnvironmentSpec::empty();
        for (pattern, action) in environment_filters(env, filters)? {
            spec = spec
                .with_filter(pattern, action)
                .map_err(|e| runtime_error(e.into()))?;
        }
        super::java_string_array(env, super::review::filters(&spec))
    })
}

fn stdio(mode: Option<String>) -> Result<Option<StdioMode>, BindingError> {
    match mode.as_deref() {
        None => Ok(None),
        Some("INHERIT") => Ok(Some(StdioMode::Inherit)),
        Some("NULL") => Ok(Some(StdioMode::Null)),
        Some("PIPE") => Ok(Some(StdioMode::Pipe)),
        _ => Err(runtime_error(RunError::IncompatibleStreams)),
    }
}

fn execute<'a, T>(
    env: &mut Env<'a>,
    runtime: jlong,
    command: JObject<'a>,
    log: JString<'a>,
    operation: impl FnOnce(
        &RuntimeState,
        LaunchPlan,
        Option<cageforge::TraceJournal>,
    ) -> Result<T, RunError>,
) -> Result<T, BindingError> {
    let runtime = runtime_ref(runtime)?;
    let plan = runtime
        .plan(options(env, &command)?)
        .map_err(runtime_error)?;
    let command = plan.command().clone();
    let journal = open_journal(env, log)?;
    operation(&runtime, plan, journal).map_err(|error| match error {
        RunError::Execution(e) => {
            BindingError::runtime(BindingErrorKind::Launch, &runtime.source, &command, &e)
        }
        other => runtime_error(other),
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCheckCommand<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    command: JObject<'a>,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let runtime = runtime_ref(runtime)?;
        let plan = runtime
            .plan(options(env, &command)?)
            .map_err(runtime_error)?;
        runtime.check(&plan).map_err(runtime_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeLaunch<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    command: JObject<'a>,
    log: JString<'a>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let child = execute(env, runtime, command, log, RuntimeState::launch)?;
        CHILDREN.insert(ChildState::new(child))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeOutput<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    command: JObject<'a>,
    log: JString<'a>,
) -> jobject {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let output = execute(env, runtime, command, log, RuntimeState::output)?;
        java_output(env, output)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeStatus<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    runtime: jlong,
    command: JObject<'a>,
    log: JString<'a>,
) -> jobject {
    ffi_call_kind(&mut raw, BindingErrorKind::Launch, |env| {
        let (status, warnings) = execute(env, runtime, command, log, RuntimeState::status)?;
        java_status(env, status, &warnings)
    })
}

pub(super) fn warning_fields(warnings: &[LaunchWarning]) -> impl Iterator<Item = String> {
    warnings
        .iter()
        .flat_map(|warning| [warning.code.to_owned(), warning.message.to_owned()])
}

fn java_integer<'a>(env: &mut Env<'a>, code: Option<i32>) -> Result<JObject<'a>, BindingError> {
    Ok(match code {
        Some(code) => env.new_object(
            jni::jni_str!("java/lang/Integer"),
            jni::jni_sig!("(I)V"),
            &[JValue::Int(code)],
        )?,
        None => JObject::null(),
    })
}

fn completion<'a>(
    env: &mut Env<'a>,
    status: ChildCompletion,
    warnings: &[LaunchWarning],
) -> Result<JObject<'a>, BindingError> {
    let code = java_integer(env, status.code())?;
    let signal = java_integer(env, status.signal())?;
    let warnings = java_strings(env, warning_fields(warnings))?;
    Ok(env.new_object(
        jni::jni_str!("ai/cageforge/ProcessResult"),
        jni::jni_sig!("(Ljava/lang/Integer;Ljava/lang/Integer;Z[Ljava/lang/String;)V"),
        &[
            JValue::Object(&code),
            JValue::Object(&signal),
            JValue::Bool(matches!(status, ChildCompletion::Terminated)),
            JValue::Object(&warnings),
        ],
    )?)
}

pub(super) fn java_status(
    env: &mut Env<'_>,
    status: ChildCompletion,
    warnings: &[LaunchWarning],
) -> Result<jobject, BindingError> {
    Ok(completion(env, status, warnings)?.into_raw())
}

pub(super) fn java_output(
    env: &mut Env<'_>,
    output: cageforge::Output,
) -> Result<jobject, BindingError> {
    let status = completion(env, output.status, &output.warnings)?;
    let stdout = env.byte_array_from_slice(&output.stdout)?;
    let stderr = env.byte_array_from_slice(&output.stderr)?;
    Ok(env
        .new_object(
            jni::jni_str!("ai/cageforge/Output"),
            jni::jni_sig!("(Lai/cageforge/ProcessResult;[B[BZZ)V"),
            &[
                JValue::Object(&status),
                JValue::Object(&stdout),
                JValue::Object(&stderr),
                JValue::Bool(output.stdout_truncated),
                JValue::Bool(output.stderr_truncated),
            ],
        )?
        .into_raw())
}
