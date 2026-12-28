// SPDX-License-Identifier: Apache-2.0

//! JNI process control, warnings and detached stream access.

use cageforge::{BackendDiagnostic, ProcessAccessError};
use jni::EnvUnowned;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jbyteArray, jint, jlong, jobject, jobjectArray};

use super::{
    ChildState,
    command::{java_status, warning_fields},
    handles::CHILDREN,
    java_string_array,
};
use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};

#[derive(Clone, Copy)]
enum StreamKind {
    Stdin,
    Stdout,
    Stderr,
}

fn child_ref(handle: jlong) -> Result<std::sync::Arc<ChildState>, ProcessAccessError> {
    CHILDREN
        .get(handle)
        .ok_or(ProcessAccessError::ProcessClosed)
}

fn process_adapter_error(error: ProcessAccessError) -> BindingError {
    BindingError::with_report(BindingErrorKind::Process, error.diagnostic_report())
}

fn stream_adapter_error(error: ProcessAccessError) -> BindingError {
    BindingError::with_report(BindingErrorKind::Stream, error.diagnostic_report())
}

/// Reports a closed JVM process without accessing a native handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeClosedProcessError<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Internal, |_env| {
        Err::<(), _>(BindingError::with_report(
            BindingErrorKind::Internal,
            ProcessAccessError::ProcessClosed.diagnostic_report(),
        ))
    });
}

/// Returns the ordered code and message pairs for the launch.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWarnings<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        java_string_array(env, warning_fields(child.warnings()))
    })
}

/// Returns the native child identifier.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeId<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jint {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |_env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        Ok(child.id() as jint)
    })
}

fn stream_is_piped(process: jlong, stream: StreamKind) -> Result<bool, ProcessAccessError> {
    let child = child_ref(process)?;
    match stream {
        StreamKind::Stdin => child.streams().has_stdin(),
        StreamKind::Stdout => child.streams().has_stdout(),
        StreamKind::Stderr => child.streams().has_stderr(),
    }
}

/// Returns whether stdin is connected to a JVM-writable pipe.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeHasStdin<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jni::sys::jboolean {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |_env| {
        stream_is_piped(process, StreamKind::Stdin).map_err(stream_adapter_error)
    })
}

/// Returns whether stdout is connected to a JVM-readable pipe.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeHasStdout<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jni::sys::jboolean {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |_env| {
        stream_is_piped(process, StreamKind::Stdout).map_err(stream_adapter_error)
    })
}

/// Returns whether stderr is connected to a JVM-readable pipe.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeHasStderr<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jni::sys::jboolean {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |_env| {
        stream_is_piped(process, StreamKind::Stderr).map_err(stream_adapter_error)
    })
}

fn process_failure(error: cageforge::SandboxExecutionError) -> BindingError {
    BindingError::with_report(
        BindingErrorKind::Process,
        cageforge::native_diagnostic_report(&error),
    )
}

/// Checks process completion without waiting.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeTryWait<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jobject {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        match child.try_wait().map_err(process_failure)? {
            Some(status) => java_status(env, status, child.warnings()),
            None => Ok(std::ptr::null_mut()),
        }
    })
}

/// Waits for process completion.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWait<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) -> jobject {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        java_status(
            env,
            child.wait().map_err(process_failure)?,
            child.warnings(),
        )
    })
}

/// A wait deadline never imposes an execution deadline on the process.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWaitTimeout<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
    millis: jlong,
) -> jobject {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        let millis = u64::try_from(millis)
            .map_err(|_| super::access::runtime_error(cageforge::RunError::InvalidTimeout))?;
        match child
            .wait_timeout(std::time::Duration::from_millis(millis))
            .map_err(process_failure)?
        {
            Some(status) => java_status(env, status, child.warnings()),
            None => Ok(std::ptr::null_mut()),
        }
    })
}

/// Terminates the complete sandbox process boundary.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeKill<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |_env| {
        let child = child_ref(process).map_err(process_adapter_error)?;
        child.kill().map_err(process_failure)
    });
}

fn read_stream(
    child: &ChildState,
    stdout: bool,
    size: jint,
) -> Result<Vec<u8>, ProcessAccessError> {
    if size <= 0 || size > 16 * 1024 * 1024 {
        return Err(ProcessAccessError::InvalidReadSize);
    }
    let mut bytes = vec![0; size as usize];
    let read = if stdout {
        child.streams().read_stdout(&mut bytes)?
    } else {
        child.streams().read_stderr(&mut bytes)?
    };
    bytes.truncate(read);
    Ok(bytes)
}

/// Reads up to `size` bytes from stdout.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeReadStdout<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
    size: jint,
) -> jbyteArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |env| {
        let child = child_ref(process).map_err(stream_adapter_error)?;
        read_stream(&child, true, size)
            .map_err(stream_adapter_error)
            .and_then(|bytes| {
                env.byte_array_from_slice(&bytes)
                    .map(|array| array.into_raw())
                    .map_err(Into::into)
            })
    })
}

/// Reads up to `size` bytes from stderr.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeReadStderr<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
    size: jint,
) -> jbyteArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |env| {
        let child = child_ref(process).map_err(stream_adapter_error)?;
        read_stream(&child, false, size)
            .map_err(stream_adapter_error)
            .and_then(|bytes| {
                env.byte_array_from_slice(&bytes)
                    .map(|array| array.into_raw())
                    .map_err(Into::into)
            })
    })
}

/// Writes bytes to stdin.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWriteStdin<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
    data: JByteArray<'caller>,
) -> jint {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |env| {
        let bytes = env.convert_byte_array(data)?;
        let child = child_ref(process).map_err(stream_adapter_error)?;
        child
            .streams()
            .write_all_stdin(&bytes)
            .map_err(stream_adapter_error)?;
        Ok(bytes.len() as jint)
    })
}

/// Closes the JVM-owned stdin pipe so the child observes EOF.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCloseStdin<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Stream, |_env| {
        child_ref(process)
            .map_err(stream_adapter_error)?
            .streams()
            .close_stdin();
        Ok(())
    });
}

/// Closes a process handle and drops its native child.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeCloseProcess<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    process: jlong,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::Process, |_env| {
        CHILDREN.remove(process);
        Ok(())
    });
}
