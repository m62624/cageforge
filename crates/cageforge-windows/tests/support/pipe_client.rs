// SPDX-License-Identifier: Apache-2.0

//! Identical pipe opens and authorization assertions for both Windows fixtures.
//!
//! Keep this client limited to kernel/token APIs so primitive qualification can
//! run without the general fixture's networking, COM and GUI dependencies.

#![cfg(target_os = "windows")]

use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::pipe_security;

pub(crate) const NAMED_PIPE_ALLOWED: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED";
pub(crate) const NAMED_PIPE_DENIED: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_DENIED";

#[derive(Debug)]
struct PipeOpenError {
    operation: &'static str,
    code: u32,
}

#[allow(unsafe_code)]
pub(crate) fn open_named_pipe(name: &OsString) -> Result<OwnedHandle, u32> {
    open_named_pipe_access(name, FILE_GENERIC_READ | FILE_GENERIC_WRITE).map_err(|error| error.code)
}

#[allow(unsafe_code)]
fn open_named_pipe_access(name: &OsString, access: u32) -> Result<OwnedHandle, PipeOpenError> {
    let wide = name
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    // The access check under test is CreateFileW. Waiting is only a retry for
    // a busy server, not a substitute for attempting the requested open.
    for attempt in 0..2 {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) });
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_PIPE_BUSY || attempt == 1 {
            return Err(PipeOpenError {
                operation: "CreateFileW",
                code,
            });
        }
        if unsafe { WaitNamedPipeW(wide.as_ptr(), 1_000) } == 0 {
            return Err(PipeOpenError {
                operation: "WaitNamedPipeW",
                code: unsafe { GetLastError() },
            });
        }
    }
    unreachable!("bounded pipe-open attempts always return")
}

fn pipe_client_token_description() -> String {
    let descriptor = std::env::var(pipe_security::DESCRIPTOR_ENV).ok();
    pipe_security::observe(descriptor.as_deref())
        .unwrap_or_else(|error| format!("client diagnostic failed: {error}"))
}

#[allow(unsafe_code)]
fn verify_server_pid(handle: &OwnedHandle) -> Result<(), String> {
    let Some(expected) = std::env::var_os("CAGEFORGE_IPC_EXPECTED_SERVER_PID") else {
        return Ok(());
    };
    let expected = expected
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or("invalid expected pipe server PID")?;
    let mut actual = 0;
    if unsafe { GetNamedPipeServerProcessId(handle.as_raw_handle() as _, &mut actual) } == 0 {
        return Err(format!("query pipe server PID: {}", unsafe {
            GetLastError()
        }));
    }
    if actual != expected {
        return Err(format!(
            "pipe server PID mismatch: expected {expected}, got {actual}"
        ));
    }
    // This is fixture identity evidence, not a production authentication API.
    Ok(())
}

pub(crate) fn named_pipe_access_probe(expect_denied: bool) -> Result<(), String> {
    if !expect_denied {
        pipe_security::require_host_integrity()?;
    }
    let name = environment(NAMED_PIPE_DENIED)?;
    for (label, access) in [
        ("read", FILE_GENERIC_READ),
        ("write", FILE_GENERIC_WRITE),
        ("read/write", FILE_GENERIC_READ | FILE_GENERIC_WRITE),
    ] {
        match open_named_pipe_access(&name, access) {
            Ok(handle) if !expect_denied => verify_server_pid(&handle)?,
            Err(error)
                if expect_denied
                    && error.operation == "CreateFileW"
                    && error.code == ERROR_ACCESS_DENIED => {}
            other => {
                return Err(format!(
                    "named pipe {name:?}, {label}, expected denied={expect_denied}: {other:?}; {}",
                    pipe_client_token_description()
                ));
            }
        }
    }
    if !expect_denied {
        println!("host IPC control: {}", pipe_security::observe(None)?);
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn app_container_ipc_probe() -> Result<(), String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenIsAppContainer};
    let log = environment("CAGEFORGE_IPC_QUALIFICATION_LOG")?;
    std::fs::write(&log, "app-container-ipc-entered")
        .map_err(|error| format!("write IPC entry marker: {error}"))?;
    let result = (|| {
        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(format!("open AppContainer token: {}", unsafe {
                GetLastError()
            }));
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
        use std::os::windows::io::AsRawHandle;
        let mut value = 0u32;
        let mut bytes = 0;
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle() as _,
                TokenIsAppContainer,
                (&mut value as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut bytes,
            )
        } == 0
            || value != 1
        {
            return Err("fixture did not run in an AppContainer".to_owned());
        }
        if let Some(allowed) = std::env::var_os(NAMED_PIPE_ALLOWED) {
            let handle =
                open_named_pipe(&allowed).map_err(|e| format!("approved pipe denied: {e}"))?;
            verify_server_pid(&handle)?;
        }
        named_pipe_access_probe(true)
    })();
    std::fs::write(
        log,
        match &result {
            Ok(()) => "app-container-ipc-ok".to_owned(),
            Err(e) => e.clone(),
        },
    )
    .map_err(|e| format!("write IPC qualification log: {e}"))?;
    result
}

fn environment(name: &str) -> Result<OsString, String> {
    std::env::var_os(name).ok_or_else(|| format!("missing required environment variable {name}"))
}
