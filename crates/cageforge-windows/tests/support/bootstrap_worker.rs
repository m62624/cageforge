// SPDX-License-Identifier: Apache-2.0

//! A controlled image owns initialization and drops its startup impersonation
//! token before the workload probes. This is not an arbitrary-executable loader.

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::io::Read;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_NO_TOKEN, GetHandleInformation, GetLastError, LocalFree,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsTokenRestricted, RevertToSelf, SecurityImpersonation,
    TOKEN_GROUPS, TOKEN_QUERY, TokenImpersonationLevel, TokenIsAppContainer, TokenRestrictedSids,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, GetCurrentProcess,
    GetCurrentThread, GetExitCodeProcess, OpenProcessToken, OpenThreadToken, PROCESS_INFORMATION,
    STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

use crate::bootstrap_protocol::{
    AC_ENV, AR_ENV, BootstrapReport, COMBINED_ENV, MAX_REPORT_BYTES, Phase, PipeCheck, REPORT_ENV,
    SID_ENV, Startup, VERSION,
};
use crate::{pipe_client, pipe_security};

struct DescendantProcess {
    process: OwnedHandle,
}

struct SidAllocation(*mut c_void);

#[allow(unsafe_code)]
impl Drop for DescendantProcess {
    fn drop(&mut self) {
        unsafe {
            TerminateProcess(self.process.as_raw_handle() as _, 125);
            WaitForSingleObject(self.process.as_raw_handle() as _, 5_000);
        }
    }
}

#[allow(unsafe_code)]
impl Drop for SidAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

pub(crate) fn run() -> Result<(), String> {
    run_with_startup(Startup::TemporaryToken)
}

pub(crate) fn run_direct() -> Result<(), String> {
    run_with_startup(Startup::PrimaryOnly)
}

pub(crate) fn run_with_descendant() -> Result<(), String> {
    run_with_startup(Startup::TemporaryTokenThenChild)
}

fn run_with_startup(startup: Startup) -> Result<(), String> {
    let path = std::env::var_os(REPORT_ENV).ok_or("missing bootstrap report path")?;
    let path = Path::new(&path);
    let mut report = BootstrapReport {
        version: VERSION,
        startup,
        process_id: std::process::id(),
        phase: Phase::Entered,
        before: None,
        after: None,
        bootstrap_pipe_closed: false,
        thread_token_absent: false,
        restricting_sid_matches: false,
        checks: Vec::new(),
        descendant: None,
        descendant_exit: None,
        failure: None,
    };
    persist(path, &report)?;
    let result = execute(path, &mut report);
    if let Err(error) = &result {
        report.phase = Phase::Failed;
        report.failure = Some(error.clone());
    }
    persist(path, &report)?;
    result
}

#[allow(unsafe_code)]
fn execute(path: &Path, report: &mut BootstrapReport) -> Result<(), String> {
    // Only this checked-in code executes before sealing. No job, script,
    // extension or channel payload is dispatched in the startup phase.
    if report.startup != Startup::PrimaryOnly {
        let mut raw = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } == 0 {
            return Err(native_error("open startup impersonation token"));
        }
        let startup = unsafe { OwnedHandle::from_raw_handle(raw as _) };
        let mut level = 0i32;
        let mut bytes = 0;
        if unsafe {
            GetTokenInformation(
                startup.as_raw_handle() as _,
                TokenImpersonationLevel,
                (&mut level as *mut i32).cast(),
                size_of::<i32>() as u32,
                &mut bytes,
            )
        } == 0
        {
            return Err(native_error("query startup impersonation level"));
        }
        if level != SecurityImpersonation
            || unsafe { IsTokenRestricted(startup.as_raw_handle() as _) } == 0
        {
            return Err(format!(
                "invalid startup token: impersonation_level={level}, expected restricted impersonation"
            ));
        }
        drop(startup);
        report.before = Some(format!(
            "{}; impersonation_level={level}",
            pipe_security::observe(None)?
        ));
        let ordinary = environment(pipe_client::NAMED_PIPE_DENIED)?;
        let startup_pipe = pipe_client::open_named_pipe(&ordinary)
            .map_err(|code| format!("startup control open: {code}"))?;
        let startup_handle = startup_pipe.as_raw_handle() as _;
        drop(startup_pipe);
        let mut flags = 0;
        if unsafe { GetHandleInformation(startup_handle, &mut flags) } != 0
            || unsafe { GetLastError() } != ERROR_INVALID_HANDLE
        {
            return Err("startup control pipe handle was not closed".to_owned());
        }
        report.bootstrap_pipe_closed = true;
        report.checks.push(PipeCheck::BootstrapAccessible);
        report.phase = Phase::Initialized;
        persist(path, report)?;

        if unsafe { RevertToSelf() } == 0 {
            let error = native_error("RevertToSelf");
            report.phase = Phase::Failed;
            report.failure = Some(error);
            let _ = persist(path, report);
            // Failed sealing must never continue to the workload.
            unsafe { TerminateProcess(GetCurrentProcess(), 125) };
            std::process::abort();
        }
    } else {
        report.before = Some(pipe_security::observe(None)?);
    }
    let mut raw = ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
        drop(unsafe { OwnedHandle::from_raw_handle(raw as _) });
        return Err("startup impersonation token survived sealing".to_owned());
    }
    if unsafe { GetLastError() } != ERROR_NO_TOKEN {
        return Err(native_error("verify no thread token"));
    }
    report.thread_token_absent = true;
    verify_primary_token()?;
    report.restricting_sid_matches = true;
    report.after = Some(pipe_security::observe(None)?);
    report.phase = Phase::Sealed;
    persist(path, report)?;

    for (role, variable, denied) in [
        (
            PipeCheck::ApprovedAccessible,
            pipe_client::NAMED_PIPE_ALLOWED,
            false,
        ),
        (
            PipeCheck::OrdinaryDenied,
            pipe_client::NAMED_PIPE_DENIED,
            true,
        ),
        (PipeCheck::AllApplicationsDenied, AC_ENV, true),
        (PipeCheck::RestrictedApplicationsDenied, AR_ENV, true),
        (PipeCheck::CombinedDenied, COMBINED_ENV, true),
    ] {
        pipe_client::check_pipe_access(&environment(variable)?, denied)
            .map_err(|error| format!("{role:?}: {error}"))?;
        report.checks.push(role);
        persist(path, report)?;
    }
    if report.startup == Startup::TemporaryTokenThenChild {
        run_descendant(path, report)?;
        report.checks.push(PipeCheck::DescendantComplete);
    }
    report.phase = Phase::Complete;
    Ok(())
}

/// Test the exact worker -> sealed primary -> ordinary CreateProcessW path.
/// No token is assigned to the child and no handle is inherited. The child
/// executes only the direct pipe workload, without calling RevertToSelf.
#[allow(unsafe_code)]
fn run_descendant(path: &Path, report: &mut BootstrapReport) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| format!("child image: {e}"))?;
    let child_report_path = path.with_extension("descendant.json");
    let mut environment = std::env::vars_os().collect::<std::collections::BTreeMap<_, _>>();
    environment.insert(
        "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE".into(),
        "direct-restricted-worker".into(),
    );
    environment.insert(
        REPORT_ENV.into(),
        child_report_path.clone().into_os_string(),
    );
    let mut block = Vec::new();
    for (key, value) in environment {
        let mut entry = key;
        entry.push("=");
        entry.push(value);
        block.extend(entry.encode_wide().chain([0]));
    }
    block.push(0);
    let image = executable
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let mut command = format!("\"{}\"", executable.display())
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let directory = path
        .parent()
        .ok_or("missing descendant directory")?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    if unsafe {
        CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT,
            block.as_ptr().cast(),
            directory.as_ptr(),
            &startup,
            &mut info,
        )
    } == 0
    {
        return Err(native_error("sealed worker CreateProcessW"));
    }
    if info.hProcess.is_null() || info.hThread.is_null() || info.dwProcessId == 0 {
        if !info.hProcess.is_null() {
            let owner = DescendantProcess {
                process: unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) },
            };
            drop(owner);
        }
        if !info.hThread.is_null() {
            drop(unsafe { OwnedHandle::from_raw_handle(info.hThread as _) });
        }
        return Err("invalid descendant process metadata".to_owned());
    }
    let child = DescendantProcess {
        process: unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) },
    };
    drop(unsafe { OwnedHandle::from_raw_handle(info.hThread as _) });
    if unsafe { WaitForSingleObject(child.process.as_raw_handle() as _, 10_000) } != WAIT_OBJECT_0 {
        return Err("sealed worker descendant timeout".to_owned());
    }
    let mut exit = 0;
    if unsafe { GetExitCodeProcess(child.process.as_raw_handle() as _, &mut exit) } == 0 {
        return Err(native_error("read descendant exit"));
    }
    report.descendant_exit = Some(exit);
    let file = std::fs::File::open(&child_report_path)
        .map_err(|e| format!("descendant exit={exit:#010x}; report unavailable: {e}"))?;
    let mut bytes = Vec::new();
    file.take((MAX_REPORT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read descendant report: {e}"))?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("oversized descendant report".to_owned());
    }
    let descendant: BootstrapReport =
        serde_json::from_slice(&bytes).map_err(|e| format!("decode descendant report: {e}"))?;
    if descendant.process_id != info.dwProcessId {
        return Err("descendant report PID mismatch".to_owned());
    }
    report.descendant = Some(Box::new(descendant));
    if exit != 0 {
        return Err(format!("descendant exit={exit:#010x}"));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn verify_primary_token() -> Result<(), String> {
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(native_error("open sealed primary token"));
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw as _) };
    let token = token.as_raw_handle() as _;
    if unsafe { IsTokenRestricted(token) } == 0 {
        return Err("sealed primary token has no restricting SIDs".to_owned());
    }
    let mut app = 0u32;
    let mut bytes = 0;
    if unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut app as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut bytes,
        )
    } == 0
    {
        return Err(native_error("query AppContainer state"));
    }
    if app != 0 {
        return Err("bootstrap experiment unexpectedly uses AppContainer".to_owned());
    }
    unsafe { GetTokenInformation(token, TokenRestrictedSids, ptr::null_mut(), 0, &mut bytes) };
    if (bytes as usize) < size_of::<TOKEN_GROUPS>() {
        return Err("restricting SID information is too short".to_owned());
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenRestrictedSids,
            storage.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(native_error("query restricting SIDs"));
    }
    let groups = unsafe { &*storage.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount != 1
        || (bytes as usize) < offset_of!(TOKEN_GROUPS, Groups) + size_of_val(&groups.Groups)
    {
        return Err("expected exactly one launch-specific restricting SID".to_owned());
    }
    let expected = environment(SID_ENV)?
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let mut sid = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(expected.as_ptr(), &mut sid) } == 0 {
        return Err(native_error("decode expected restricting SID"));
    }
    let owner = SidAllocation(sid);
    let matches = unsafe { EqualSid(groups.Groups[0].Sid, owner.0) } != 0;
    if !matches {
        return Err("sealed token does not contain the expected restricting SID".to_owned());
    }
    Ok(())
}

fn persist(path: &Path, report: &BootstrapReport) -> Result<(), String> {
    let bytes = serde_json::to_vec(report).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("bootstrap report exceeds its bound".to_owned());
    }
    std::fs::write(path, bytes).map_err(|error| format!("write bootstrap report: {error}"))
}

fn environment(name: &str) -> Result<std::ffi::OsString, String> {
    std::env::var_os(name).ok_or_else(|| format!("missing {name}"))
}

#[allow(unsafe_code)]
fn native_error(operation: &str) -> String {
    format!("{operation}: Windows error {}", unsafe { GetLastError() })
}
