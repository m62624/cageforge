// SPDX-License-Identifier: Apache-2.0

//! Read-only Security log subscriptions for one held workload process and its lifetime.

mod cursor;
mod file;
mod live;
mod network;

pub(crate) use cursor::AuditStart;
pub(super) use live::LiveAudit;

use cageforge_backend_api::{
    DiagnosticTraceRecorder, WindowsFileAuditResult, WindowsNetworkAuditResult,
};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::time::Instant;
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_DATA, FILETIME, GetLastError, SYSTEMTIME},
    System::{
        EventLog::{EVT_HANDLE, EvtClose},
        Threading::{GetProcessId, GetProcessTimes},
        Time::FileTimeToSystemTime,
    },
};

const SCAN_LIMIT: u8 = 32;
const DELIVERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
const FAILURE_KEYWORD: u64 = 0x10_0000_0000_0000;

struct Window {
    start: AuditStart,
    system: String,
}

struct EventHandle(EVT_HANDLE);

#[allow(unsafe_code)]
impl Drop for EventHandle {
    fn drop(&mut self) {
        // Only owned, non-null handles returned by wevtapi are wrapped here.
        unsafe { EvtClose(self.0) };
    }
}

pub(super) fn collect(
    process: BorrowedHandle<'_>,
    start: &AuditStart,
    recorder: &mut DiagnosticTraceRecorder,
) {
    let deadline = Instant::now() + DELIVERY_BUDGET;
    let (pid, window) = match identity(process, true, start) {
        Ok(identity) => identity,
        Err(code) => {
            recorder.record_windows_file_audit(WindowsFileAuditResult {
                win32_error: Some(code),
                ..Default::default()
            });
            recorder.record_windows_network_audit(WindowsNetworkAuditResult {
                win32_error: Some(code),
                ..Default::default()
            });
            return;
        }
    };
    let subscription = network::Subscription::open(pid, &window);
    recorder.record_windows_file_audit(file::lookup(process, pid, &window));
    let mut status = WindowsNetworkAuditResult::default();
    if let Err(code) =
        subscription.and_then(|mut stream| stream.collect(deadline, recorder, &mut status))
    {
        status.win32_error = Some(code);
    }
    recorder.record_windows_network_audit(status);
}

#[allow(unsafe_code)]
fn identity(
    process: BorrowedHandle<'_>,
    completed: bool,
    start: &AuditStart,
) -> Result<(u32, Window), u32> {
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 {
        return Err(unsafe { GetLastError() });
    }
    let (created, exited) = lifetime(process)?;
    if completed && exited.is_none() {
        return Err(ERROR_INVALID_DATA);
    }
    let upper = exited
        .map(|v| format!(" and @SystemTime<='{v}'"))
        .unwrap_or_default();
    let system = format!(
        "Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[@SystemTime>='{created}'{upper}]"
    );
    Ok((
        pid,
        Window {
            start: start.clone(),
            system,
        },
    ))
}

#[allow(unsafe_code)]
fn lifetime(process: BorrowedHandle<'_>) -> Result<(String, Option<String>), u32> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(unsafe { GetLastError() });
    }
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    if ticks(created) == 0 || (ticks(exited) != 0 && ticks(exited) < ticks(created)) {
        return Err(ERROR_INVALID_DATA);
    }
    let timestamp = |time: FILETIME| {
        let mut utc = SYSTEMTIME::default();
        if unsafe { FileTimeToSystemTime(&time, &mut utc) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
            utc.wYear,
            utc.wMonth,
            utc.wDay,
            utc.wHour,
            utc.wMinute,
            utc.wSecond,
            ticks(time) % 10_000_000
        ))
    };
    Ok((
        timestamp(created)?,
        (ticks(exited) != 0)
            .then(|| timestamp(exited))
            .transpose()?,
    ))
}
