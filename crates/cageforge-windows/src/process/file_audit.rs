// SPDX-License-Identifier: Apache-2.0

//! Read-only lookup for the verified workload process. Query predicates are
//! built from the held process handle and its token, never from command input.
//! Only matching event handles are counted. No event payload is rendered.

use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use cageforge_backend_api::WindowsFileAuditResult;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, FILETIME, GetLastError, SYSTEMTIME,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtSubscribe, EvtSubscribeStartAtOldestRecord,
    EvtSubscribeStrict,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetProcessId, GetProcessTimes, OpenProcessToken, ResetEvent,
    WaitForMultipleObjects,
};
use windows_sys::Win32::System::Time::FileTimeToSystemTime;

const SCAN_LIMIT: u8 = 32;
const DELIVERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
const FAILURE_KEYWORD: u64 = 0x10_0000_0000_0000;

struct EventHandle(EVT_HANDLE);

#[allow(unsafe_code)]
impl Drop for EventHandle {
    fn drop(&mut self) {
        // Only owned, non-null handles returned by wevtapi are wrapped here.
        unsafe { EvtClose(self.0) };
    }
}

pub(super) fn lookup(process: BorrowedHandle<'_>) -> WindowsFileAuditResult {
    let mut result = WindowsFileAuditResult {
        denied_requests: 0,
        read_accesses: 0,
        additional_records: false,
        delivery_timed_out: false,
        win32_error: None,
    };
    if let Err(code) = scan(process, &mut result) {
        result.win32_error = Some(code);
    }
    result
}

#[allow(unsafe_code)]
fn scan(process: BorrowedHandle<'_>, result: &mut WindowsFileAuditResult) -> Result<(), u32> {
    let start = std::time::Instant::now();
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 {
        return Err(unsafe { GetLastError() });
    }
    let logon = authentication_id(process)?;
    let (created, exited) = lifetime(process)?;
    let for_process = format!(
        "Data[@Name='ProcessId']='{pid:#x}' and Data[@Name='SubjectLogonId']='{logon:#x}' and Data[@Name='ObjectType']='File'"
    );
    let system = format!(
        "Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[@SystemTime>='{created}' and @SystemTime<='{exited}']"
    );
    let denied = format!(
        "*[System[{system} and EventID=4656 and band(Keywords,{FAILURE_KEYWORD})]] and *[EventData[{for_process}]]"
    );
    // FILE_READ_DATA and FILE_LIST_DIRECTORY share bit 0.
    let reads = format!(
        "*[System[{system} and EventID=4663]] and *[EventData[{for_process} and band(Data[@Name='AccessMask'],1)]]"
    );
    let denied_signal = notification()?;
    let read_signal = notification()?;
    let denied = subscribe(&denied, &denied_signal)?;
    let reads = subscribe(&reads, &read_signal)?;
    let signals = [denied_signal.as_raw_handle(), read_signal.as_raw_handle()];
    loop {
        let observed = result.read_accesses != 0 || result.denied_requests != 0;
        let remaining = DELIVERY_BUDGET.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            result.delivery_timed_out = !observed;
            return Ok(());
        }
        // After the first batch, also collect the other stream if already ready.
        let wait_ms = if observed {
            0
        } else {
            remaining.as_millis().max(1) as u32
        };
        let ready = unsafe { WaitForMultipleObjects(2, signals.as_ptr(), 0, wait_ms) };
        if ready == WAIT_TIMEOUT {
            result.delivery_timed_out = !observed;
            return Ok(());
        }
        if ready == windows_sys::Win32::Foundation::WAIT_FAILED {
            return Err(unsafe { GetLastError() });
        }
        let index = ready.wrapping_sub(WAIT_OBJECT_0) as usize;
        let (stream, count, limit) = match index {
            0 => (
                &denied,
                &mut result.denied_requests,
                SCAN_LIMIT - result.read_accesses,
            ),
            1 => (
                &reads,
                &mut result.read_accesses,
                SCAN_LIMIT - result.denied_requests,
            ),
            _ => return Err(ERROR_INVALID_DATA),
        };
        // A notification belongs to exactly one subscription. Reset it before
        // draining so another arrival during the drain remains signaled.
        if unsafe { ResetEvent(signals[index]) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        result.additional_records = drain(stream, limit, count, start)?;
        if result.additional_records {
            return Ok(());
        }
    }
}

#[allow(unsafe_code)]
fn notification() -> Result<OwnedHandle, u32> {
    // Drain the initial result set before waiting for new notifications.
    let signal = unsafe { CreateEventW(std::ptr::null(), 1, 1, std::ptr::null()) };
    if signal.is_null() {
        return Err(unsafe { GetLastError() });
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(signal) })
}

#[allow(unsafe_code)]
fn subscribe(filter: &str, signal: &OwnedHandle) -> Result<EventHandle, u32> {
    let wide: Vec<_> = filter.encode_utf16().chain([0]).collect();
    let raw = unsafe {
        EvtSubscribe(
            0,
            signal.as_raw_handle(),
            windows_sys::core::w!("Security"),
            wide.as_ptr(),
            0,
            std::ptr::null(),
            None,
            EvtSubscribeStartAtOldestRecord | EvtSubscribeStrict,
        )
    };
    if raw == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(EventHandle(raw))
    }
}

#[allow(unsafe_code)]
fn drain(
    subscription: &EventHandle,
    limit: u8,
    count: &mut u8,
    start: std::time::Instant,
) -> Result<bool, u32> {
    loop {
        let mut raw = 0;
        let mut returned = 0;
        let remaining = DELIVERY_BUDGET.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(ERROR_TIMEOUT);
        }
        if unsafe {
            EvtNext(
                subscription.0,
                1,
                &mut raw,
                remaining.as_millis().max(1) as u32,
                0,
                &mut returned,
            )
        } == 0
        {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NO_MORE_ITEMS {
                Ok(false)
            } else {
                Err(code)
            };
        }
        if raw == 0 {
            return Err(ERROR_INVALID_DATA);
        }
        let _event = EventHandle(raw);
        if returned != 1 {
            return Err(ERROR_INVALID_DATA);
        }
        if *count == limit {
            return Ok(true);
        }
        *count += 1;
    }
}

#[allow(unsafe_code)]
fn authentication_id(process: BorrowedHandle<'_>) -> Result<u64, u32> {
    let mut raw = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut stats = TOKEN_STATISTICS::default();
    let size = std::mem::size_of::<TOKEN_STATISTICS>() as u32;
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            (&raw mut stats).cast(),
            size,
            &mut returned,
        )
    } == 0
    {
        return Err(unsafe { GetLastError() });
    }
    if returned != size {
        return Err(ERROR_INVALID_DATA);
    }
    Ok((u64::from(stats.AuthenticationId.HighPart as u32) << 32)
        | u64::from(stats.AuthenticationId.LowPart))
}

#[allow(unsafe_code)]
fn lifetime(process: BorrowedHandle<'_>) -> Result<(String, String), u32> {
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
    if ticks(created) == 0 || ticks(exited) < ticks(created) {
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
    Ok((timestamp(created)?, timestamp(exited)?))
}
