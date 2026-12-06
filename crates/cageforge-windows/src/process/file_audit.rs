// SPDX-License-Identifier: Apache-2.0

//! Read-only lookup for the verified workload process. Query predicates are
//! built from the held process handle and its token, never from command input.
//! Only matching event handles are counted. No event payload is rendered.

use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use cageforge_backend_api::WindowsFileAuditResult;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, FILETIME, GetLastError, SYSTEMTIME,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
};
use windows_sys::Win32::System::Threading::{GetProcessId, GetProcessTimes, OpenProcessToken};
use windows_sys::Win32::System::Time::FileTimeToSystemTime;

const SCAN_LIMIT: u8 = 32;
const LOOKUP_TIMEOUT_MS: u128 = 1_000;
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
        additional_records: false,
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
    let filter = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4656 and band(Keywords,{FAILURE_KEYWORD}) and TimeCreated[@SystemTime>='{created}' and @SystemTime<='{exited}']]] and *[EventData[Data[@Name='ProcessId']='{pid:#x}' and Data[@Name='SubjectLogonId']='{logon:#x}' and Data[@Name='ObjectType']='File']]"
    );
    let wide: Vec<_> = filter.encode_utf16().chain([0]).collect();
    let raw = unsafe {
        EvtQuery(
            0,
            windows_sys::core::w!("Security"),
            wide.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if raw == 0 {
        return Err(unsafe { GetLastError() });
    }
    let query = EventHandle(raw);
    loop {
        // A busy audit service must not keep a completed command waiting for
        // additional events. Report a partial scan if the budget runs out.
        let remaining = LOOKUP_TIMEOUT_MS.saturating_sub(start.elapsed().as_millis());
        if remaining == 0 {
            return Err(windows_sys::Win32::Foundation::ERROR_TIMEOUT);
        }
        let mut raw = 0;
        let mut returned = 0;
        if unsafe { EvtNext(query.0, 1, &mut raw, remaining as u32, 0, &mut returned) } == 0 {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NO_MORE_ITEMS {
                Ok(())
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
        if result.denied_requests == SCAN_LIMIT {
            result.additional_records = true;
            return Ok(());
        }
        result.denied_requests += 1;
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
