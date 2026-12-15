// SPDX-License-Identifier: Apache-2.0

//! Read-only lookup for the verified workload process. Query predicates are
//! built from the held process handle and its token, never from command input.
//! Only matching event handles are counted. No event payload is rendered.

use super::{DELIVERY_BUDGET, EventHandle, FAILURE_KEYWORD, SCAN_LIMIT, notification, subscribe};
use cageforge_backend_api::WindowsFileAuditResult;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
    System::{
        EventLog::EvtNext,
        Threading::{OpenProcessToken, ResetEvent, WaitForMultipleObjects},
    },
};

pub(super) fn filters(
    process: BorrowedHandle<'_>,
    pid: u32,
    system: &str,
) -> Result<[String; 2], u32> {
    let logon = authentication_id(process)?;
    let for_process = format!(
        "Data[@Name='ProcessId']='{pid:#x}' and Data[@Name='SubjectLogonId']='{logon:#x}' and Data[@Name='ObjectType']='File'"
    );
    let denied = format!(
        "*[System[{system} and EventID=4656 and band(Keywords,{FAILURE_KEYWORD})]] and *[EventData[{for_process}]]"
    );
    // FILE_READ_DATA and FILE_LIST_DIRECTORY share bit 0.
    let reads = format!(
        "*[System[{system} and EventID=4663]] and *[EventData[{for_process} and band(Data[@Name='AccessMask'],1)]]"
    );
    Ok([denied, reads])
}

pub(super) fn lookup(
    process: BorrowedHandle<'_>,
    pid: u32,
    system: &str,
) -> WindowsFileAuditResult {
    let mut result = WindowsFileAuditResult {
        denied_requests: 0,
        read_accesses: 0,
        additional_records: false,
        delivery_timed_out: false,
        win32_error: None,
    };
    if let Err(code) = scan(process, pid, system, &mut result) {
        result.win32_error = Some(code);
    }
    result
}

#[allow(unsafe_code)]
fn scan(
    process: BorrowedHandle<'_>,
    pid: u32,
    system: &str,
    result: &mut WindowsFileAuditResult,
) -> Result<(), u32> {
    let start = std::time::Instant::now();
    let [denied, reads] = filters(process, pid, system)?;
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
