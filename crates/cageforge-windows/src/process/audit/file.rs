// SPDX-License-Identifier: Apache-2.0

//! Read-only lookup for the verified workload process. Query predicates are
//! built from the held process handle and its token, never from command input.
//! Only matching event handles are counted. No event payload is rendered.

use super::{DELIVERY_BUDGET, FAILURE_KEYWORD, SCAN_LIMIT, Window, cursor::Cursor};
use cageforge_backend_api::WindowsFileAuditResult;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
    System::Threading::{OpenProcessToken, ResetEvent, WaitForMultipleObjects},
};

pub(super) fn filters(
    process: BorrowedHandle<'_>,
    pid: u32,
    window: &Window,
) -> Result<[String; 2], u32> {
    let logon = authentication_id(process)?;
    let system = &window.system;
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
    window: &Window,
) -> WindowsFileAuditResult {
    let mut result = WindowsFileAuditResult {
        denied_requests: 0,
        read_accesses: 0,
        additional_records: false,
        delivery_timed_out: false,
        win32_error: None,
    };
    if let Err(code) = scan(process, pid, window, &mut result) {
        result.win32_error.get_or_insert(code);
    }
    result
}

fn scan(
    process: BorrowedHandle<'_>,
    pid: u32,
    window: &Window,
    result: &mut WindowsFileAuditResult,
) -> Result<(), u32> {
    let start = std::time::Instant::now();
    let streams = filters(process, pid, window)?.map(|filter| Cursor::open(&filter, &window.start));
    scan_streams(streams, start, result)
}

#[allow(unsafe_code)]
pub(super) fn scan_streams(
    streams: [Result<Cursor, u32>; 2],
    start: std::time::Instant,
    result: &mut WindowsFileAuditResult,
) -> Result<(), u32> {
    let mut active = Vec::with_capacity(2);
    for (index, stream) in streams.into_iter().enumerate() {
        match stream {
            Ok(cursor) => active.push((index, cursor)),
            Err(code) => {
                result.win32_error.get_or_insert(code);
            }
        }
    }
    while !active.is_empty() {
        let mut signals = [std::ptr::null_mut(); 2];
        for (signal, (_, stream)) in signals.iter_mut().zip(&active) {
            *signal = stream.signal.as_raw_handle();
        }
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
        let ready =
            unsafe { WaitForMultipleObjects(active.len() as u32, signals.as_ptr(), 0, wait_ms) };
        if ready == WAIT_TIMEOUT {
            result.delivery_timed_out = !observed;
            return Ok(());
        }
        if ready == windows_sys::Win32::Foundation::WAIT_FAILED {
            return Err(unsafe { GetLastError() });
        }
        let index = ready.wrapping_sub(WAIT_OBJECT_0) as usize;
        let (kind, stream) = active.get_mut(index).ok_or(ERROR_INVALID_DATA)?;
        let (count, limit) = match *kind {
            0 => (
                &mut result.denied_requests,
                SCAN_LIMIT - result.read_accesses,
            ),
            1 => (
                &mut result.read_accesses,
                SCAN_LIMIT - result.denied_requests,
            ),
            _ => return Err(ERROR_INVALID_DATA),
        };
        // Reset before draining. An error retires only this subscription.
        let batch = if unsafe { ResetEvent(signals[index]) } == 0 {
            Err(unsafe { GetLastError() })
        } else {
            drain(stream, limit, count, start)
        };
        match batch {
            Ok(true) => {
                result.additional_records = true;
                return Ok(());
            }
            Ok(false) => {}
            Err(code) => {
                result.win32_error.get_or_insert(code);
                active.swap_remove(index);
            }
        }
    }
    Ok(())
}

fn drain(
    subscription: &mut Cursor,
    limit: u8,
    count: &mut u8,
    start: std::time::Instant,
) -> Result<bool, u32> {
    loop {
        let remaining = DELIVERY_BUDGET.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(ERROR_TIMEOUT);
        }
        match subscription.next(remaining.as_millis().max(1) as u32) {
            Ok(_) => {}
            Err(ERROR_NO_MORE_ITEMS) => return Ok(false),
            Err(code) => return Err(code),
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
