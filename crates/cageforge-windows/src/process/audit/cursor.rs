// SPDX-License-Identifier: Apache-2.0

//! Strict Security subscriptions shared by live and completed process traces.
//! Only the event log cursor can be retried. Never repeat a workload.

use super::EventHandle;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Arc;
use windows_sys::Win32::{
    Foundation::{
        ERROR_EVT_QUERY_RESULT_STALE, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
        ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        EventLog::{
            EVT_HANDLE, EvtCreateBookmark, EvtNext, EvtQuery, EvtQueryChannelPath,
            EvtQueryReverseDirection, EvtSubscribe, EvtSubscribeStartAfterBookmark,
            EvtSubscribeStartAtOldestRecord, EvtSubscribeStrict, EvtUpdateBookmark,
        },
        Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
    },
};
use windows_sys::core::w;

/// The immutable log position shared by live and final diagnostics. Each
/// subscription advances its own bookmark, never the launch position.
#[derive(Clone)]
pub(crate) struct AuditStart(Result<Option<Arc<EventHandle>>, u32>);

pub(super) struct Cursor {
    // Close the subscription before its signal, including on a failed restart.
    stream: Option<EventHandle>,
    pub(super) signal: OwnedHandle,
    bookmark: Option<EventHandle>,
    draining: bool,
    filter: Vec<u16>,
    origin: Option<Arc<EventHandle>>,
}

impl AuditStart {
    pub(crate) const EMPTY: Self = Self(Ok(None));

    pub(crate) fn capture() -> Self {
        // Only the last committed record is needed. Do not read its payload.
        // Closing the query on this thread leaves just a bookmark.
        Self(match latest_position("*") {
            Err(ERROR_EVT_QUERY_RESULT_STALE) => latest_position("*"),
            result => result,
        })
    }
}

impl Cursor {
    #[allow(unsafe_code)]
    pub(super) fn open(filter: &str, start: &AuditStart) -> Result<Self, u32> {
        let origin = start.0.clone()?;
        // Drain the initial result set before waiting for new notifications.
        let signal = unsafe { CreateEventW(std::ptr::null(), 1, 1, std::ptr::null()) };
        if signal.is_null() {
            return Err(unsafe { GetLastError() });
        }
        let mut cursor = Self {
            stream: None,
            signal: unsafe { OwnedHandle::from_raw_handle(signal) },
            bookmark: None,
            draining: false,
            filter: filter.encode_utf16().chain([0]).collect(),
            origin,
        };
        match cursor.subscribe(cursor.origin.as_deref()) {
            Err(ERROR_EVT_QUERY_RESULT_STALE) => cursor.resume()?,
            result => cursor.stream = Some(result?),
        }
        Ok(cursor)
    }

    #[allow(unsafe_code)]
    fn subscribe(&self, after: Option<&EventHandle>) -> Result<EventHandle, u32> {
        let (bookmark, origin) = match after {
            Some(position) => (position.0, EvtSubscribeStartAfterBookmark),
            None => (0, EvtSubscribeStartAtOldestRecord),
        };
        let raw = unsafe {
            EvtSubscribe(
                0,
                self.signal.as_raw_handle(),
                w!("Security"),
                self.filter.as_ptr(),
                bookmark,
                std::ptr::null(),
                None,
                origin | EvtSubscribeStrict,
            )
        };
        checked(raw).map_err(|code| match code {
            ERROR_NOT_FOUND if after.is_some() => ERROR_EVT_QUERY_RESULT_STALE,
            other => other,
        })
    }

    fn resume(&mut self) -> Result<(), u32> {
        self.stream = None;
        // A quiet stream can have no matches even after many other events.
        // Never reconstruct its position from an already rotating log.
        let position = self
            .bookmark
            .as_ref()
            .or(self.origin.as_deref())
            .ok_or(ERROR_EVT_QUERY_RESULT_STALE)?;
        self.stream = Some(self.subscribe(Some(position))?);
        Ok(())
    }

    /// Once EvtNext reports an empty batch, another read before notification
    /// can fail with ERROR_INVALID_OPERATION. Keep draining across worker turns
    /// if a burst exceeds the per-stream limit.
    #[allow(unsafe_code)]
    pub(super) fn poll(&mut self) -> Result<Option<EventHandle>, u32> {
        let signal = self.signal.as_raw_handle();
        if !self.draining {
            match unsafe { WaitForSingleObject(signal, 0) } {
                WAIT_OBJECT_0 => {}
                WAIT_TIMEOUT => return Ok(None),
                _ => return Err(unsafe { GetLastError() }),
            }
            // Reset before reading so a concurrent delivery wakes the next poll.
            if unsafe { ResetEvent(signal) } == 0 {
                return Err(unsafe { GetLastError() });
            }
        }
        match self.next(0) {
            Ok(event) => {
                self.draining = true;
                Ok(Some(event))
            }
            Err(ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT) => {
                self.draining = false;
                Ok(None)
            }
            Err(code) => Err(code),
        }
    }

    pub(super) fn next(&mut self, timeout: u32) -> Result<EventHandle, u32> {
        self.read_with(timeout, read)
    }

    fn read_with(
        &mut self,
        timeout: u32,
        mut next: impl FnMut(&EventHandle, u32) -> Result<EventHandle, u32>,
    ) -> Result<EventHandle, u32> {
        let stream = self.stream.as_ref().ok_or(ERROR_EVT_QUERY_RESULT_STALE)?;
        let event = match next(stream, timeout) {
            Err(ERROR_EVT_QUERY_RESULT_STALE) => {
                self.resume()?;
                // One nonblocking retry, even when the delivery window has closed.
                next(self.stream.as_ref().ok_or(ERROR_EVT_QUERY_RESULT_STALE)?, 0)?
            }
            result => result?,
        };
        // Bookmark the record, not its payload. Equal denials can be distinct events.
        update(&mut self.bookmark, &event)?;
        Ok(event)
    }
}

#[allow(unsafe_code)]
fn checked(handle: EVT_HANDLE) -> Result<EventHandle, u32> {
    if handle == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(EventHandle(handle))
    }
}

#[allow(unsafe_code)]
fn read(stream: &EventHandle, timeout: u32) -> Result<EventHandle, u32> {
    let mut raw = 0;
    let mut count = 0;
    if unsafe { EvtNext(stream.0, 1, &mut raw, timeout, 0, &mut count) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    if raw == 0 {
        return Err(ERROR_INVALID_DATA);
    }
    let event = EventHandle(raw);
    if count != 1 {
        return Err(ERROR_INVALID_DATA);
    }
    Ok(event)
}

#[allow(unsafe_code)]
fn update(slot: &mut Option<EventHandle>, event: &EventHandle) -> Result<(), u32> {
    let bookmark = match slot {
        Some(bookmark) => bookmark,
        None => slot.insert(checked(unsafe { EvtCreateBookmark(std::ptr::null()) })?),
    };
    if unsafe { EvtUpdateBookmark(bookmark.0, event.0) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

#[allow(unsafe_code)]
fn latest_position(filter: &str) -> Result<Option<Arc<EventHandle>>, u32> {
    let filter: Vec<_> = filter.encode_utf16().chain([0]).collect();
    let query = checked(unsafe {
        EvtQuery(
            0,
            w!("Security"),
            filter.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    })?;
    let event = match read(&query, 0) {
        Ok(event) => event,
        // There is no bookmark in an empty channel. Only a new subscription
        // may start at its first record. Recovery still needs a known position.
        Err(ERROR_NO_MORE_ITEMS) => return Ok(None),
        Err(code) => return Err(code),
    };
    let mut bookmark = None;
    update(&mut bookmark, &event)?;
    Ok(bookmark.map(Arc::new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsHandle;
    use std::process::Command;
    use std::sync::Mutex;

    use cageforge_backend_api::{
        DiagnosticTraceEvent, DiagnosticTraceRecorder, TraceOperation, TraceSink,
        WindowsFileAuditResult,
    };
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[derive(Debug, Default)]
    struct Gaps(Mutex<Vec<(u16, u32)>>);

    impl TraceSink for Gaps {
        fn emit(&self, event: &DiagnosticTraceEvent) {
            if let TraceOperation::WindowsAuditUnavailable {
                event_id,
                win32_error,
            } = event.operation
            {
                self.0.lock().unwrap().push((event_id, win32_error));
            }
        }

        fn dropped(&self, _: u64) {}
    }

    #[test]
    fn unavailable_audit_preserves_process_exit_and_reports_all_streams() {
        use super::super::{LiveAudit, collect};

        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 7"])
            .spawn()
            .unwrap();
        let start = AuditStart(Err(ERROR_EVT_QUERY_RESULT_STALE));
        let gaps = Arc::new(Gaps::default());
        let live = LiveAudit::start(child.as_handle(), start.clone(), gaps.clone()).unwrap();
        let exit = child.wait().unwrap();
        drop(live);
        let mut recorder = DiagnosticTraceRecorder::new(Default::default());
        collect(child.as_handle(), &start, &mut recorder);
        let trace = recorder.finish();
        assert_eq!(exit.code(), Some(7));
        let stale = Some(ERROR_EVT_QUERY_RESULT_STALE);
        assert_eq!(trace.windows_file_audit.unwrap().win32_error, stale);
        assert_eq!(trace.windows_network_audit.unwrap().win32_error, stale);
        assert_eq!(
            *gaps.0.lock().unwrap(),
            [4656, 4663, 5157].map(|id| (id, ERROR_EVT_QUERY_RESULT_STALE))
        );
    }

    // Use real bookmarks without clearing the log, resizing it or generating noise.
    // Inject only the EvtNext status. No Security record payload leaves Windows.
    #[test]
    #[ignore = "requires the native Windows diagnostic job's Security log access"]
    fn stale_security_cursor_resumes_once_without_replaying_events() {
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-WinEvent -LogName Security -MaxEvents 3 -ErrorAction Stop).RecordId",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let ids: Vec<u64> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .map(|id| id.trim().parse().unwrap())
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(ids[0] > ids[1]);
        let filter = format!(
            "*[System[EventRecordID={} or EventRecordID={}]]",
            ids[0], ids[1]
        );
        // A stream with no new matches must not replay older records, even
        // when its first read goes stale. This is the idle 4663 case.
        let tail = AuditStart::capture();
        assert!(matches!(&tail.0, Ok(Some(_))));
        let mut idle = Cursor::open(&filter, &tail).unwrap();
        assert!(idle.poll().unwrap().is_none());
        let mut first = true;
        let result = idle.read_with(0, |stream, timeout| {
            if std::mem::take(&mut first) {
                Err(ERROR_EVT_QUERY_RESULT_STALE)
            } else {
                read(stream, timeout)
            }
        });
        assert!(matches!(result, Err(ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT)));

        let prior = format!("*[System[EventRecordID={}]]", ids[2]);
        let start = AuditStart(latest_position(&prior));
        assert!(matches!(&start.0, Ok(Some(_))));
        // One lost file stream cannot discard the healthy stream's observations.
        for failed in 0..2 {
            let mut result = WindowsFileAuditResult::default();
            let streams = std::array::from_fn(|index| {
                if index == failed {
                    Err(ERROR_EVT_QUERY_RESULT_STALE)
                } else {
                    Cursor::open(&filter, &start)
                }
            });
            super::super::file::scan_streams(streams, std::time::Instant::now(), &mut result)
                .unwrap();
            assert_eq!(result.win32_error, Some(ERROR_EVT_QUERY_RESULT_STALE));
            assert_eq!(
                [result.denied_requests, result.read_accesses][1 - failed],
                2
            );
        }
        let mut cursor = Cursor::open(&filter, &start).unwrap();
        // Check that a live reader drains its burst, then waits for a new signal.
        let mut live = Cursor::open(&filter, &start).unwrap();
        assert!(live.poll().unwrap().is_some());
        assert!(live.poll().unwrap().is_some());
        for _ in 0..4 {
            assert!(live.poll().unwrap().is_none());
        }

        let mut calls = 0;
        let mut stale_then_read = |stream: &EventHandle, timeout| {
            calls += 1;
            if calls % 2 == 1 {
                assert_eq!(timeout, 100);
                Err(ERROR_EVT_QUERY_RESULT_STALE)
            } else {
                assert_eq!(timeout, 0);
                read(stream, timeout)
            }
        };
        // Before any match, between matches, and after the final record.
        cursor.read_with(100, &mut stale_then_read).unwrap();
        cursor.read_with(100, &mut stale_then_read).unwrap();
        assert!(matches!(
            cursor.read_with(100, &mut stale_then_read),
            Err(ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT)
        ));
        assert_eq!(calls, 6);

        let mut attempts = 0;
        let result = cursor.read_with(0, |_, _| {
            attempts += 1;
            Err(ERROR_EVT_QUERY_RESULT_STALE)
        });
        assert!(matches!(result, Err(ERROR_EVT_QUERY_RESULT_STALE)));
        assert_eq!(attempts, 2);

        let mut missing = Cursor::open(&filter, &AuditStart::EMPTY).unwrap();
        let mut attempts = 0;
        let result = missing.read_with(0, |_, _| {
            attempts += 1;
            Err(ERROR_ACCESS_DENIED)
        });
        assert!(matches!(result, Err(ERROR_ACCESS_DENIED)));
        assert_eq!(attempts, 1);
        let result = missing.read_with(0, |_, _| Err(ERROR_EVT_QUERY_RESULT_STALE));
        assert!(matches!(result, Err(ERROR_EVT_QUERY_RESULT_STALE)));
    }
}
