// SPDX-License-Identifier: Apache-2.0

//! Strict Security subscriptions shared by live and completed process traces.
//! Only the event log cursor can be retried. Never repeat a workload.

use super::EventHandle;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{
        ERROR_EVT_QUERY_RESULT_STALE, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
        ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        EventLog::{
            EVT_HANDLE, EvtCreateBookmark, EvtNext, EvtQuery, EvtQueryChannelPath,
            EvtQueryForwardDirection, EvtSubscribe, EvtSubscribeStartAfterBookmark,
            EvtSubscribeStartAtOldestRecord, EvtSubscribeStrict, EvtUpdateBookmark,
        },
        Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
    },
};
use windows_sys::core::w;

pub(super) struct Cursor {
    // Close the subscription before its signal, including on a failed restart.
    stream: Option<EventHandle>,
    pub(super) signal: OwnedHandle,
    bookmark: Option<EventHandle>,
    draining: bool,
    filter: Vec<u16>,
    created: String,
}

impl Cursor {
    #[allow(unsafe_code)]
    pub(super) fn open(filter: &str, created: &str) -> Result<Self, u32> {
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
            created: created.to_owned(),
        };
        match cursor.subscribe(None) {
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
        checked(raw)
    }

    fn resume(&mut self) -> Result<(), u32> {
        self.stream = None;
        // With no match yet, require a retained record before process creation.
        // A cleared log must not turn a gap into an apparently complete scan.
        let anchor;
        let position = match &self.bookmark {
            Some(last) => last,
            None => {
                anchor = before_creation(&self.created)?;
                &anchor
            }
        };
        self.stream = Some(self.subscribe(Some(position)).map_err(|code| match code {
            ERROR_NOT_FOUND => ERROR_EVT_QUERY_RESULT_STALE,
            other => other,
        })?);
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
fn before_creation(created: &str) -> Result<EventHandle, u32> {
    // The oldest retained pre-launch event is only a position. No fields are rendered.
    let filter: Vec<_> = format!("*[System[TimeCreated[@SystemTime<'{created}']]]")
        .encode_utf16()
        .chain([0])
        .collect();
    let query = checked(unsafe {
        EvtQuery(
            0,
            w!("Security"),
            filter.as_ptr(),
            EvtQueryChannelPath | EvtQueryForwardDirection,
        )
    })?;
    let event = read(&query, 0).map_err(|code| match code {
        ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT => ERROR_EVT_QUERY_RESULT_STALE,
        other => other,
    })?;
    let mut bookmark = None;
    update(&mut bookmark, &event)?;
    bookmark.ok_or(ERROR_INVALID_DATA)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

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
                "(Get-WinEvent -LogName Security -MaxEvents 2 -ErrorAction Stop).RecordId",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let ids: Vec<u64> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .map(|id| id.trim().parse().unwrap())
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids[0] > ids[1]);
        let filter = format!(
            "*[System[EventRecordID={} or EventRecordID={}]]",
            ids[0], ids[1]
        );
        let mut cursor = Cursor::open(&filter, "2099-01-01T00:00:00.0000000Z").unwrap();
        // Check that a live reader drains its burst, then waits for a new signal.
        let mut live = Cursor::open(&filter, "2099-01-01T00:00:00.0000000Z").unwrap();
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

        let mut missing = Cursor::open(&filter, "1970-01-01T00:00:00.0000000Z").unwrap();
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
