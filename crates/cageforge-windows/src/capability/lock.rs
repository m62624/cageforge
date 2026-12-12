// SPDX-License-Identifier: Apache-2.0

//! Shared protected range-lock primitive for runtime and elevated setup.

use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::time::Instant;

use thiserror::Error;
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, GetLastError, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, ReOpenFile,
    UnlockFileEx,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};

const TIMINGS: &str = "cageforge_windows::capability::timing";
// This bounds the entire queue of durable ACL transactions, including other hosts.
const MUTATION_QUEUE_TIMEOUT_MS: u32 = 120_000;

pub(crate) struct CapabilityLock {
    file: File,
    offset: u32,
    timing: Option<(Instant, Instant)>,
}

#[derive(Debug, Error)]
pub(crate) enum CapabilityLockError {
    #[error("failed to acquire the {purpose} capability lock: Windows error {code}")]
    Acquire { purpose: &'static str, code: u32 },
    #[error("timed out acquiring the {purpose} capability lock after {timeout_ms} ms")]
    Timeout {
        purpose: &'static str,
        timeout_ms: u128,
    },
}

impl CapabilityLock {
    #[allow(unsafe_code)]
    pub(crate) fn acquire_file(
        file: File,
        offset: u32,
        exclusive: bool,
        fail_immediately: bool,
        purpose: &'static str,
    ) -> Result<Self, CapabilityLockError> {
        let flags = if exclusive {
            LOCKFILE_EXCLUSIVE_LOCK
        } else {
            0
        };
        if !fail_immediately {
            return Self::acquire_queued(file, offset, flags, purpose, MUTATION_QUEUE_TIMEOUT_MS);
        }
        let mut operation = OVERLAPPED::default();
        operation.Anonymous.Anonymous.Offset = offset;
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                flags | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut operation,
            )
        } == 0
        {
            return Err(CapabilityLockError::Acquire {
                purpose,
                code: unsafe { GetLastError() },
            });
        }
        Ok(Self {
            file,
            offset,
            timing: None,
        })
    }

    #[allow(unsafe_code)]
    fn acquire_queued(
        file: File,
        offset: u32,
        flags: u32,
        purpose: &'static str,
        timeout_ms: u32,
    ) -> Result<Self, CapabilityLockError> {
        // Reopen the pinned object by handle. The private handle has exactly one
        // asynchronous operation, so its signalled state belongs to this request.
        let handle = unsafe {
            ReOpenFile(
                file.as_raw_handle(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(CapabilityLockError::Acquire {
                purpose,
                code: unsafe { GetLastError() },
            });
        }
        let queued = unsafe { File::from_raw_handle(handle) };
        let mut operation = OVERLAPPED::default();
        operation.Anonymous.Anonymous.Offset = offset;
        let requested = log::log_enabled!(target: TIMINGS, log::Level::Debug).then(Instant::now);
        if unsafe { LockFileEx(handle, flags, 0, 1, 0, &mut operation) } == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(CapabilityLockError::Acquire { purpose, code });
            }
            let mut transferred = 0;
            if unsafe { GetOverlappedResultEx(handle, &operation, &mut transferred, timeout_ms, 0) }
                == 0
            {
                let code = unsafe { GetLastError() };
                // Cancellation can race acquisition. Drain before the OVERLAPPED
                // leaves scope; closing this handle releases any late acquisition.
                unsafe {
                    CancelIoEx(handle, &operation);
                    GetOverlappedResult(handle, &operation, &mut transferred, 1);
                }
                return Err(if code == WAIT_TIMEOUT {
                    CapabilityLockError::Timeout {
                        purpose,
                        timeout_ms: timeout_ms.into(),
                    }
                } else {
                    CapabilityLockError::Acquire { purpose, code }
                });
            }
        }
        Ok(Self {
            file: queued,
            offset,
            timing: requested.map(|start| (start, Instant::now())),
        })
    }
}

#[allow(unsafe_code)]
impl Drop for CapabilityLock {
    fn drop(&mut self) {
        let mut operation = OVERLAPPED::default();
        operation.Anonymous.Anonymous.Offset = self.offset;
        let handle = self.file.as_raw_handle();
        if unsafe { UnlockFileEx(handle, 0, 1, 0, &mut operation) } == 0
            && unsafe { GetLastError() } == ERROR_IO_PENDING
        {
            let mut transferred = 0;
            unsafe { GetOverlappedResult(handle, &operation, &mut transferred, 1) };
        }
        if let Some((requested, acquired)) = self.timing {
            log::debug!(target: TIMINGS, "queue_us={} held_us={}",
                acquired.duration_since(requested).as_micros(), acquired.elapsed().as_micros());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_waiter_leaves_the_owner_and_the_next_lock_intact() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.lock");
        File::create(&path).unwrap();
        let open = || File::open(&path).unwrap();
        let take = || CapabilityLock::acquire_file(open(), 0, true, true, "fixture");
        let holder = take().unwrap();
        assert!(matches!(
            CapabilityLock::acquire_queued(open(), 0, LOCKFILE_EXCLUSIVE_LOCK, "fixture", 20),
            Err(CapabilityLockError::Timeout { timeout_ms: 20, .. })
        ));
        assert!(matches!(
            take(),
            Err(CapabilityLockError::Acquire {
                code: windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION,
                ..
            })
        ));
        drop(holder);
        let _next = take().unwrap();
    }
}
