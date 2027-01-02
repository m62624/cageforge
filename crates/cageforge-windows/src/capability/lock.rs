// SPDX-License-Identifier: Apache-2.0

//! Shared protected range-lock primitive for runtime and elevated setup.

use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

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

const MUTATION_STALL_MS: u32 = 120_000;
const MAX_WAIT_WINDOWS: u32 = 5;

pub(crate) struct CapabilityLock {
    file: File,
    offset: u32,
}

#[allow(dead_code)] // The elevated setup binary only takes immediate locks.
pub(crate) enum LockWait<'a> {
    Immediate,
    Bounded,
    Journal(&'a Path),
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
        wait: LockWait<'_>,
        purpose: &'static str,
    ) -> Result<Self, CapabilityLockError> {
        let flags = if exclusive {
            LOCKFILE_EXCLUSIVE_LOCK
        } else {
            0
        };
        if !matches!(wait, LockWait::Immediate) {
            return Self::acquire_queued(file, offset, flags, purpose, MUTATION_STALL_MS, || {
                let LockWait::Journal(path) = wait else {
                    return None;
                };
                // Metadata is only a hint to keep waiting. Authority always comes
                // from the pinned lock and the verified state read after acquisition.
                let metadata = std::fs::symlink_metadata(path).ok()?;
                if !metadata.is_file() {
                    return None;
                }
                Some((metadata.modified().ok()?, metadata.len()))
            });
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
        Ok(Self { file, offset })
    }

    #[allow(unsafe_code)]
    fn acquire_queued<T: PartialEq>(
        file: File,
        offset: u32,
        flags: u32,
        purpose: &'static str,
        interval_ms: u32,
        mut journal_progress: impl FnMut() -> Option<T>,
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
        if unsafe { LockFileEx(handle, flags, 0, 1, 0, &mut operation) } == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(CapabilityLockError::Acquire { purpose, code });
            }
            let mut transferred = 0;
            let mut previous = journal_progress();
            let mut windows = 0u32;
            loop {
                windows += 1;
                if unsafe {
                    GetOverlappedResultEx(handle, &operation, &mut transferred, interval_ms, 0)
                } != 0
                {
                    break;
                }
                let code = unsafe { GetLastError() };
                if code == WAIT_TIMEOUT && windows < MAX_WAIT_WINDOWS {
                    let current = journal_progress();
                    if previous
                        .as_ref()
                        .zip(current.as_ref())
                        .is_some_and(|(a, b)| a != b)
                    {
                        previous = current;
                        continue;
                    }
                }
                // Cancellation can race acquisition. Drain before the OVERLAPPED
                // leaves scope; closing this handle releases any late acquisition.
                unsafe {
                    CancelIoEx(handle, &operation);
                    GetOverlappedResult(handle, &operation, &mut transferred, 1);
                }
                return Err(if code == WAIT_TIMEOUT {
                    CapabilityLockError::Timeout {
                        purpose,
                        timeout_ms: u128::from(interval_ms) * u128::from(windows),
                    }
                } else {
                    CapabilityLockError::Acquire { purpose, code }
                });
            }
        }
        Ok(Self {
            file: queued,
            offset,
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
        let take = || CapabilityLock::acquire_file(open(), 0, true, LockWait::Immediate, "fixture");
        let holder = take().unwrap();
        assert!(matches!(
            CapabilityLock::acquire_queued(
                open(),
                0,
                LOCKFILE_EXCLUSIVE_LOCK,
                "fixture",
                20,
                || Some(())
            ),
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

    #[test]
    fn active_journal_extends_the_pending_request_with_a_finite_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.lock");
        File::create(&path).unwrap();
        let open = || File::open(&path).unwrap();
        let take = || {
            CapabilityLock::acquire_file(open(), 0, true, LockWait::Immediate, "fixture").unwrap()
        };
        let mut holder = Some(take());
        let mut revision = 0;
        let acquired = CapabilityLock::acquire_queued(
            open(),
            0,
            LOCKFILE_EXCLUSIVE_LOCK,
            "fixture",
            20,
            || {
                revision += 1;
                if revision == 2 {
                    drop(holder.take());
                }
                Some(revision)
            },
        )
        .unwrap();
        assert_eq!(revision, 2);
        drop(acquired);

        let _held = take();
        let mut revision = 0;
        let result = CapabilityLock::acquire_queued(
            open(),
            0,
            LOCKFILE_EXCLUSIVE_LOCK,
            "fixture",
            20,
            || {
                revision += 1;
                Some(revision)
            },
        );
        assert!(
            matches!(result, Err(CapabilityLockError::Timeout { timeout_ms, .. })
            if timeout_ms == u128::from(MAX_WAIT_WINDOWS) * 20)
        );
    }
}
