// SPDX-License-Identifier: Apache-2.0

//! Cancel only a worker's own synchronous call. The CLI may be embedded,
//! so it cannot close the application's standard handles.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use windows_sys::Win32::System::{IO::CancelSynchronousIo, Threading::WaitForSingleObject};

pub(super) struct Interrupt(Arc<AtomicBool>);

pub(super) struct Stop {
    cancelled: Arc<AtomicBool>,
    stream: File,
}

pub(super) fn channel(stream: &impl AsHandle) -> io::Result<(Interrupt, Stop)> {
    // A private handle keeps writes binary and unbuffered. In particular,
    // cancellation must not leave pending bytes for stdout's final flush.
    let handle = stream.as_handle().try_clone_to_owned()?;
    let cancelled = Arc::<AtomicBool>::default();
    let stop = Stop {
        cancelled: Arc::clone(&cancelled),
        stream: File::from(handle),
    };
    Ok((Interrupt(cancelled), stop))
}

impl Interrupt {
    #[allow(unsafe_code)]
    pub(super) fn stop(&mut self, worker: &JoinHandle<()>) {
        self.0.store(true, Ordering::Release);
        // Cancellation can race the instant between testing the flag and
        // entering ReadFile/WriteFile. Retry only while joining this worker.
        let handle = worker.as_raw_handle();
        while !worker.is_finished() {
            // SAFETY: The borrowed JoinHandle keeps the thread handle valid
            // across both calls. No handle is transferred or closed here.
            unsafe {
                CancelSynchronousIo(handle);
                WaitForSingleObject(handle, 10);
            }
        }
    }
}

impl Stop {
    pub(super) fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.cancelled.load(Ordering::Acquire) {
            return Ok(0);
        }
        let result = (&self.stream).read(buffer);
        if self.cancelled.load(Ordering::Acquire) {
            return Ok(0);
        }
        result
    }

    pub(super) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        (&self.stream).write_all(bytes)
    }
}
