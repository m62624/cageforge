// SPDX-License-Identifier: Apache-2.0

//! Optional, bounded trailer after the authenticated command status. The parent
//! reads after reaping the boundary. A short nonblocking write discards the
//! diagnostic frame without delaying either side or changing the status.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use cageforge_backend_api::LinuxAccess;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_EVENTS: usize = 96;
pub(crate) const MAX_EVENT_BYTES: usize = 24 * 1024;
const MAX_FRAME: usize = MAX_EVENT_BYTES + 1024;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct AccessReport {
    pub(crate) available: bool,
    pub(crate) events: Vec<LinuxAccess>,
    pub(crate) dropped: u64,
    #[serde(default)]
    pub(crate) live_dropped: u64,
}

impl AccessReport {
    pub(crate) fn send(&self, channel: &impl AsRawFd) {
        let Ok(data) = serde_json::to_vec(self) else {
            return;
        };
        if data.len() > MAX_FRAME {
            return;
        }
        #[allow(unsafe_code)]
        unsafe {
            libc::send(
                channel.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            );
        }
    }

    pub(crate) fn receive(channel: &mut UnixStream) -> Option<Self> {
        channel.set_nonblocking(true).ok()?;
        let mut data = Vec::new();
        channel
            .take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() > MAX_FRAME {
            return None;
        }
        serde_json::from_slice(&data).ok()
    }
}

/// Receives one packet per syscall on a private socketpair, independently of wait().
pub(crate) struct LiveReader {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl LiveReader {
    pub(crate) fn start(
        sink: std::sync::Arc<dyn cageforge_backend_api::TraceSink>,
    ) -> std::io::Result<(Self, std::os::unix::net::UnixDatagram)> {
        use std::os::unix::net::UnixDatagram;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Duration;
        let (reader, writer) = UnixDatagram::pair()?;
        writer.set_nonblocking(true)?;
        reader.set_read_timeout(Some(Duration::from_millis(50)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let worker = std::thread::Builder::new()
            .name("cageforge-access-reader".into())
            .spawn(move || {
                let mut recorder = cageforge_backend_api::DiagnosticTraceRecorder::new(
                    cageforge_backend_api::DiagnosticTraceOptions::new(0, 0),
                )
                .with_sink(sink);
                // Paths are at most PATH_MAX bytes, even if every byte needs JSON escaping.
                let mut packet = vec![0; 32 * 1024];
                loop {
                    match reader.recv(&mut packet) {
                        Ok(n) => {
                            if let Ok(access) = serde_json::from_slice::<LinuxAccess>(&packet[..n])
                            {
                                recorder.record_linux_accesses(
                                    std::slice::from_ref(&access),
                                    0,
                                    true,
                                );
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            if done.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok((
            Self {
                stop,
                worker: Some(worker),
            },
            writer,
        ))
    }
}

impl Drop for LiveReader {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
