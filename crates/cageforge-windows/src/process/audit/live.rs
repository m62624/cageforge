// SPDX-License-Identifier: Apache-2.0

//! Pulls each subscription through a single persistent cursor. The held
//! verified process handle pins its PID throughout collection.
use super::{EventHandle, file, lifetime, network, notification, subscribe};
use cageforge_backend_api::{
    DiagnosticTraceOptions, DiagnosticTraceRecorder, TraceOperation, TraceOutcome, TraceSink,
};
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError},
    System::{EventLog::EvtNext, Threading::GetProcessId},
};

pub(in crate::process) struct LiveAudit {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

enum Stream {
    File {
        stream: EventHandle,
        _signal: OwnedHandle,
        operation: TraceOperation,
        outcome: TraceOutcome,
    },
    Network(network::Subscription),
}

impl LiveAudit {
    pub(in crate::process) fn start(
        process: BorrowedHandle<'_>,
        sink: Arc<dyn TraceSink>,
    ) -> io::Result<Self> {
        let process = process.try_clone_to_owned()?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let worker = thread::Builder::new()
            .name("cageforge-security-audit".into())
            .spawn(move || {
                let mut recorder =
                    DiagnosticTraceRecorder::new(DiagnosticTraceOptions::new(0, 0)).with_sink(sink);
                let mut streams = sources(process.as_handle()).unwrap_or_default();
                while !streams.is_empty() {
                    let stopping = done.load(Ordering::Acquire);
                    let mut busy = false;
                    streams.retain(|stream| {
                        for _ in 0..32 {
                            match stream.poll(&mut recorder) {
                                Ok(true) => busy = true,
                                Ok(false) => break,
                                Err(_) => return false,
                            }
                        }
                        true
                    });
                    if stopping && !busy {
                        break;
                    }
                    if !busy {
                        thread::park_timeout(Duration::from_millis(40));
                    }
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for LiveAudit {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

#[allow(unsafe_code)]
fn sources(process: BorrowedHandle<'_>) -> Result<Vec<Stream>, u32> {
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 {
        return Err(unsafe { GetLastError() });
    }
    let (created, exited) = lifetime(process)?;
    let upper = exited
        .map(|v| format!(" and @SystemTime<='{v}'"))
        .unwrap_or_default();
    let system = format!(
        "Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[@SystemTime>='{created}'{upper}]"
    );
    let mut streams = Vec::new();
    if let Ok(filters) = file::filters(process, pid, &system) {
        for (filter, (operation, outcome)) in filters.iter().zip([
            (
                TraceOperation::WindowsFileHandleRequest,
                TraceOutcome::Failed,
            ),
            (
                TraceOperation::WindowsFileReadAccess,
                TraceOutcome::Completed,
            ),
        ]) {
            if let Ok(signal) = notification()
                && let Ok(stream) = subscribe(filter, &signal)
            {
                streams.push(Stream::File {
                    stream,
                    _signal: signal,
                    operation,
                    outcome,
                });
            }
        }
    }
    if let Ok(network) = network::Subscription::open(pid, &system) {
        streams.push(Stream::Network(network));
    }
    Ok(streams)
}

impl Stream {
    #[allow(unsafe_code)]
    fn poll(&self, recorder: &mut DiagnosticTraceRecorder) -> Result<bool, u32> {
        let stream = match self {
            Self::File { stream, .. } => stream,
            Self::Network(n) => &n.stream,
        };
        let mut raw = 0;
        let mut count = 0;
        if unsafe { EvtNext(stream.0, 1, &mut raw, 0, 0, &mut count) } == 0 {
            let code = unsafe { GetLastError() };
            return if matches!(code, ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT) {
                Ok(false)
            } else {
                Err(code)
            };
        }
        if raw == 0 {
            return Err(ERROR_INVALID_DATA);
        }
        let event = EventHandle(raw);
        if count != 1 {
            return Err(ERROR_INVALID_DATA);
        }
        match self {
            Self::File {
                operation, outcome, ..
            } => recorder.record(operation.clone(), *outcome),
            Self::Network(n) => recorder.record_windows_network_denial(n.decode(&event)?),
        }
        Ok(true)
    }
}
