// SPDX-License-Identifier: Apache-2.0

//! Pulls each subscription through a single persistent cursor. The held
//! verified process handle pins its PID throughout collection.
use super::{AuditStart, cursor::Cursor, file, identity, network};
use cageforge_backend_api::{
    DiagnosticTraceOptions, DiagnosticTraceRecorder, TraceOperation, TraceOutcome, TraceSink,
};
use std::io;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

pub(in crate::process) struct LiveAudit {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

enum Stream {
    File {
        event_id: u16,
        stream: Cursor,
        operation: TraceOperation,
        outcome: TraceOutcome,
    },
    Network(network::Subscription),
}

impl LiveAudit {
    pub(in crate::process) fn start(
        process: BorrowedHandle<'_>,
        start: AuditStart,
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
                let mut streams = sources(process.as_handle(), &start, &mut recorder);
                while !streams.is_empty() {
                    let stopping = done.load(Ordering::Acquire);
                    let mut busy = false;
                    streams.retain_mut(|stream| {
                        for _ in 0..32 {
                            match stream.poll(&mut recorder) {
                                Ok(true) => busy = true,
                                Ok(false) => break,
                                Err(code) => {
                                    let id = match stream {
                                        Stream::File { event_id, .. } => *event_id,
                                        Stream::Network(_) => 5157,
                                    };
                                    unavailable(&mut recorder, id, code);
                                    return false;
                                }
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

impl Stream {
    fn poll(&mut self, recorder: &mut DiagnosticTraceRecorder) -> Result<bool, u32> {
        let stream = match self {
            Self::File { stream, .. } => stream,
            Self::Network(n) => &mut n.stream,
        };
        let Some(event) = stream.poll()? else {
            return Ok(false);
        };
        match self {
            Self::File {
                operation, outcome, ..
            } => recorder.record(operation.clone(), *outcome),
            Self::Network(n) => recorder.record_windows_network_denial(n.decode(&event)?),
        }
        Ok(true)
    }
}

fn unavailable(recorder: &mut DiagnosticTraceRecorder, event_id: u16, win32_error: u32) {
    recorder.record(
        TraceOperation::WindowsAuditUnavailable {
            event_id,
            win32_error,
        },
        TraceOutcome::Failed,
    );
}

fn sources(
    process: BorrowedHandle<'_>,
    start: &AuditStart,
    recorder: &mut DiagnosticTraceRecorder,
) -> Vec<Stream> {
    let mut streams = Vec::new();
    let (pid, window) = match identity(process, false, start) {
        Ok(identity) => identity,
        Err(code) => {
            for id in [4656, 4663, 5157] {
                unavailable(recorder, id, code);
            }
            return streams;
        }
    };
    match file::filters(process, pid, &window) {
        Ok(filters) => {
            for (filter, (event_id, operation, outcome)) in filters.iter().zip([
                (
                    4656,
                    TraceOperation::WindowsFileHandleRequest,
                    TraceOutcome::Failed,
                ),
                (
                    4663,
                    TraceOperation::WindowsFileReadAccess,
                    TraceOutcome::Completed,
                ),
            ]) {
                match Cursor::open(filter, &window.start) {
                    Ok(stream) => streams.push(Stream::File {
                        event_id,
                        stream,
                        operation,
                        outcome,
                    }),
                    Err(code) => unavailable(recorder, event_id, code),
                }
            }
        }
        Err(code) => {
            unavailable(recorder, 4656, code);
            unavailable(recorder, 4663, code);
        }
    }
    match network::Subscription::open(pid, &window) {
        Ok(network) => streams.push(Stream::Network(network)),
        Err(code) => unavailable(recorder, 5157, code),
    }
    streams
}
