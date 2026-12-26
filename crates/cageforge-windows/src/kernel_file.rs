// SPDX-License-Identifier: Apache-2.0

//! Client of the installation owner's on-demand Kernel-File collector.
//! A subscription owns a single pipe and a single verified workload handle.
//! Collection is optional; a disconnected collector cannot change the workload result.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cageforge_backend_api::{
    DiagnosticTrace, DiagnosticTraceRecorder, TraceOperation, TraceOutcome, TraceSink,
    WindowsFileOpen,
};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_SERVICE_ALREADY_RUNNING, FILETIME,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS_PROCESS, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::{GetProcessId, GetProcessTimes, OpenProcess};

const POLL: Duration = Duration::from_millis(10);
const READY: Duration = Duration::from_secs(4);
const DRAIN: Duration = Duration::from_secs(2);
const MAX_FRAME: usize = 256 * 1024;

pub(crate) struct TraceRequest<'a> {
    pub(crate) owner: &'a str,
    pub(crate) sink: Option<Arc<dyn TraceSink>>,
}

struct Subscription {
    pipe: File,
    sink: Option<Arc<dyn TraceSink>>,
    _service_process: OwnedHandle,
}

pub(crate) struct KernelFileTrace {
    registration: (TraceOperation, TraceOutcome),
    done: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<DiagnosticTrace>>>,
}

struct ServiceHandle(SC_HANDLE);

impl TraceRequest<'_> {
    pub(crate) fn attach(
        self,
        pid: u32,
        process: &OwnedHandle,
        boundary: Arc<crate::runner::parent::BoundaryTerminator>,
    ) -> KernelFileTrace {
        let mut step = "connect";
        let sink = self.sink.clone();
        let done = Arc::new(AtomicBool::new(false));
        let result = Subscription::connect(self.owner, self.sink, &mut step)
            .and_then(|connection| connection.attach(process, boundary, done.clone(), &mut step));
        let (worker, error, outcome) = match result {
            Ok(worker) => (Some(worker), None, TraceOutcome::Completed),
            Err(error) => (None, Some(error.to_string()), TraceOutcome::Failed),
        };
        let operation = TraceOperation::WindowsFileTraceAttach { pid, step, error };
        if let Some(sink) = sink {
            DiagnosticTraceRecorder::new(Default::default())
                .with_sink(sink)
                .record(operation.clone(), outcome);
        }
        KernelFileTrace {
            registration: (operation, outcome),
            done,
            worker: Mutex::new(worker),
        }
    }
}

impl Subscription {
    fn connect(
        owner: &str,
        sink: Option<Arc<dyn TraceSink>>,
        step: &mut &'static str,
    ) -> io::Result<Self> {
        let service_name = format!(
            "Cageforge.KernelFile.{}",
            crate::owner_identity::owner_key(owner)
        );
        let wide: Vec<_> = service_name.encode_utf16().chain(Some(0)).collect();
        *step = "open_scm";
        let scm = ServiceHandle::checked(unsafe {
            OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT)
        })?;
        *step = "open_service";
        let service = ServiceHandle::checked(unsafe {
            OpenServiceW(scm.0, wide.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_START)
        })?;
        *step = "start_service";
        if service.running_pid()?.is_none()
            && unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0
        {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                return Err(e);
            }
        }
        let deadline = Instant::now() + READY;
        let name = format!(r"\\.\pipe\{service_name}");
        loop {
            *step = "query_service";
            if let Some(pid) = service.running_pid()? {
                *step = "open_pipe";
                match OpenOptions::new()
                    .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
                    .share_mode(0)
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION)
                    .open(&name)
                {
                    Ok(pipe) => {
                        *step = "pin_service";
                        let process = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
                        if process.is_null() {
                            return Err(io::Error::last_os_error());
                        }
                        let process = unsafe { OwnedHandle::from_raw_handle(process) };
                        *step = "verify_pipe_peer";
                        let mut peer = 0;
                        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut peer) }
                            == 0
                            || peer != pid
                            || service.running_pid()? != Some(pid)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "unexpected Kernel-File pipe server",
                            ));
                        }
                        return Ok(Self {
                            pipe,
                            sink,
                            _service_process: process,
                        });
                    }
                    Err(e)
                        if matches!(
                            e.raw_os_error().map(|v| v as u32),
                            Some(ERROR_PIPE_BUSY | ERROR_FILE_NOT_FOUND)
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(POLL);
        }
    }

    fn attach(
        mut self,
        process: &OwnedHandle,
        boundary: Arc<crate::runner::parent::BoundaryTerminator>,
        stop: Arc<AtomicBool>,
        step: &mut &'static str,
    ) -> io::Result<JoinHandle<DiagnosticTrace>> {
        *step = "query_workload";
        let raw = process.as_raw_handle();
        let pid = unsafe { GetProcessId(raw) };
        let [mut birth, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
        if pid == 0
            || unsafe { GetProcessTimes(raw, &mut birth, &mut exit, &mut kernel, &mut user) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let born = u64::from(birth.dwLowDateTime) | (u64::from(birth.dwHighDateTime) << 32);
        *step = "duplicate_query_job";
        let job = boundary.trace_query_job()?;
        let mut request = [0u8; 24];
        request[..4].copy_from_slice(b"CFK2");
        request[4..8].copy_from_slice(&pid.to_le_bytes());
        request[8..16].copy_from_slice(&born.to_le_bytes());
        request[16..].copy_from_slice(&(job.as_raw_handle() as usize as u64).to_le_bytes());
        // Connect pins the SCM process and checks the pipe peer before the first write.
        *step = "send_registration";
        self.pipe.write_all(&request)?;
        let deadline = Instant::now() + READY;
        *step = "await_reply";
        while available(&self.pipe)? == 0 {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(POLL);
        }
        let mut ack = [0];
        *step = "read_reply";
        self.pipe.read_exact(&mut ack)?;
        *step = "authorize_subscription";
        if ack != [1] {
            return Err(data_error("Kernel-File subscription rejected"));
        }
        *step = "start_reader";
        let worker = thread::Builder::new()
            .name("cageforge-kernel-file".into())
            .spawn(move || self.receive(pid, boundary, &stop))?;
        *step = "subscribed";
        Ok(worker)
    }

    fn receive(
        mut self,
        pid: u32,
        boundary: Arc<crate::runner::parent::BoundaryTerminator>,
        stop: &AtomicBool,
    ) -> DiagnosticTrace {
        let mut recorder = DiagnosticTraceRecorder::new(Default::default());
        if let Some(sink) = self.sink.take() {
            recorder = recorder.with_sink(sink);
        }
        let mut drain = None;
        let mut remaining = 0;
        let mut drop_frame = false;
        let mut payload = Vec::new();
        loop {
            if stop.load(Ordering::Acquire) && drain.is_none() {
                if self.pipe.write_all(b"F").is_err() {
                    break;
                }
                drain = Some(Instant::now() + DRAIN);
            }
            if drain.is_some_and(|end| Instant::now() >= end) {
                break;
            }
            let Ok(ready) = available(&self.pipe) else {
                break;
            };
            if remaining == 0 && ready >= 4 {
                let mut bytes = [0; 4];
                if self.pipe.read_exact(&mut bytes).is_err() {
                    break;
                }
                let n = u32::from_le_bytes(bytes) as usize;
                drop_frame = n == u32::MAX as usize;
                if n == 0 || (!drop_frame && n > MAX_FRAME) {
                    break;
                }
                remaining = if drop_frame { 8 } else { n };
                payload.clear();
                continue;
            }
            if remaining != 0 && ready != 0 {
                let count = ready.min(remaining);
                let offset = payload.len();
                payload.resize(offset + count, 0);
                if self.pipe.read_exact(&mut payload[offset..]).is_err() {
                    break;
                }
                remaining -= count;
                if remaining == 0 {
                    if drop_frame && let Ok(bytes) = payload.as_slice().try_into() {
                        let count = u64::from_le_bytes(bytes);
                        recorder.record_summary_drops(count);
                        if let Some(sink) = recorder.sink() {
                            sink.dropped(count);
                        }
                        continue;
                    }
                    let Ok(open) = serde_json::from_slice::<WindowsFileOpen>(&payload) else {
                        break;
                    };
                    if open.pid != pid && boundary.verified_child_process(open.pid).is_err() {
                        continue;
                    }
                    recorder.record_windows_file_open(open);
                }
                continue;
            }
            thread::sleep(POLL);
        }
        recorder.finish()
    }
}

impl KernelFileTrace {
    fn finish(&self) -> Option<DiagnosticTrace> {
        self.done.store(true, Ordering::Release);
        self.worker.lock().ok()?.take()?.join().ok()
    }

    pub(crate) fn collect(&self, recorder: &mut DiagnosticTraceRecorder) {
        recorder.summary_only(|r| r.record(self.registration.0.clone(), self.registration.1));
        if let Some(summary) = self.finish() {
            recorder.summary_only(|r| {
                for e in summary.events {
                    if let TraceOperation::WindowsFileOpen { windows_file_open } = e.operation {
                        r.record_windows_file_open(windows_file_open);
                    }
                }
                r.record_summary_drops(summary.dropped_events);
            });
        }
    }
}

impl Drop for KernelFileTrace {
    fn drop(&mut self) {
        self.finish();
    }
}

impl ServiceHandle {
    fn checked(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn running_pid(&self) -> io::Result<Option<u32>> {
        let mut state = SERVICE_STATUS_PROCESS::default();
        let mut bytes = 0;
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut state).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((state.dwCurrentState == SERVICE_RUNNING
            && state.dwServiceType == SERVICE_WIN32_OWN_PROCESS
            && state.dwProcessId != 0)
            .then_some(state.dwProcessId))
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn data_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn available(pipe: &File) -> io::Result<usize> {
    let mut size = 0;
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(size as usize)
}
