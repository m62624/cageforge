// SPDX-License-Identifier: Apache-2.0

//! Each Proxy command needs a Job before the SDK resumes any user code.
//! The owner launches a pinned, single-use SDK host. It never assigns the
//! application (which may host several sessions) to the command's Job.

use super::launch::{Launch, Reply, receive, send};
use super::proxy::Active;
use crate::ChildCompletion;
use crate::network::{copy_pipe, owner_peer::start_broker};
use crate::process::Completion;
use crate::runner::parent::BoundaryTerminator;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        TerminateProcess, WaitForSingleObject,
    },
};

pub(super) struct Broker {
    boundary: Arc<BoundaryTerminator>,
    root: Arc<OwnedHandle>,
    events: io::PipeReader,
    pub(super) pid: u32,
    pub(super) streams: [Option<File>; 3],
    pub(super) active: Active,
}

impl Broker {
    pub(super) fn start(active: Active, launch: &Launch) -> io::Result<Self> {
        let (read, mut commands) = io::pipe()?;
        let (mut events, write) = io::pipe()?;
        let (boundary, runner) = start_broker(&active.resources, read, write, launch.inherit)?;
        active
            .route
            .expect_mxc(&boundary)
            .map_err(io::Error::other)?;
        // Bound both a stalled reader and a stalled SDK. Closing the Job
        // unblocks both anonymous pipes. Never use program stdio for control.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let watchdog = Arc::clone(&boundary);
        let timer = std::thread::Builder::new()
            .name("cageforge-mxc-start".into())
            .spawn(move || {
                if matches!(
                    rx.recv_timeout(Duration::from_secs(30)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    let _ = watchdog.terminate(125);
                }
            })?;
        let handoff = (|| {
            send(&mut commands, launch)?;
            let Reply::Started { pid, pipes } = receive(&mut events)? else {
                return Err(io::Error::other("MXC broker refused launch"));
            };
            let root = Arc::new(open_root(pid)?);
            boundary
                .verify_held_process(&root, pid)
                .map_err(io::Error::other)?;
            let streams = match (launch.inherit, pipes) {
                (true, None) => [None, None, None],
                (false, Some([input, output, error]))
                    if input != output && input != error && output != error =>
                {
                    [
                        Some(copy_pipe(&runner, input)?),
                        Some(copy_pipe(&runner, output)?),
                        Some(copy_pipe(&runner, error)?),
                    ]
                }
                _ => return Err(io::Error::other("Invalid MXC stream handoff")),
            };
            active
                .route
                .register_mxc(&root, &boundary)
                .map_err(io::Error::other)?;
            send(&mut commands, &true)?;
            Ok((pid, root, streams))
        })();
        let notified = tx.send(()).is_ok();
        timer
            .join()
            .map_err(|_| io::Error::other("MXC startup worker stopped"))?;
        if !notified {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "MXC handshake expired",
            ));
        }
        let (pid, root, streams) = handoff?;
        Ok(Self {
            boundary,
            root,
            events,
            pid,
            streams,
            active,
        })
    }

    pub(super) fn poll(&mut self) -> io::Result<Option<Completion>> {
        if self
            .boundary
            .wait_runner(Duration::ZERO)
            .map_err(io::Error::other)?
            .is_none()
        {
            return Ok(None);
        }
        self.finish(false).map(Some)
    }

    #[allow(unsafe_code)]
    pub(super) fn kill(&mut self) -> io::Result<Completion> {
        // Stop only the verified root. The broker still owns the SDK and
        // reaps its nested Job, including outstanding descendants.
        let handle = self.root.as_raw_handle();
        let stopped = unsafe { TerminateProcess(handle, 125) } != 0;
        if !stopped && unsafe { WaitForSingleObject(handle, 0) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        if self
            .boundary
            .wait_runner(Duration::from_secs(10))
            .map_err(io::Error::other)?
            .is_none()
        {
            self.boundary.terminate(125).map_err(io::Error::other)?;
            return Err(io::Error::other("MXC broker cleanup expired"));
        }
        self.finish(stopped)
    }

    fn finish(&mut self, stopped: bool) -> io::Result<Completion> {
        self.boundary.terminate_job(125).map_err(io::Error::other)?;
        match receive(&mut self.events)? {
            Reply::TimedOut => Ok(Completion::TimedOut),
            Reply::Exited(_) if stopped => Ok(Completion::Complete(ChildCompletion::Terminated)),
            Reply::Exited(code) => Ok(Completion::Complete(ChildCompletion::Exited(
                ExitStatus::from_raw(code as u32),
            ))),
            _ => Err(io::Error::other("MXC broker could not confirm completion")),
        }
    }
}

#[allow(unsafe_code)]
fn open_root(pid: u32) -> io::Result<OwnedHandle> {
    // The broker holds the SDK handle through acknowledgement. Require
    // membership of its unique Job before using the returned handle.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
