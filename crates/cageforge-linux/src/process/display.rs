// SPDX-License-Identifier: Apache-2.0

//! Wait on kernel events even if nobody polls the public child handle. A
//! viewer can stop only its own command, via a stable handle to Bubblewrap.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::thread::{Builder, JoinHandle};

use super::timeout::{open_pidfd, send_kill};
use crate::error::LinuxBackendError;
use crate::gui::services::Services;

pub(super) struct DisplayWatch {
    worker: JoinHandle<io::Result<bool>>,
}

impl DisplayWatch {
    pub(super) fn start(pid: u32, services: Services) -> io::Result<Self> {
        let pid = i32::try_from(pid).map_err(|_| io::ErrorKind::InvalidInput)?;
        let boundary = open_pidfd(pid)?;
        let worker = Builder::new()
            .name("cageforge-display".into())
            .spawn(move || {
                let result = supervise(&boundary, services);
                if !matches!(result, Ok(true))
                    && let Err(e) = send_kill(&boundary)
                    && e.raw_os_error() != Some(libc::ESRCH)
                {
                    return Err(e);
                }
                result
            })?;
        Ok(Self { worker })
    }

    pub(super) fn finish(self) -> Result<bool, LinuxBackendError> {
        self.worker
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("display supervisor stopped")))
            .map_err(|source| LinuxBackendError::DisplayChannelLost { source })
    }
}

fn supervise(boundary: &OwnedFd, mut services: Services) -> io::Result<bool> {
    let mut events = [boundary.as_fd(), services.as_fd()].map(|descriptor| libc::pollfd {
        fd: descriptor.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        // SAFETY: the two borrowed descriptors live across this poll. No
        // timeout or wake-up loop is necessary for an idle display.
        #[allow(unsafe_code)]
        if unsafe { libc::poll(events.as_mut_ptr(), events.len() as _, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if events[1].revents != 0 && !services.health()? {
            return Ok(false);
        }
        services.finish()?;
        return Ok(true);
    }
}
