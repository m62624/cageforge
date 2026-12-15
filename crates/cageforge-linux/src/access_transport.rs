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
