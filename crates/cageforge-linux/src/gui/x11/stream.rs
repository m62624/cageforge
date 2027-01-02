// SPDX-License-Identifier: Apache-2.0

//! Accept only the preconnected private X server. No DISPLAY lookup, path
//! reconnect, application file descriptors or ambient Xauthority fallback.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use x11rb::rust_connection::{PollMode, Stream};
use x11rb::utils::RawFdContainer;

use super::super::relay::socket;

pub(super) struct PrivateStream(pub(super) UnixStream);

impl Stream for PrivateStream {
    fn poll(&self, mode: PollMode) -> io::Result<()> {
        let mut events = 0;
        if mode.readable() {
            events |= libc::POLLIN;
        }
        if mode.writable() {
            events |= libc::POLLOUT;
        }
        let mut watch = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        ];
        let start = Instant::now();
        loop {
            let left = Duration::from_secs(5)
                .checked_sub(start.elapsed())
                .ok_or(io::ErrorKind::TimedOut)?;
            match socket::poll(&mut watch, left.as_millis() as i32 + 1) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                Ok(()) if watch[0].revents == 0 => return Err(io::ErrorKind::TimedOut.into()),
                Ok(()) => return Ok(()),
            }
        }
    }

    fn read(&self, buf: &mut [u8], _: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        loop {
            match socket::receive(&self.0, buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
                Ok((count, rights)) if rights.is_empty() => return Ok(count),
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }

    fn write(&self, buf: &[u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        if !fds.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        loop {
            match socket::send(&self.0, buf, None) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}
