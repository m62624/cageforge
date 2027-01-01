// SPDX-License-Identifier: Apache-2.0

//! Command-local display channels. The client, relay, display server and viewer
//! have separate descriptor tables. The viewer accepts only the frame protocol.

mod channel;
mod compositor;
mod connect;
mod gate;
mod launch;
mod relay;
mod router;
pub(crate) mod services;
mod viewer;
mod wire;
mod x11;

pub(crate) use gate::DisplayGate;
pub(crate) use launch::Display;

use crate::LinuxGuiMode;

#[cfg(test)]
pub(crate) fn receive_test_client(
    stream: &std::os::unix::net::UnixStream,
) -> std::os::unix::net::UnixStream {
    let mut event = libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(stream),
        events: libc::POLLIN,
        revents: 0,
    };
    #[allow(unsafe_code)]
    let ready = unsafe { libc::poll(&mut event, 1, 5000) };
    assert_eq!(ready, 1);
    let (protocol, client) = channel::receive(stream).unwrap().unwrap();
    assert!(matches!(protocol, relay::Protocol::Wayland));
    client
}
