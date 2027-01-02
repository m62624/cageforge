// SPDX-License-Identifier: Apache-2.0

//! A relay owns a single private display connection. It never accepts paths,
//! opens a display or chooses a peer. Only a supervisor which has already
//! isolated and authenticated both endpoints may call this code.
//!
//! Each direction has its own bounded byte and ancillary queues. Backpressure
//! stops further reads in that direction while preserving reverse traffic.

pub(super) mod service;
mod shm;
pub(super) mod socket;
mod wayland;

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use wayland::Session;

#[derive(Default)]
struct Direction {
    incoming: Vec<u8>,
    offset: usize,
    descriptors: VecDeque<OwnedFd>,
    outgoing: Option<Packet>,
    partial_since: Option<Instant>,
}

struct Packet {
    bytes: Vec<u8>,
    sent: usize,
    file: Option<File>,
    queued: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
    Wayland,
    X11,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Client,
    Server,
}

const READ_SIZE: usize = 16 * 1024;
const MAX_FDS: usize = 16;
const MAX_INPUT: usize = 128 * 1024;
const STALL: Duration = Duration::from_secs(5);

impl Direction {
    fn receive(&mut self, stream: &UnixStream, protocol: Protocol) -> io::Result<bool> {
        let mut bytes = [0; READ_SIZE];
        let (count, fds) = match socket::receive(stream, &mut bytes) {
            Err(error) if retry(&error) => return Ok(true),
            other => other?,
        };
        if count == 0 {
            if !self.is_empty() || !fds.is_empty() {
                return Err(invalid("unfinished display transfer"));
            }
            return Ok(false);
        }
        if (protocol == Protocol::X11 && !fds.is_empty())
            || self.descriptors.len() + fds.len() > MAX_FDS
            || self.incoming.len() - self.offset + count > MAX_INPUT
        {
            return Err(invalid("display transfer not allowed"));
        }
        self.incoming.drain(..self.offset);
        self.offset = 0;
        self.incoming.extend_from_slice(&bytes[..count]);
        self.descriptors.extend(fds);
        self.partial_since.get_or_insert_with(Instant::now);
        Ok(true)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.incoming.len() && self.descriptors.is_empty()
    }

    fn prepare(&mut self, session: Option<&mut Session>, source: Source) -> io::Result<()> {
        if self.outgoing.is_some() {
            return Ok(());
        }
        if let Some(session) = session {
            // The byte carrying SCM_RIGHTS need not belong to the message
            // consuming that descriptor. Match complete messages in order.
            while let Some((consumed, packet)) =
                session.transfer(source, &self.incoming[self.offset..], &mut self.descriptors)?
            {
                self.offset += consumed;
                if packet.is_some() {
                    self.outgoing = packet;
                    break;
                }
            }
        } else if !self.incoming.is_empty() {
            self.outgoing = Some(Packet::new(std::mem::take(&mut self.incoming), None));
        }
        if self.is_empty() {
            self.partial_since = None;
        }
        Ok(())
    }

    fn flush(&mut self, stream: &UnixStream) -> io::Result<()> {
        if let Some(packet) = self.outgoing.as_mut() {
            let data = &packet.bytes[packet.sent..];
            match socket::send(stream, data, packet.file.as_ref()) {
                Ok(n) => {
                    // Linux delivers the control data with the first byte.
                    // Partial writes must not repeat it.
                    packet.file = None;
                    packet.sent += n;
                    if packet.sent == packet.bytes.len() {
                        self.outgoing = None;
                    }
                }
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn deadline(&self) -> Option<Instant> {
        self.partial_since
            .into_iter()
            .chain(self.outgoing.as_ref().map(|packet| packet.queued))
            .min()
            .map(|start| start + STALL)
    }
}

impl Packet {
    fn new(bytes: Vec<u8>, file: Option<File>) -> Self {
        Self {
            bytes,
            file,
            sent: 0,
            queued: Instant::now(),
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Blocking, event-driven relay. The supervisor can shut down either socket
/// to interrupt the wait. A failed connection never reconnects or changes peers.
pub(super) fn run(client: UnixStream, server: UnixStream, protocol: Protocol) -> io::Result<()> {
    let streams = [client, server];
    let result = relay(&streams, protocol);
    for stream in streams {
        let _ = stream.shutdown(Shutdown::Both);
    }
    result
}

fn relay(streams: &[UnixStream; 2], protocol: Protocol) -> io::Result<()> {
    let mut session = (protocol == Protocol::Wayland).then(Session::new);
    let mut paths = [Direction::default(), Direction::default()];
    loop {
        paths[0].prepare(session.as_mut(), Source::Client)?;
        paths[1].prepare(session.as_mut(), Source::Server)?;
        let mut fds: [libc::pollfd; 2] = std::array::from_fn(|i| {
            let mut events = 0;
            if paths[i].outgoing.is_none() {
                events |= libc::POLLIN;
            }
            if paths[1 - i].outgoing.is_some() {
                events |= libc::POLLOUT;
            }
            libc::pollfd {
                // A closed descriptor reports POLLHUP even when events = 0.
                // Ignore it until the pending write drains or times out.
                fd: if events == 0 {
                    -1
                } else {
                    streams[i].as_raw_fd()
                },
                events,
                revents: 0,
            }
        });
        let mut timeout = -1;
        if let Some(deadline) = paths.iter().filter_map(Direction::deadline).min() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            timeout = remaining.as_millis() as i32 + 1;
        }
        match socket::poll(&mut fds, timeout) {
            Err(error) if retry(&error) => continue,
            other => other?,
        }
        for i in 0..2 {
            let ready = fds[i].revents;
            if ready & libc::POLLNVAL != 0 {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let closed = ready & (libc::POLLERR | libc::POLLHUP) != 0;
            if paths[i].outgoing.is_none() && (closed || ready & libc::POLLIN != 0) {
                match paths[i].receive(&streams[i], protocol) {
                    Ok(true) => {}
                    Ok(false) => return disconnect(&paths, i),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                        return disconnect(&paths, i);
                    }
                    Err(error) => return Err(error),
                }
            }
            if closed && paths[1 - i].outgoing.is_some() {
                return disconnect(&paths, i);
            }
            if ready & libc::POLLOUT != 0 {
                match paths[1 - i].flush(&streams[i]) {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        return disconnect(&paths, i);
                    }
                    other => other?,
                }
            }
        }
    }
}

fn disconnect(paths: &[Direction; 2], endpoint: usize) -> io::Result<()> {
    // Clients may exit with unread input events, which Linux reports as
    // ECONNRESET. A partial message, orphan FD or lost server is different.
    if paths.iter().any(|path| !path.descriptors.is_empty()) || !paths[endpoint].is_empty() {
        return Err(invalid("unfinished display transfer"));
    }
    if endpoint == 1 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
