// SPDX-License-Identifier: Apache-2.0

//! A connected, inherited control pair belongs to one launch. Each byte
//! carries a version, a transport and exactly one already connected stream.
//! Nothing from this channel reaches the host viewer.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use super::relay::{Protocol, socket};

const WAYLAND_V1: u8 = 0x11;
const X11_V1: u8 = 0x12;

pub(super) fn send(channel: &UnixStream, protocol: Protocol, stream: UnixStream) -> io::Result<()> {
    let tag = match protocol {
        Protocol::Wayland => WAYLAND_V1,
        Protocol::X11 => X11_V1,
    };
    let descriptor = File::from(OwnedFd::from(stream));
    loop {
        match socket::send(channel, &[tag], Some(&descriptor)) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map(|_| ()),
        }
    }
}

pub(super) fn receive(channel: &UnixStream) -> io::Result<Option<(Protocol, UnixStream)>> {
    let mut tag = [0];
    let (bytes, mut descriptors) = loop {
        match socket::receive(channel, &mut tag) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => break result?,
        }
    };
    if bytes == 0 && descriptors.is_empty() {
        return Ok(None);
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid private display channel",
        )
    };
    let protocol = match (bytes, tag[0], descriptors.len()) {
        (1, WAYLAND_V1, 1) => Protocol::Wayland,
        (1, X11_V1, 1) => Protocol::X11,
        _ => return Err(invalid()),
    };
    let socket = descriptors.pop().ok_or_else(invalid)?;
    super::connect::check_stream(&socket)?;
    let stream = UnixStream::from(socket);
    stream.peer_addr()?;
    Ok(Some((protocol, stream)))
}

#[cfg(test)]
mod tests {
    use super::{Protocol, WAYLAND_V1, receive, send, socket};
    use std::fs::File;
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn control_channel_preserves_stream_and_protocol_order() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (mut left, one) = UnixStream::pair().unwrap();
        let (mut right, two) = UnixStream::pair().unwrap();
        assert!(matches!(receive(&receiver), Err(e) if e.kind() == ErrorKind::WouldBlock));
        send(&sender, Protocol::X11, one).unwrap();
        send(&sender, Protocol::Wayland, two).unwrap();
        drop(sender);
        let (Protocol::X11, mut first) = receive(&receiver).unwrap().unwrap() else {
            panic!()
        };
        let (Protocol::Wayland, mut second) = receive(&receiver).unwrap().unwrap() else {
            panic!()
        };
        assert!(receive(&receiver).unwrap().is_none());
        for (sender, receiver, byte) in [(&mut left, &mut first, 1), (&mut right, &mut second, 2)] {
            sender.write_all(&[byte]).unwrap();
            let mut buf = [0];
            receiver.read_exact(&mut buf).unwrap();
            assert_eq!(buf, [byte]);
        }
    }

    #[test]
    fn malformed_handoffs_fail_and_close_the_received_descriptor() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender.write_all(&[WAYLAND_V1]).unwrap();
        assert!(receive(&receiver).is_err());
        let file = tempfile::tempfile().unwrap();
        socket::send(&sender, &[WAYLAND_V1], Some(&file)).unwrap();
        assert!(receive(&receiver).is_err());
        let (mut local, remote) = UnixStream::pair().unwrap();
        socket::send(&sender, &[0x21], Some(&File::from(OwnedFd::from(remote)))).unwrap();
        assert!(receive(&receiver).is_err());
        local.set_nonblocking(true).unwrap();
        assert_eq!(local.read(&mut [0u8]).unwrap(), 0);
        drop(receiver);
        let (_, remote) = UnixStream::pair().unwrap();
        assert!(send(&sender, Protocol::X11, remote).is_err());
    }
}
