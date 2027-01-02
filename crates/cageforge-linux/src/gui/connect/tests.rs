// SPDX-License-Identifier: Apache-2.0

//! Pinning and descriptor-table races require synchronization inside the
//! supervisor. The public API must not expose the task handle or its socket.

#![allow(unsafe_code)]

use super::{Endpoints, PinnedSocket, Protocol, new_fd};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::Duration;

fn routes() -> Endpoints {
    Endpoints {
        proxy: None,
        wayland: Some(b"/run/test/wayland-3".to_vec()),
        x11: Some(b"/tmp/.X11-unix/X51".to_vec()),
    }
}

fn address(path: &[u8]) -> Vec<u8> {
    [(libc::AF_UNIX as u16).to_ne_bytes().as_slice(), path].concat()
}

fn socket(flags: i32) -> OwnedFd {
    new_fd(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | flags, 0) }.into()).unwrap()
}

fn capture(fd: &OwnedFd) -> PinnedSocket {
    PinnedSocket::acquire(unsafe { libc::gettid() }, fd.as_raw_fd()).unwrap()
}

#[test]
fn selectors_are_exact_and_scoped() {
    let mut routes = routes();
    for name in [
        b"/run/test/wayland-3\0".as_slice(),
        b"/run/test/wayland-3",
        b"/run/test/wayland-3\0\0",
    ] {
        assert!(matches!(
            routes.select(&address(name)),
            Ok(Protocol::Wayland)
        ));
    }
    assert!(matches!(
        routes.select(&address(b"/tmp/.X11-unix/X51\0")),
        Ok(Protocol::X11)
    ));
    routes.x11 = None;
    for name in [
        b"".as_slice(),
        b"\0/tmp/.X11-unix/X51",
        b"/tmp/.X11-unix/X51",
        b"/run/test/wayland-3\0x",
        b"/run/test/wayland-30",
        b"/run/test/../test/wayland-3",
        b"/run/test/wayland-2",
        b"relative",
        &[1; 109],
    ] {
        assert!(routes.select(&address(name)).is_err());
    }
    assert!(routes.select(&[libc::AF_INET as u8, 0, 1]).is_err());
}

#[test]
#[ignore = "requires native PIDFD_THREAD and pidfd_getfd in the disposable VM"]
fn preserves_socket_flags_and_existing_duplicates() {
    for flags in [
        0,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
    ] {
        let fd = socket(flags);
        let alias = fd.try_clone().unwrap();
        let properties = || unsafe {
            (
                libc::fcntl(fd.as_raw_fd(), libc::F_GETFD),
                libc::fcntl(fd.as_raw_fd(), libc::F_GETFL),
            )
        };
        let before = properties();
        let address = address(b"/run/test/wayland-3\0");
        let super::Connection::Display(_, mut accepted) = routes()
            .accept(
                unsafe { libc::gettid() },
                fd.as_raw_fd(),
                address.as_ptr() as usize,
                address.len(),
            )
            .unwrap()
        else {
            panic!("expected a display stream")
        };
        assert_eq!(properties(), before);
        let mut stream = UnixStream::from(alias);
        stream.write_all(b"test").unwrap();
        accepted
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buffer = [0; 4];
        accepted.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"test");
        assert!(capture(&fd).pair().is_err());
    }
}

#[test]
#[ignore = "requires native PIDFD_THREAD and pidfd_getfd in the disposable VM"]
fn concurrent_replacement_after_capture_does_not_retarget_connection() {
    let original = socket(libc::SOCK_CLOEXEC);
    let mut saved = UnixStream::from(original.try_clone().unwrap());
    let (replacement, mut peer) = UnixStream::pair().unwrap();
    let pinned = capture(&original);
    // Replace exactly the owned slot after capture, before the kernel
    // connect. Keep its ownership in the original OwnedFd on success.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let target = original.as_raw_fd();
            assert_eq!(
                unsafe { libc::dup3(replacement.as_raw_fd(), target, libc::O_CLOEXEC) },
                target
            );
        });
    });
    let mut accepted = pinned.pair().unwrap();
    saved.write_all(b"a").unwrap();
    UnixStream::from(original).write_all(b"b").unwrap();
    for (stream, expected) in [(&mut accepted, b'a'), (&mut peer, b'b')] {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], expected);
    }
}

#[test]
#[ignore = "requires native PIDFD_THREAD and pidfd_getfd in the disposable VM"]
fn rejects_other_file_kinds_and_short_or_invalid_addresses() {
    super::probe().unwrap();
    let tid = unsafe { libc::gettid() };
    let file = tempfile::tempfile().unwrap();
    let datagram = UnixDatagram::unbound().unwrap();
    for fd in [file.as_raw_fd(), datagram.as_raw_fd(), -1] {
        assert!(PinnedSocket::acquire(tid, fd).is_err());
    }
    let fd = socket(0);
    for (addr, len) in [(0, 0), (0, 7), (usize::MAX, 10), (1, 111)] {
        assert!(routes().accept(tid, fd.as_raw_fd(), addr, len).is_err());
    }
    assert!(UnixStream::from(fd).peer_addr().is_err());
}
