// SPDX-License-Identifier: Apache-2.0

//! A traced connect never chooses a kernel endpoint. Snapshot the caller's
//! open file description once. The supervisor creates a new, single-use
//! rendezvous in its private network namespace and hands only the accepted
//! side to the isolated display relay. No target descriptor is installed,
//! closed or looked up a second time.

#![allow(unsafe_code)]

use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

use super::relay::Protocol;

/// Both values are protocol labels generated before exec. Neither is opened.
#[derive(Debug)]
pub(super) struct Endpoints {
    pub(super) wayland: Option<Vec<u8>>,
    pub(super) x11: Option<Vec<u8>>,
}

struct PinnedSocket(OwnedFd);

impl Endpoints {
    fn select(&self, address: &[u8]) -> io::Result<Protocol> {
        let denied = || io::Error::from_raw_os_error(libc::EPERM);
        if address.len() <= 2
            || address.len() > size_of::<libc::sockaddr_un>()
            || address[..2] != (libc::AF_UNIX as u16).to_ne_bytes()
        {
            return Err(denied());
        }
        let name = &address[2..];
        if name[0] == 0 {
            // libxcb tries the abstract variant before the filesystem name.
            // Only the latter is a label, never offer an abstract service.
            return Err(io::Error::from_raw_os_error(libc::ECONNREFUSED));
        }
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if end == 0 || name[0] != b'/' || name[end..].iter().any(|&b| b != 0) {
            return Err(denied());
        }
        let label = &name[..end];
        if self.wayland.as_deref() == Some(label) {
            Ok(Protocol::Wayland)
        } else if self.x11.as_deref() == Some(label) {
            Ok(Protocol::X11)
        } else {
            Err(denied())
        }
    }

    /// Called only for a stopped task owned by this launch's tracer. A
    /// successful return still requires suppressing the original syscall.
    pub(super) fn accept(
        &self,
        tid: libc::pid_t,
        fd: RawFd,
        address: usize,
        length: usize,
    ) -> io::Result<(Protocol, UnixStream)> {
        if length > size_of::<libc::sockaddr_un>()
            || length < 3
            || address.checked_add(length).is_none()
        {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let socket = PinnedSocket::acquire(tid, fd)?;
        let mut bytes = [0u8; size_of::<libc::sockaddr_un>()];
        let local = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: length,
        };
        let remote = libc::iovec {
            iov_base: address as *mut _,
            iov_len: length,
        };
        // SAFETY: the kernel copies at most the bounded buffer length and
        // validates the remote address. Never re-read that memory.
        let read = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
        if read != length as isize {
            return Err(io::Error::from_raw_os_error(libc::EFAULT));
        }
        let protocol = self.select(&bytes[..length])?;
        Ok((protocol, socket.pair()?))
    }
}

pub(crate) fn probe() -> io::Result<()> {
    let (stream, _peer) = UnixStream::pair()?;
    // SAFETY: gettid takes no pointers or arguments.
    let captured = PinnedSocket::acquire(unsafe { libc::gettid() }, stream.as_raw_fd())?;
    socket_option::<8>(&captured.0, libc::SO_NETNS_COOKIE).map(drop)
}

impl PinnedSocket {
    fn acquire(tid: libc::pid_t, fd: RawFd) -> io::Result<Self> {
        if fd < 0 || tid <= 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // PIDFD_THREAD selects the actual stopped thread, including a
        // non-leader with its own descriptor table. Never use a group PID.
        const PIDFD_THREAD: libc::c_uint = libc::O_EXCL as _;
        // SAFETY: scalar arguments only. Both calls return new owned FDs.
        let task = new_fd(unsafe { libc::syscall(libc::SYS_pidfd_open, tid, PIDFD_THREAD) })?;
        let duplicate =
            new_fd(unsafe { libc::syscall(libc::SYS_pidfd_getfd, task.as_raw_fd(), fd, 0u32) })?;
        check_stream(&duplicate)?;
        Ok(Self(duplicate))
    }

    fn pair(self) -> io::Result<UnixStream> {
        let mut name = [0u8; 32];
        getrandom::fill(&mut name)
            .map_err(|_| io::Error::other("private display address unavailable"))?;
        let address = SocketAddr::from_abstract_name(name)?;
        let listener = UnixListener::bind_addr(&address)?;
        // Keep the supervisor's ioctl surface closed. This is a new
        // listener, never the application's socket or one of its aliases.
        // SAFETY: the fd is live and F_SETFL takes an integer flag.
        if unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // Even an unconnected inherited stream must belong to the command
        // namespace. Never route a socket in a different network namespace.
        if socket_option::<8>(&self.0, libc::SO_NETNS_COOKIE)?
            != socket_option::<8>(&listener, libc::SO_NETNS_COOKIE)?
        {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        // SAFETY: zero fills sun_path[0] and all unused bytes. Only a fresh
        // address owned by the live listener enters connect. The listener
        // has no other producers and is dropped before the tracee resumes.
        let mut local: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        local.sun_family = libc::AF_UNIX as _;
        for (to, from) in local.sun_path[1..].iter_mut().zip(name) {
            *to = from as libc::c_char;
        }
        let len = offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
        // SAFETY: the socket and address remain live for this call. No
        // F_SETFL or dup2, even if the application concurrently uses dup.
        if unsafe { libc::connect(self.0.as_raw_fd(), (&raw const local).cast(), len as _) } < 0 {
            return Err(io::Error::last_os_error());
        }
        listener.accept().map(|(peer, _)| peer)
    }
}

pub(super) fn check_stream(fd: &OwnedFd) -> io::Result<()> {
    if i32::from_ne_bytes(socket_option(fd, libc::SO_DOMAIN)?) != libc::AF_UNIX
        || i32::from_ne_bytes(socket_option(fd, libc::SO_TYPE)?) != libc::SOCK_STREAM
        || i32::from_ne_bytes(socket_option(fd, libc::SO_ACCEPTCONN)?) != 0
    {
        return Err(io::Error::from_raw_os_error(libc::EPROTOTYPE));
    }
    Ok(())
}

fn socket_option<const N: usize>(socket: &impl AsRawFd, name: libc::c_int) -> io::Result<[u8; N]> {
    let mut value = [0u8; N];
    let mut len = size_of_val(&value) as libc::socklen_t;
    // SAFETY: used only with integer socket options of the specified size.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of_val(&value) {
        return Err(io::Error::from_raw_os_error(libc::EPROTO));
    }
    Ok(value)
}

fn new_fd(result: libc::c_long) -> io::Result<OwnedFd> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the only callers pass the result of a fresh FD allocation.
    Ok(unsafe { OwnedFd::from_raw_fd(result as RawFd) })
}

#[cfg(test)]
mod tests;
