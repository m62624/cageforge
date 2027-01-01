// SPDX-License-Identifier: Apache-2.0

//! Only this module handles raw descriptors. Own every descriptor before
//! examining truncation or returning any error. Never send source control data.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::mem::{self, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use super::{MAX_FDS, invalid};

#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    rights: [RawFd; MAX_FDS],
}

pub(crate) fn receive(stream: &UnixStream, data: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: zero initializes all pointer, length and flag fields.
    let mut control: Control = unsafe { mem::zeroed() };
    // SAFETY: the unset fields are zero, including the optional address.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    message.msg_controllen = size_of::<Control>();
    // SAFETY: data, iov and aligned control storage remain live for recvmsg.
    let n = unsafe {
        libc::recvmsg(
            stream.as_raw_fd(),
            &mut message,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut rights = Vec::new();
    let mut rejected = message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    // SAFETY: recvmsg returned kernel-formed headers. CMSG_* traverses only
    // their returned extent. SCM_RIGHTS entries are newly installed FDs.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let length = (*header)
                .cmsg_len
                .saturating_sub(libc::CMSG_LEN(0) as usize);
            let kind = (*header).cmsg_type;
            // SO_PASSPIDFD is never requested. If already enabled at the
            // endpoint, the resulting SCM_PIDFD must also be closed.
            const SCM_PIDFD: libc::c_int = 4;
            if (*header).cmsg_level == libc::SOL_SOCKET
                && matches!(kind, libc::SCM_RIGHTS | SCM_PIDFD)
            {
                rejected |= kind != libc::SCM_RIGHTS
                    || length == 0
                    || !length.is_multiple_of(size_of::<RawFd>());
                let fds = libc::CMSG_DATA(header).cast::<RawFd>();
                for index in 0..length / size_of::<RawFd>() {
                    rights.push(OwnedFd::from_raw_fd(fds.add(index).read_unaligned()));
                }
            } else {
                rejected = true;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    if rejected || rights.len() > MAX_FDS {
        return Err(invalid("unexpected or truncated display control data"));
    }
    Ok((n as usize, rights))
}

pub(crate) fn send(stream: &UnixStream, data: &[u8], file: Option<&File>) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: the optional fields have zero length and null pointers.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    // SAFETY: zero initializes the C header and padding.
    let mut control: Control = unsafe { mem::zeroed() };
    if let Some(file) = file {
        // SAFETY: Control is aligned for cmsghdr and has spare padding for one FD.
        unsafe {
            let bytes = size_of::<RawFd>() as u32;
            control.header.cmsg_level = libc::SOL_SOCKET;
            control.header.cmsg_type = libc::SCM_RIGHTS;
            control.header.cmsg_len = libc::CMSG_LEN(bytes) as usize;
            control.rights[0] = file.as_raw_fd();
            message.msg_control = (&raw mut control).cast();
            message.msg_controllen = libc::CMSG_SPACE(bytes) as usize;
        }
    }
    // SAFETY: sendmsg only reads the supplied buffers during this call.
    let n = unsafe {
        libc::sendmsg(
            stream.as_raw_fd(),
            &message,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    match n {
        -1 => Err(io::Error::last_os_error()),
        0 => Err(io::ErrorKind::WriteZero.into()),
        _ => Ok(n as usize),
    }
}

pub(crate) fn poll<const N: usize>(fds: &mut [libc::pollfd; N], timeout: i32) -> io::Result<()> {
    // SAFETY: poll has exclusive access to all N entries for the call.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), N as _, timeout) };
    if ready == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn anonymous_memory(size: u64) -> io::Result<File> {
    // SAFETY: the constant label is NUL-terminated and carries no client data.
    let raw = unsafe {
        libc::memfd_create(
            c"private-display".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful memfd_create returned one owned FD.
    let file = unsafe { File::from_raw_fd(raw) };
    file.set_len(size)?;
    Ok(file)
}

pub(crate) fn seal(file: &File, immutable: bool) -> io::Result<()> {
    let mut seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if immutable {
        seals |= libc::F_SEAL_WRITE;
    }
    // SAFETY: F_ADD_SEALS takes an integer mask on the borrowed descriptor.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn readable_tmpfs(file: &File) -> io::Result<bool> {
    // SAFETY: F_GETFL reads flags on the borrowed descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_PATH != 0 || flags & libc::O_ACCMODE == libc::O_WRONLY {
        return Ok(false);
    }
    let mut stat = mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the kernel initializes stat on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded.
    Ok(unsafe { stat.assume_init() }.f_type == libc::TMPFS_MAGIC)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::{MAX_FDS, receive};

    #[test]
    fn truncated_rights_close_all_installed_descriptors() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        const COUNT: usize = MAX_FDS + 2;
        let mut byte = 0u8;
        let mut iov = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; COUNT + 8];
        // SAFETY: the storage is CMSG-aligned and large enough for all rights.
        // socket remains live throughout sendmsg. The kernel duplicates each FD.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            let bytes = size_of::<[RawFd; COUNT]>() as u32;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(bytes) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(bytes) as _;
            libc::CMSG_DATA(header)
                .cast::<[RawFd; COUNT]>()
                .write([socket.as_raw_fd(); COUNT]);
            assert_eq!(libc::sendmsg(tx.as_raw_fd(), &msg, libc::MSG_NOSIGNAL), 1);
        }
        drop(socket);
        let error = receive(&rx, &mut [0u8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}
