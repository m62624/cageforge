// SPDX-License-Identifier: Apache-2.0

//! Close inherited descriptors before exec while preserving the requested channels.

use std::io;
use std::os::fd::RawFd;

#[allow(unsafe_code)]
pub(super) fn close_inherited_fds_except(preserved_fds: &[RawFd]) -> io::Result<()> {
    close_inherited_fds_with_query(preserved_fds, |descriptors| {
        // SAFETY: proc_pidinfo writes descriptor records into the stack-owned
        // buffer and does not retain the pointer after returning.
        unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDLISTFDS,
                0,
                if descriptors.is_empty() {
                    std::ptr::null_mut()
                } else {
                    descriptors.as_mut_ptr().cast()
                },
                std::mem::size_of_val(descriptors) as libc::c_int,
            )
        }
    })
}

#[allow(unsafe_code)]
pub(super) fn close_inherited_fds_with_query(
    preserved_fds: &[RawFd],
    mut query: impl FnMut(&mut [libc::proc_fdinfo]) -> libc::c_int,
) -> io::Result<()> {
    let mut descriptors = [libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; 1024];
    let bytes = query(&mut descriptors);
    // libproc converts a failing proc_info syscall from -1 to zero and leaves
    // errno intact. A zero result must not skip the sweep and permit exec.
    if bytes <= 0 {
        return Err(io::Error::last_os_error());
    }
    let record_size = std::mem::size_of::<libc::proc_fdinfo>();
    if !(bytes as usize).is_multiple_of(record_size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let close_inheritable = |fd: RawFd| {
        if fd <= libc::STDERR_FILENO || preserved_fds.contains(&fd) {
            return;
        }
        // `std::process` keeps its CLOEXEC pipe open until exec so it can
        // report a pre-exec failure to the parent.
        // SAFETY: fcntl and close operate only on descriptors owned by this
        // post-fork child process.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
                libc::close(fd);
            }
        }
    };

    if (bytes as usize) < std::mem::size_of_val(&descriptors) {
        let count = bytes as usize / std::mem::size_of::<libc::proc_fdinfo>();
        for descriptor in descriptors.iter().take(count) {
            close_inheritable(descriptor.proc_fd);
        }
        return Ok(());
    }

    // XNU's null-buffer query returns the allocated descriptor-table extent
    // plus a margin, not just the number of occupied entries. Existing high
    // descriptors remain valid even if RLIMIT_NOFILE was lowered afterwards.
    // No other thread can extend this post-fork child's descriptor table.
    let table_bytes = query(&mut []);
    if table_bytes <= 0 {
        return Err(io::Error::last_os_error());
    }
    if table_bytes < bytes || !(table_bytes as usize).is_multiple_of(record_size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // table_bytes is a positive c_int; dividing it cannot overflow RawFd.
    let upper_bound = (table_bytes as usize / record_size) as RawFd;
    for fd in libc::STDERR_FILENO + 1..upper_bound {
        close_inheritable(fd);
    }
    Ok(())
}
