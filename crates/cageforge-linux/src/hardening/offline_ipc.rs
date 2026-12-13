// SPDX-License-Identifier: Apache-2.0

//! Kernel-enforced pathname socket grants for offline commands, using the
//! Linux Landlock ABI 9 filesystem right. The caller performs connect itself
//! so the service sees the original peer credentials.

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

use crate::local_ipc::LocalIpcPolicy;

// linux/landlock.h. Only the initial handled_access_fs field is needed.
const ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;
const RULE_PATH_BENEATH: u32 = 1;

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

#[allow(unsafe_code)]
fn create_ruleset() -> io::Result<OwnedFd> {
    let handled = ACCESS_FS_RESOLVE_UNIX;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &handled,
            size_of::<u64>(),
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub(crate) fn check_support() -> io::Result<()> {
    create_ruleset().map(drop)
}

#[allow(unsafe_code)]
pub(super) fn install(policy: &LocalIpcPolicy) -> io::Result<()> {
    if policy.default_allow {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "offline IPC requires exact socket grants",
        ));
    }
    let ruleset = create_ruleset()?;
    for path in &policy.allowed {
        // Resolve in the command's mounted filesystem, before launching any
        // untrusted code. Check the same inode the kernel binds to the rule.
        let socket = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(OsStr::from_bytes(path))?;
        if !socket.metadata()?.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offline IPC endpoint is not a socket",
            ));
        }
        let rule = PathBeneath {
            allowed_access: ACCESS_FS_RESOLVE_UNIX,
            parent_fd: socket.as_raw_fd(),
        };
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                RULE_PATH_BENEATH,
                &rule,
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    // NO_NEW_PRIVS is already set. Every untrusted child inherits both this
    // ruleset and the offline seccomp filter in a private network namespace.
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
