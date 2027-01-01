// SPDX-License-Identifier: Apache-2.0

//! The existing trusted helper has three private roles. Execute the sealed
//! helper directly for the viewer, and run one pinned Bubblewrap per server.
//! The command's namespace and its environment never enter this code.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use command_fds::{CommandFdExt, FdMapping};

use super::super::connect;
use super::{Desktop, Runtime, ready, unavailable};
use crate::{bwrap, config::ProcMountPolicy};

pub(super) struct Process {
    child: Child,
    pidfd: OwnedFd,
}

struct Launch {
    command: Command,
    descriptors: Vec<FdMapping>,
}

#[cfg(target_env = "gnu")]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type Resource = libc::c_int;

const PROGRAM: RawFd = 64;
const DISPLAY: RawFd = PROGRAM + 1;
const INCOMING: RawFd = DISPLAY + 1;
const HELPER_PATH: &str = "/private-display";

impl Process {
    fn new(mut child: Child) -> io::Result<Self> {
        // SAFETY: the child is still unreaped, so its PID cannot be reused.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0u32) };
        if fd == -1 {
            let error = io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        // SAFETY: pidfd_open returned one new descriptor.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        Ok(Self { child, pidfd })
    }

    pub(super) fn check(&mut self) -> io::Result<()> {
        if self
            .child
            .try_wait()?
            .is_some_and(|status| !status.success())
        {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) fn wait(&mut self, deadline: Instant) -> io::Result<()> {
        if !ready(&self.pidfd, deadline)? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !self.child.wait()?.success() {
            return Err(unavailable());
        }
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: only our pidfd is signalled. No numerical PID lookup can
        // target an unrelated process after another thread reaped the child.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            );
        }
        let _ = self.child.wait();
    }
}

impl Launch {
    fn new(program: &File, display: UnixStream) -> io::Result<Self> {
        let mut command = Command::new(format!("/proc/self/fd/{PROGRAM}"));
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut launch = Self {
            command,
            descriptors: Vec::new(),
        };
        launch.map(program.try_clone()?)?;
        launch.map(display)?;
        Ok(launch)
    }

    fn map(&mut self, fd: impl Into<OwnedFd>) -> io::Result<RawFd> {
        // The size is fixed by the internal system mount list, no external
        // destinations or descriptor numbers are accepted.
        let child_fd = PROGRAM + self.descriptors.len() as RawFd;
        // If the caller closed a standard stream, move our resource above
        // stdio before Command fills those slots with /dev/null.
        let mut parent_fd = fd.into();
        if parent_fd.as_raw_fd() < 3 {
            parent_fd = parent_fd.as_fd().try_clone_to_owned()?;
        }
        self.descriptors.push(FdMapping {
            parent_fd,
            child_fd,
        });
        Ok(child_fd)
    }

    fn spawn(mut self) -> io::Result<Process> {
        bwrap::restrict_inheritance(&mut self.command);
        self.command
            .fd_mappings(self.descriptors)
            .map_err(io::Error::other)?;
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: only direct system calls and fixed values after fork.
        // The kernel resolves /proc/self/fd/PROGRAM before closing CLOEXEC
        // descriptors. Neither ELF executable needs its descriptor afterward.
        unsafe {
            self.command.pre_exec(move || {
                if libc::fcntl(PROGRAM, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        Process::new(self.command.spawn()?)
    }
}

pub(super) fn viewer(
    helper: &File,
    status: UnixStream,
    frames: [Option<UnixStream>; 2],
    desktop: &Desktop,
) -> io::Result<Process> {
    let mut launch = Launch::new(helper, status)?;
    for stream in frames.into_iter().flatten() {
        launch.map(stream)?;
    }
    desktop.configure(&mut launch.command);
    launch.command.args(["--private-display", "viewer"]);
    launch.spawn()
}

pub(super) fn server(
    bwrap: &File,
    helper: &File,
    runtime: &Runtime,
    role: &str,
    incoming: UnixStream,
    display: UnixStream,
) -> io::Result<Process> {
    let mut launch = Launch::new(bwrap, display)?;
    launch.map(incoming)?;
    launch
        .command
        .args(bwrap::namespace_args(ProcMountPolicy::Required, true))
        .args([
            "--unshare-uts",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--size",
            "67108864",
            "--tmpfs",
            "/tmp",
            "--chdir",
            "/tmp",
            "--setenv",
            "MALLOC_ARENA_MAX",
            "2",
        ]);
    for mount in runtime.mounts(role == "x11") {
        let fd = launch.map(mount.file.try_clone()?)?;
        launch
            .command
            .args(["--ro-bind-fd", &fd.to_string(), mount.destination]);
    }
    // Use an independent open description for --ro-bind-data. Multiple
    // commands may reuse the same sealed helper concurrently.
    let file = File::open(format!("/proc/self/fd/{}", helper.as_raw_fd()))?;
    let fd = launch.map(file)?;
    launch.command.args([
        "--perms",
        "0500",
        "--ro-bind-data",
        &fd.to_string(),
        HELPER_PATH,
        "--remount-ro",
        "/",
        "--",
        HELPER_PATH,
        "--private-display",
        role,
    ]);
    launch.spawn()
}

pub(super) fn viewer_endpoint() -> io::Result<UnixStream> {
    limit(libc::RLIMIT_CORE, 0)?;
    inherited(DISPLAY)
}

pub(super) fn frames(mask: u8) -> io::Result<[Option<UnixStream>; 2]> {
    match mask {
        1 => Ok([Some(inherited(INCOMING)?), None]),
        2 => Ok([None, Some(inherited(INCOMING)?)]),
        3 => Ok([Some(inherited(INCOMING)?), Some(inherited(INCOMING + 1)?)]),
        _ => Err(unavailable()),
    }
}

pub(super) fn server_endpoints() -> io::Result<(UnixStream, UnixStream)> {
    if std::process::id() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Do not permit core dumps containing frame pixels or private cookies.
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_AS, 1536 << 20)?;
    limit(libc::RLIMIT_NOFILE, 512)?;
    Ok((inherited(INCOMING)?, inherited(DISPLAY)?))
}

fn limit(resource: Resource, maximum: libc::rlim_t) -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the kernel initializes limit on success. Never raise the
    // inherited soft or hard limit, even for a restricted launcher.
    if unsafe { libc::getrlimit(resource, &mut limit) } < 0 {
        return Err(io::Error::last_os_error());
    }
    limit.rlim_cur = limit.rlim_cur.min(maximum);
    limit.rlim_max = limit.rlim_max.min(maximum);
    // SAFETY: resource is one of the constants above and both values decrease.
    if unsafe { libc::setrlimit(resource, &limit) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn inherited(fd: RawFd) -> io::Result<UnixStream> {
    // SAFETY: helper entry uses only these reserved inherited numbers,
    // before opening any other resource or starting any threads.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: each fixed descriptor is consumed once in the selected role.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    connect::check_stream(&owned)?;
    let stream = UnixStream::from(owned);
    stream.peer_addr()?;
    Ok(stream)
}
