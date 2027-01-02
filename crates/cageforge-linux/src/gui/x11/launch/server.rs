// SPDX-License-Identifier: Apache-2.0

//! The child chooses an unused private display and reports it on a fresh
//! pipe. Pin the resulting socket inode once. All connections use that pin
//! and must prove the child PID before receiving authorization bytes.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{invalid, socket, watch};

pub(super) struct Server {
    process: Process,
    endpoint: File,
    _authority: tempfile::TempDir,
}

struct Process(Child);

impl Server {
    pub(super) fn start(path: &Path, cookie: &[u8; 16]) -> io::Result<Self> {
        let authority = tempfile::Builder::new()
            .prefix("private-x11-")
            .tempdir_in("/tmp")?;
        let auth = authority.path().join("cookie");
        // Xauthority FamilyWild, empty address and number for -displayfd.
        // Only the private X server reads this per-launch file.
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&auth)?;
            crate::gui::launch::write_authority(&mut file, cookie, "")?;
        }
        let mut command = Command::new(path);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", authority.path())
            .current_dir(authority.path())
            .args([
                "-displayfd",
                "1",
                "-screen",
                "0",
                "1280x720x24",
                "-noreset",
                "-nolisten",
                "tcp",
                "-extension",
                "MIT-SHM",
                "-extension",
                "DRI3",
                "-extension",
                "GLX",
                "-auth",
            ])
            .arg(auth)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: only direct system calls and stack data run after fork.
        // Mark all other handles close-on-exec, including viewer and control.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        let mut process = Process(command.spawn()?);
        let stdout = process
            .0
            .stdout
            .take()
            .ok_or_else(|| invalid("missing X11 readiness pipe"))?;
        let number = display_number(stdout)?;
        let endpoint = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(format!("/tmp/.X11-unix/X{number}"))?;
        if !endpoint.metadata()?.file_type().is_socket() {
            return Err(invalid("invalid private X11 endpoint"));
        }
        Ok(Self {
            process,
            endpoint,
            _authority: authority,
        })
    }

    pub(super) fn connect(&self) -> io::Result<UnixStream> {
        let path = format!("/proc/self/fd/{}", self.endpoint.as_raw_fd());
        // SAFETY: socket creates one owned FD. A nonblocking connect bounds
        // the wait if all queued clients are held by a stalled X server.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is the unique result of the successful socket call.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: a zeroed pathname array includes its terminating NUL.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as _;
        if path.len() >= address.sun_path.len() {
            return Err(invalid("invalid pinned X11 endpoint"));
        }
        for (dst, src) in address.sun_path.iter_mut().zip(path.bytes()) {
            *dst = src as _;
        }
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut size = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: address and peer have their exact native lengths. The
        // private pin remains alive until after the connection is checked.
        unsafe {
            if libc::connect(
                raw,
                (&raw const address).cast(),
                size_of::<libc::sockaddr_un>() as _,
            ) < 0
                || libc::getsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut peer).cast(),
                    &mut size,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        if size as usize != size_of::<libc::ucred>() || peer.pid as u32 != self.process.0.id() {
            return Err(invalid("unverified private X11 peer"));
        }
        Ok(UnixStream::from(fd))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // /tmp and the process tree belong solely to this display service.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn display_number(mut pipe: std::process::ChildStdout) -> io::Result<u16> {
    let mut number = 0u16;
    let start = Instant::now();
    for digits in 0..=5 {
        let left = Duration::from_secs(5)
            .checked_sub(start.elapsed())
            .ok_or(io::ErrorKind::TimedOut)?;
        let mut events = [watch(pipe.as_raw_fd())];
        socket::poll(&mut events, left.as_millis() as i32 + 1)?;
        if events[0].revents == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut byte = [0];
        pipe.read_exact(&mut byte)?;
        if byte[0] == b'\n' && digits > 0 {
            return Ok(number);
        }
        if !byte[0].is_ascii_digit() {
            break;
        }
        number = number
            .checked_mul(10)
            .and_then(|n| n.checked_add(u16::from(byte[0] - b'0')))
            .ok_or_else(|| invalid("invalid private X11 display number"))?;
    }
    Err(invalid("invalid private X11 readiness message"))
}
