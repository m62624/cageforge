// SPDX-License-Identifier: Apache-2.0

//! One supervisor per command, independent of the session's lifetime. Only
//! the router sees both ends of the frame path. The workload supervisor
//! receives the client handoff channels, never the viewer connection.

mod desktop;
mod launch;
mod runtime;

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use self::desktop::Desktop;
use self::launch::Process;
use self::runtime::Runtime;
use super::relay::socket;
use super::{LinuxGuiMode, compositor, router, viewer, x11};

pub(crate) struct Plan {
    desktop: Desktop,
    runtime: Runtime,
}

pub(crate) struct Services {
    incoming: [Option<UnixStream>; 2],
    cookie: Option<[u8; 16]>,
    children: Vec<Process>,
    completed: UnixStream,
    status: Option<bool>,
}

const STARTUP: Duration = Duration::from_secs(10);
const SHUTDOWN: Duration = Duration::from_secs(5);
const WAYLAND: u8 = 0x11;
const X11: u8 = 0x12;
const VIEWER_READY: &[u8; 5] = b"CFDV1";
const VIEWER_UNAVAILABLE: &[u8; 5] = b"CFDU1";

impl Plan {
    pub(crate) fn protocols(&self) -> (bool, bool) {
        self.runtime.protocols()
    }

    /// No gate leaves this scope. A viewer with no frame never opens a window.
    pub(crate) fn probe(&self, bwrap: &File, helper: &File) -> io::Result<()> {
        self.start(bwrap, helper)?.finish()
    }

    pub(crate) fn start(&self, bwrap: &File, helper: &File) -> io::Result<Services> {
        let mut children = Vec::new();
        let (wayland, x11) = self.protocols();
        let mut incoming = [None, None];
        let mut frames = [None, None];
        let mut cookie = None;
        for (index, enabled) in [wayland, x11].into_iter().enumerate() {
            if !enabled {
                continue;
            }
            let (gate, control) = UnixStream::pair()?;
            let (display, client) = UnixStream::pair()?;
            let role = if index == 0 { "wayland" } else { "x11" };
            children.push(launch::server(
                bwrap,
                helper,
                &self.runtime,
                role,
                control,
                client,
            )?);
            if index == 1 {
                let mut secret = [0; 16];
                getrandom::fill(&mut secret).map_err(|_| unavailable())?;
                send_exact(&gate, &secret)?;
                cookie = Some(secret);
            }
            incoming[index] = Some(gate);
            frames[index] = Some(display);
        }
        let (completed, notify) = UnixStream::pair()?;
        children.push(launch::viewer(helper, notify, frames, &self.desktop)?);
        let mask = u8::from(wayland) | (u8::from(x11) << 1);
        viewer_ready(&completed, Instant::now() + STARTUP)?;
        send_exact(&completed, &[mask])?;
        let mut services = Services {
            incoming,
            cookie,
            children,
            completed,
            status: None,
        };
        let deadline = Instant::now() + STARTUP;
        for (stream, marker) in services.incoming.iter().zip([WAYLAND, X11]) {
            if let Some(stream) = stream {
                let mut byte = [0];
                receive_exact(stream, &mut byte, deadline)?;
                if byte != [marker] {
                    return Err(unavailable());
                }
            }
        }
        if !services.health()? {
            return Err(unavailable());
        }
        Ok(services)
    }
}

impl Services {
    /// Static preparation opens only pinned runtime files. Graphical
    /// libraries load inside the viewer process, never in the calling SDK.
    pub(crate) fn prepare(mode: LinuxGuiMode) -> io::Result<Plan> {
        if mode == LinuxGuiMode::Disabled {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Plan {
            desktop: Desktop::local()?,
            runtime: Runtime::prepare(mode)?,
        })
    }

    pub(crate) fn take_gate(&mut self) -> (Option<UnixStream>, Option<UnixStream>) {
        (self.incoming[0].take(), self.incoming[1].take())
    }

    pub(crate) fn cookie(&self) -> Option<[u8; 16]> {
        self.cookie
    }

    pub(crate) fn health(&mut self) -> io::Result<bool> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        if ready(&self.completed, Instant::now())? {
            return self.join();
        }
        for child in &mut self.children {
            child.check()?;
        }
        Ok(true)
    }

    /// The command supervisor owns the other ends of all handoff channels.
    /// Once it exits, the display services finish and the viewer follows.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.incoming = [None, None];
        let deadline = Instant::now() + SHUTDOWN;
        if self.status.is_none() {
            if !ready(&self.completed, deadline)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.join()?;
        }
        for child in &mut self.children {
            child.wait(deadline)?;
        }
        Ok(())
    }

    fn join(&mut self) -> io::Result<bool> {
        let mut status = [0];
        receive_exact(&self.completed, &mut status, Instant::now())?;
        let result = match status {
            [0] => false,
            [1] => true,
            _ => return Err(unavailable()),
        };
        self.status = Some(result);
        Ok(result)
    }
}

impl AsFd for Services {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.completed.as_fd()
    }
}

// Keep native display availability distinct from mismatched helpers and
// a stalled initialization. Never treat any of these as a usable desktop.
fn viewer_ready(status: &UnixStream, deadline: Instant) -> io::Result<()> {
    let mut hello = [0; 5];
    match receive_exact(status, &mut hello, deadline) {
        Ok(()) if &hello == VIEWER_READY => Ok(()),
        Ok(()) if &hello == VIEWER_UNAVAILABLE => Err(io::ErrorKind::NotConnected.into()),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(error),
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

// The router lives entirely inside the trusted viewer process. The calling
// application receives exactly one completion byte and no graphical data.
fn view() -> io::Result<()> {
    let status = launch::viewer_endpoint()?;
    let viewer = match viewer::Viewer::open() {
        Ok(viewer) => viewer,
        Err(error) => {
            send_exact(&status, VIEWER_UNAVAILABLE)?;
            return Err(error);
        }
    };
    send_exact(&status, VIEWER_READY)?;
    let mut mask = [0];
    receive_exact(&status, &mut mask, Instant::now() + STARTUP)?;
    let [wayland, x11] = launch::frames(mask[0])?;
    let (desktop, frames) = UnixStream::pair()?;
    let worker = thread::Builder::new()
        .name("private-display-router".into())
        .spawn(move || router::run(frames, wayland, x11))?;
    let exit = viewer.run(desktop)?;
    let finished = worker.join().map_err(|_| unavailable())??;
    if finished != (exit == viewer::ViewerExit::Finished) {
        return Err(unavailable());
    }
    send_exact(&status, &[u8::from(finished)])
}

/// Exact argc is checked by the Linux helper dispatcher. No path, environment
/// supplied by the workload, secret or descriptor number is accepted in argv.
pub(crate) fn entry(role: &str) -> io::Result<()> {
    match role {
        "viewer" => view(),
        "wayland" | "x11" => {
            let (incoming, display) = launch::server_endpoints()?;
            crate::hardening::harden_private_server(role == "x11")?;
            if role == "wayland" {
                compositor::wayland(incoming, display)
            } else {
                let mut cookie = [0; 16];
                receive_exact(&incoming, &mut cookie, Instant::now() + STARTUP)?;
                x11::serve(incoming, display, cookie)
            }
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn send_exact(stream: &UnixStream, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match socket::send(stream, bytes, None) {
            Ok(0) => return Err(unavailable()),
            Ok(sent) => bytes = &bytes[sent..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn receive_exact(stream: &UnixStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        if !ready(stream, deadline)? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match socket::receive(stream, bytes) {
            Ok((0, _)) => return Err(unavailable()),
            Ok((n, fds)) if fds.is_empty() => bytes = &mut bytes[n..],
            Ok(_) => return Err(unavailable()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn ready(fd: &impl AsRawFd, deadline: Instant) -> io::Result<bool> {
    let mut events = [libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let millis = if timeout.is_zero() {
            0
        } else {
            timeout.as_millis() as i32 + 1
        };
        match socket::poll(&mut events, millis) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted && millis > 0 => continue,
            result => result?,
        }
        return Ok(events[0].revents != 0);
    }
}

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "private display unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch() -> (Services, UnixStream) {
        let (completed, sender) = UnixStream::pair().unwrap();
        (
            Services {
                incoming: [None, None],
                cookie: None,
                children: Vec::new(),
                completed,
                status: None,
            },
            sender,
        )
    }

    #[test]
    fn completion_distinguishes_stop_success_and_viewer_loss() {
        for (byte, expected) in [(0, false), (1, true)] {
            let (mut services, sender) = watch();
            assert!(services.health().unwrap());
            send_exact(&sender, &[byte]).unwrap();
            assert!(ready(&services.completed, Instant::now()).unwrap());
            assert_eq!(services.health().unwrap(), expected);
            drop(sender);
            assert_eq!(services.health().unwrap(), expected);
            services.finish().unwrap();
        }
        let (mut services, sender) = watch();
        drop(sender);
        assert!(services.health().is_err());
        let (mut services, sender) = watch();
        send_exact(&sender, &[2]).unwrap();
        assert!(services.health().is_err());
    }

    #[test]
    fn viewer_startup_distinguishes_missing_runtime_mismatch_and_timeout() {
        let (status, sender) = UnixStream::pair().unwrap();
        assert_eq!(
            viewer_ready(&status, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        for (hello, expected) in [
            (VIEWER_READY, None),
            (VIEWER_UNAVAILABLE, Some(io::ErrorKind::NotConnected)),
            (b"CFDV2", Some(io::ErrorKind::Unsupported)),
        ] {
            send_exact(&sender, hello).unwrap();
            assert_eq!(
                viewer_ready(&status, Instant::now() + SHUTDOWN)
                    .err()
                    .map(|e| e.kind()),
                expected
            );
        }
        drop(sender);
        assert_eq!(
            viewer_ready(&status, Instant::now() + SHUTDOWN)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn handshake_rejects_control_data_timeouts_and_partial_secrets() {
        let (local, remote) = UnixStream::pair().unwrap();
        let mut bytes = [0; 16];
        assert_eq!(
            receive_exact(&local, &mut bytes, Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        send_exact(&remote, &[0; 15]).unwrap();
        drop(remote);
        assert!(receive_exact(&local, &mut bytes, Instant::now() + SHUTDOWN).is_err());

        let (local, remote) = UnixStream::pair().unwrap();
        let fd = socket::anonymous_memory(1).unwrap();
        socket::send(&remote, &[0; 16], Some(&fd)).unwrap();
        assert!(receive_exact(&local, &mut bytes, Instant::now() + SHUTDOWN).is_err());
    }

    #[test]
    fn unsupported_roles_and_disabled_mode_never_start_helpers() {
        assert_eq!(
            entry("unknown").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(
            matches!(Services::prepare(LinuxGuiMode::Disabled),Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );
    }
}
