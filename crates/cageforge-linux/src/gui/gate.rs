// SPDX-License-Identifier: Apache-2.0

//! The supervisor connects a captured socket to a private display or the
//! command's proxy bridge. It never parses display messages or opens client paths.

use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;

use super::{
    channel,
    connect::{Connection, Endpoints, ProxyEndpoint},
    relay::Protocol,
};

#[derive(Debug)]
pub(crate) struct DisplayGate {
    endpoints: Endpoints,
    wayland: Option<UnixStream>,
    x11: Option<UnixStream>,
}

pub(crate) const RUNTIME: &str = "/dev/.cageforge-runtime/display";
pub(crate) const AUTHORITY: &str = "/dev/.cageforge-runtime/display/Xauthority";

impl DisplayGate {
    // The authenticated launcher transfers the two *service* endpoints
    // before the environment frame. No workload environment value selects
    // a descriptor, a protocol or a concrete address.
    pub(crate) fn send(
        control: &mut UnixStream,
        label: u32,
        (wayland, x11): (Option<UnixStream>, Option<UnixStream>),
    ) -> io::Result<()> {
        let flags = u8::from(wayland.is_some()) | (u8::from(x11.is_some()) << 1);
        if flags == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        control.write_all(&[flags])?;
        control.write_all(&label.to_be_bytes())?;
        if let Some(service) = wayland {
            channel::send(control, Protocol::Wayland, service)?;
        }
        if let Some(service) = x11 {
            channel::send(control, Protocol::X11, service)?;
        }
        Ok(())
    }

    pub(crate) fn receive(
        control: &mut std::fs::File,
        proxy: Option<std::net::SocketAddrV4>,
    ) -> io::Result<Self> {
        super::connect::probe()?;
        let mut flags = [0u8];
        control.read_exact(&mut flags)?;
        if !(1..=3).contains(&flags[0]) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut label = [0; 4];
        control.read_exact(&mut label)?;
        let reader = UnixStream::from(control.as_fd().try_clone_to_owned()?);
        let endpoint = |protocol| -> io::Result<UnixStream> {
            loop {
                match channel::receive(&reader) {
                    Ok(Some((actual, stream))) if actual == protocol => return Ok(stream),
                    Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let mut event = libc::pollfd {
                            fd: reader.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: one initialized pollfd, the borrowed stream stays live.
                        #[allow(unsafe_code)]
                        match unsafe { libc::poll(&mut event, 1, 5000) } {
                            1 => continue,
                            0 => return Err(io::ErrorKind::TimedOut.into()),
                            _ => return Err(io::Error::last_os_error()),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let wayland = (flags[0] & 1 != 0)
            .then(|| endpoint(Protocol::Wayland))
            .transpose()?;
        let x11 = (flags[0] & 2 != 0)
            .then(|| endpoint(Protocol::X11))
            .transpose()?;
        Self::new(
            wayland,
            x11,
            u32::from_be_bytes(label),
            proxy.map(ProxyEndpoint::new).transpose()?,
        )
    }

    pub(super) fn number(index: u32) -> u32 {
        index % 50000 + 1
    }

    pub(crate) fn has_x11(&self) -> bool {
        self.x11.is_some()
    }

    fn new(
        wayland: Option<UnixStream>,
        x11: Option<UnixStream>,
        index: u32,
        proxy: Option<ProxyEndpoint>,
    ) -> io::Result<Self> {
        if wayland.is_none() && x11.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let endpoints = Endpoints {
            proxy,
            wayland: wayland
                .as_ref()
                .map(|_| format!("{RUNTIME}/wayland-{index}").into_bytes()),
            x11: x11
                .as_ref()
                .map(|_| format!("/tmp/.X11-unix/X{}", Self::number(index)).into_bytes()),
        };
        Ok(Self {
            endpoints,
            wayland,
            x11,
        })
    }

    pub(crate) fn configure(&self, command: &mut Command) {
        for var in [
            "WAYLAND_SOCKET",
            "WAYLAND_DISPLAY",
            "DISPLAY",
            "XAUTHORITY",
            "XDG_SESSION_TYPE",
            "XDG_SESSION_ID",
            "SESSION_MANAGER",
            "DBUS_SESSION_BUS_ADDRESS",
            "DBUS_SYSTEM_BUS_ADDRESS",
            "AT_SPI_BUS_ADDRESS",
            "PULSE_SERVER",
            "PIPEWIRE_REMOTE",
            "XDG_CURRENT_DESKTOP",
            "DESKTOP_STARTUP_ID",
            "XDG_ACTIVATION_TOKEN",
        ] {
            command.env_remove(var);
        }
        command
            .env("XDG_RUNTIME_DIR", RUNTIME)
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .env("GSK_RENDERER", "cairo")
            .env("QT_QUICK_BACKEND", "software");
        if let Some(name) = self.endpoints.wayland.as_deref() {
            use std::os::unix::ffi::OsStrExt;
            command
                .env(
                    "WAYLAND_DISPLAY",
                    std::ffi::OsStr::from_bytes(&name[RUNTIME.len() + 1..]),
                )
                .env("XDG_SESSION_TYPE", "wayland");
        }
        if let Some(path) = self.endpoints.x11.as_deref() {
            let mut display = vec![b':'];
            display.extend_from_slice(&path[b"/tmp/.X11-unix/X".len()..]);
            use std::os::unix::ffi::OsStringExt;
            command
                .env("DISPLAY", std::ffi::OsString::from_vec(display))
                .env("XAUTHORITY", AUTHORITY);
            if self.wayland.is_none() {
                command.env("XDG_SESSION_TYPE", "x11");
            }
        }
    }

    pub(crate) fn dispatch(
        &self,
        tid: libc::pid_t,
        fd: RawFd,
        address: usize,
        length: usize,
    ) -> io::Result<i32> {
        let (protocol, stream) = match self.endpoints.accept(tid, fd, address, length) {
            Ok(Connection::Display(protocol, stream)) => (protocol, stream),
            Ok(Connection::Proxy(result)) => return Ok(result),
            Err(e) => {
                // Endpoint errors belong to the calling client. A missing
                // kernel capability or broken control path stops the launch.
                let errno = match e.raw_os_error() {
                    Some(
                        code @ (libc::EPERM
                        | libc::EACCES
                        | libc::EFAULT
                        | libc::EINVAL
                        | libc::EBADF
                        | libc::ENOTSOCK
                        | libc::EPROTOTYPE
                        | libc::EISCONN
                        | libc::ECONNREFUSED
                        | libc::EINTR
                        | libc::EXDEV
                        | libc::EAGAIN),
                    ) => code,
                    _ => return Err(e),
                };
                return Ok(-errno);
            }
        };
        let service = match protocol {
            Protocol::Wayland => &self.wayland,
            Protocol::X11 => &self.x11,
        };
        channel::send(
            service.as_ref().ok_or(io::ErrorKind::NotConnected)?,
            protocol,
            stream,
        )?;
        Ok(0)
    }
}
