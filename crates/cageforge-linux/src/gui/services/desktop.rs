// SPDX-License-Identifier: Apache-2.0

//! Only the viewer receives a local desktop selector. Ignore workload
//! variables and inherited descriptor numbers. Force one SDL video driver,
//! independent of the protocol advertised to the private clients.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub(super) enum Desktop {
    Wayland { runtime: PathBuf, name: OsString },
    X11 { display: String, auth: PathBuf },
}

impl Desktop {
    pub(super) fn local() -> io::Result<Self> {
        Self::read(|name| std::env::var_os(name))
    }

    fn read(var: impl Fn(&str) -> Option<OsString>) -> io::Result<Self> {
        if let Some(name) = var("WAYLAND_DISPLAY").filter(|v| !v.is_empty()) {
            let runtime = var("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .ok_or_else(invalid)?;
            let meta = fs::symlink_metadata(&runtime)?;
            if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
                return Err(invalid());
            }
            let name = local_name(&runtime, &name)?;
            let socket = fs::symlink_metadata(runtime.join(&name))?;
            if !socket.file_type().is_socket() || socket.uid() != uid() {
                return Err(invalid());
            }
            return Ok(Self::Wayland { runtime, name });
        }
        let display = var("DISPLAY")
            .and_then(|v| v.into_string().ok())
            .ok_or_else(invalid)?;
        let number = local_number(&display)?;
        let socket = fs::symlink_metadata(format!("/tmp/.X11-unix/X{number}"))?;
        if !socket.file_type().is_socket() || (socket.uid() != 0 && socket.uid() != uid()) {
            return Err(invalid());
        }
        let auth = var("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".Xauthority")))
            .filter(|path| path.is_absolute())
            .ok_or_else(invalid)?;
        let meta = fs::symlink_metadata(&auth)?;
        if !meta.is_file() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        Ok(Self::X11 { display, auth })
    }

    pub(super) fn configure(&self, command: &mut Command) {
        command.env_clear().env("LIBGL_ALWAYS_SOFTWARE", "1");
        match self {
            Self::Wayland { runtime, name } => {
                command
                    .env("SDL_VIDEODRIVER", "wayland")
                    .env("XDG_RUNTIME_DIR", runtime)
                    .env("WAYLAND_DISPLAY", name);
            }
            Self::X11 { display, auth } => {
                command
                    .env("SDL_VIDEODRIVER", "x11")
                    .env("DISPLAY", display)
                    .env("XAUTHORITY", auth);
            }
        }
    }
}

fn local_name(runtime: &Path, name: &OsString) -> io::Result<OsString> {
    let path = Path::new(name);
    let local = path.strip_prefix(runtime).unwrap_or(path);
    let mut parts = local.components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(file)), None) if local.as_os_str() == file => Ok(file.to_owned()),
        _ => Err(invalid()),
    }
}

fn local_number(display: &str) -> io::Result<u16> {
    let mut components = display.strip_prefix(':').ok_or_else(invalid)?.split('.');
    let mut component = || {
        components
            .next()
            .filter(|part| part.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|part| part.parse::<u16>().ok())
            .ok_or_else(invalid)
    };
    let number = component()?;
    if display.contains('.') {
        component()?;
    }
    if components.next().is_some() {
        return Err(invalid());
    }
    Ok(number)
}

#[allow(unsafe_code)]
fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "local viewer desktop unavailable",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_empty_display_variables_are_headless() {
        for value in [None, Some(OsString::new())] {
            assert!(matches!(
                Desktop::read(|_| value.clone()),
                Err(error) if error.kind() == io::ErrorKind::NotConnected
            ));
        }
    }

    #[test]
    fn only_local_displays_and_runtime_basenames_are_allowed() {
        for (name, number) in [(":0", 0), (":123.1", 123)] {
            assert_eq!(local_number(name).unwrap(), number);
        }
        for name in [
            ":", "unix:0", "remote:0", ":0.1.2", ":0.", ":-1", ":+2", ":65536",
        ] {
            assert!(local_number(name).is_err(), "{name}");
        }
        let root = Path::new("/run/user/123");
        for name in ["socket", "/run/user/123/socket"] {
            assert_eq!(local_name(root, &name.into()).unwrap(), "socket");
        }
        for name in [
            "",
            "..",
            "./socket",
            "../socket",
            "other/bar",
            "/tmp/socket",
            "socket/",
        ] {
            assert!(local_name(root, &name.into()).is_err(), "{name}");
        }
    }

    #[test]
    fn viewer_is_never_given_workload_or_unrelated_host_settings() {
        let targets = [
            Desktop::X11 {
                display: ":12".into(),
                auth: "/test/authority".into(),
            },
            Desktop::Wayland {
                runtime: "/runtime".into(),
                name: "wl".into(),
            },
        ];
        for target in targets {
            let mut command = Command::new("/unused");
            command
                .env("HOME", "/project")
                .env("WAYLAND_SOCKET", "17")
                .env("LD_PRELOAD", "/unused")
                .env("DBUS_SESSION_BUS_ADDRESS", "unused");
            target.configure(&mut command);
            assert_eq!(command.get_envs().count(), 4);
            assert!(command.get_envs().all(|(key, _)| matches!(
                key.to_str(),
                Some(
                    "WAYLAND_DISPLAY"
                        | "XDG_RUNTIME_DIR"
                        | "XAUTHORITY"
                        | "DISPLAY"
                        | "SDL_VIDEODRIVER"
                        | "LIBGL_ALWAYS_SOFTWARE"
                )
            )));
        }
    }
}
