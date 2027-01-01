// SPDX-License-Identifier: Apache-2.0

//! Minimal read-only system runtime for display servers. All source objects
//! are pinned during preparation. Auto may omit a missing Xvfb or keyboard
//! library. Untrusted or incomplete installations are errors.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use super::LinuxGuiMode;

pub(super) struct Runtime {
    wayland: bool,
    common: Vec<Mount>,
    x11: Vec<Mount>,
}

pub(super) struct Mount {
    pub(super) file: File,
    pub(super) destination: &'static str,
}

#[derive(Clone, Copy)]
enum Kind {
    LibraryDirectory,
    Executable,
    File,
}

impl Runtime {
    pub(super) fn prepare(mode: LinuxGuiMode) -> io::Result<Self> {
        if mode == LinuxGuiMode::Disabled {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let xkb = mode != LinuxGuiMode::X11 && keyboard_library()?;
        let xvfb = mode != LinuxGuiMode::Wayland && exists("/usr/bin/Xvfb")?;
        let (wayland, x11) = select(mode, xkb, xvfb)?;
        let mut runtime = Self {
            wayland,
            common: Vec::new(),
            x11: Vec::new(),
        };
        // Keep loader paths stable on both merged and split /usr systems.
        for path in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
            if exists(path)? {
                runtime
                    .common
                    .push(Mount::pin(path, Kind::LibraryDirectory)?);
            }
        }
        if runtime.common.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        if exists("/etc/ld.so.cache")? {
            runtime
                .common
                .push(Mount::pin("/etc/ld.so.cache", Kind::File)?);
        }
        runtime
            .common
            .push(Mount::pin("/usr/share/X11/xkb", Kind::LibraryDirectory)?);
        if x11 {
            // Xvfb invokes xkbcomp through /bin/sh to load its keyboard map.
            // Neither program is exposed in the separate workload namespace.
            for path in ["/usr/bin/Xvfb", "/usr/bin/xkbcomp", "/bin/sh"] {
                runtime.x11.push(Mount::pin(path, Kind::Executable)?);
            }
        }
        Ok(runtime)
    }

    pub(super) fn protocols(&self) -> (bool, bool) {
        (self.wayland, !self.x11.is_empty())
    }

    pub(super) fn mounts(&self, x11: bool) -> impl Iterator<Item = &Mount> {
        self.common
            .iter()
            .chain(self.x11.iter().filter(move |_| x11))
    }
}

impl Mount {
    fn pin(destination: &'static str, kind: Kind) -> io::Result<Self> {
        let path = Path::new(destination);
        for parent in path.ancestors().skip(1) {
            let meta = fs::symlink_metadata(parent)?;
            if meta.uid() != 0 || (!meta.is_symlink() && meta.mode() & 0o022 != 0) {
                return Err(untrusted());
            }
        }
        if fs::symlink_metadata(path)?.uid() != 0 {
            return Err(untrusted());
        }
        let actual = fs::canonicalize(path)?;
        for parent in actual.ancestors().skip(1) {
            let meta = fs::symlink_metadata(parent)?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(untrusted());
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(actual)?;
        let meta = file.metadata()?;
        let expected = match kind {
            Kind::LibraryDirectory => meta.is_dir(),
            Kind::Executable => meta.is_file() && meta.mode() & 0o6111 == 0o111,
            Kind::File => meta.is_file(),
        };
        if !expected || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(untrusted());
        }
        Ok(Self { file, destination })
    }
}

fn select(mode: LinuxGuiMode, xkb: bool, xvfb: bool) -> io::Result<(bool, bool)> {
    match mode {
        LinuxGuiMode::Auto if xkb || xvfb => Ok((xkb, xvfb)),
        LinuxGuiMode::Wayland if xkb => Ok((true, false)),
        LinuxGuiMode::X11 if xvfb => Ok((false, true)),
        _ => Err(io::ErrorKind::NotFound.into()),
    }
}

fn keyboard_library() -> io::Result<bool> {
    // Never dlopen in the SDK. Check system SONAMEs for the native ABI.
    // An installed library still has to initialize inside the isolated helper.
    let mut found = false;
    for path in [
        "/usr/lib/libxkbcommon.so.0",
        "/usr/lib64/libxkbcommon.so.0",
        "/lib/libxkbcommon.so.0",
        "/lib64/libxkbcommon.so.0",
        #[cfg(target_arch = "x86_64")]
        "/usr/lib/x86_64-linux-gnu/libxkbcommon.so.0",
        #[cfg(target_arch = "x86_64")]
        "/lib/x86_64-linux-gnu/libxkbcommon.so.0",
        #[cfg(target_arch = "aarch64")]
        "/usr/lib/aarch64-linux-gnu/libxkbcommon.so.0",
        #[cfg(target_arch = "aarch64")]
        "/lib/aarch64-linux-gnu/libxkbcommon.so.0",
    ] {
        if exists(path)? {
            Mount::pin(path, Kind::File)?;
            found = true;
        }
    }
    Ok(found)
}

fn exists(path: &str) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn untrusted() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted display runtime")
}

#[cfg(test)]
mod tests {
    use super::{LinuxGuiMode as Mode, select};

    #[test]
    fn explicit_modes_never_select_a_different_transport() {
        for xkb in [false, true] {
            for xvfb in [false, true] {
                assert_eq!(
                    select(Mode::Auto, xkb, xvfb).ok(),
                    (xkb || xvfb).then_some((xkb, xvfb))
                );
                assert_eq!(
                    select(Mode::Wayland, xkb, xvfb).ok(),
                    xkb.then_some((true, false))
                );
                assert_eq!(
                    select(Mode::X11, xkb, xvfb).ok(),
                    xvfb.then_some((false, true))
                );
                assert!(select(Mode::Disabled, xkb, xvfb).is_err());
            }
        }
    }
}
