// SPDX-License-Identifier: Apache-2.0

//! Resources for one command. Only the sealed credential file is mounted
//! inside the command. The control pair travels on the authenticated setup
//! channel and is owned by the supervisor until the process tree terminates.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use super::services::{Plan, Services};
use super::{DisplayGate, connect, gate, relay::socket};
use crate::LinuxGuiMode;
use crate::error::{BubblewrapFlag, LinuxBackendError};

pub(crate) struct Display {
    services: Services,
    label: u32,
}

impl Display {
    fn plan(mode: LinuxGuiMode) -> Result<Plan, LinuxBackendError> {
        // A headless host has no display to isolate. Probe the kernel only
        // after finding one, but before starting any display processes.
        let plan = Services::prepare(mode).map_err(prepare)?;
        connect::probe().map_err(isolation)?;
        Ok(plan)
    }

    pub(crate) fn check(
        mode: LinuxGuiMode,
        bwrap: &File,
        helper: &File,
    ) -> Result<(bool, bool), LinuxBackendError> {
        if mode == LinuxGuiMode::Disabled {
            return Ok((false, false));
        }
        let plan = Self::plan(mode)?;
        plan.probe(bwrap, helper).map_err(start)?;
        Ok(plan.protocols())
    }

    pub(crate) fn start(
        mode: LinuxGuiMode,
        bwrap: &File,
        helper: &File,
        args: &mut Vec<OsString>,
        preserved: &mut Vec<File>,
    ) -> Result<Option<Self>, LinuxBackendError> {
        if mode == LinuxGuiMode::Disabled {
            return Ok(None);
        }
        let plan = Self::plan(mode)?;
        let label = getrandom::u32()
            .map_err(|_| isolation(io::Error::other("display label unavailable")))?;
        let services = plan.start(bwrap, helper).map_err(start)?;
        // A private, owner-only runtime under our existing reserved /dev
        // mount. Never create an Xauthority file in the user's workspace.
        args.extend([
            BubblewrapFlag::Permissions.as_str().into(),
            "0700".into(),
            "--size".into(),
            "1048576".into(),
            BubblewrapFlag::Tmpfs.as_str().into(),
            gate::RUNTIME.into(),
        ]);
        if let Some(cookie) = services.cookie() {
            let file = authority(&cookie, label).map_err(isolation)?;
            args.extend([
                BubblewrapFlag::Permissions.as_str().into(),
                "0400".into(),
                BubblewrapFlag::ReadOnlyBindData.as_str().into(),
                file.as_raw_fd().to_string().into(),
                gate::AUTHORITY.into(),
            ]);
            preserved.push(file);
        }
        Ok(Some(Self { services, label }))
    }

    pub(crate) fn send(&mut self, auth: &mut UnixStream) -> io::Result<()> {
        DisplayGate::send(auth, self.label, self.services.take_gate())
    }

    pub(crate) fn services(self) -> Services {
        self.services
    }
}

pub(super) fn write_authority(
    writer: &mut impl Write,
    cookie: &[u8; 16],
    number: &str,
) -> io::Result<()> {
    // The client sees its own display number. Xvfb chooses the real number
    // after startup, so only the isolated server copy omits this field.
    writer.write_all(&[0xff, 0xff, 0, 0])?;
    writer.write_all(&(number.len() as u16).to_be_bytes())?;
    writer.write_all(number.as_bytes())?;
    writer.write_all(&[0, 18])?;
    writer.write_all(b"MIT-MAGIC-COOKIE-1")?;
    writer.write_all(&[0, 16])?;
    writer.write_all(cookie)
}

fn authority(cookie: &[u8; 16], label: u32) -> io::Result<File> {
    let mut file = socket::anonymous_memory(0)?;
    write_authority(&mut file, cookie, &DisplayGate::number(label).to_string())?;
    file.rewind()?;
    socket::seal(&file, true)?;
    Ok(file)
}

fn prepare(source: io::Error) -> LinuxBackendError {
    match source.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotConnected | io::ErrorKind::InvalidInput => {
            LinuxBackendError::DisplayUnavailable { source }
        }
        _ => isolation(source),
    }
}

fn start(source: io::Error) -> LinuxBackendError {
    if source.kind() == io::ErrorKind::Unsupported {
        LinuxBackendError::DisplayHelperIncompatible
    } else {
        prepare(source)
    }
}

fn isolation(source: io::Error) -> LinuxBackendError {
    LinuxBackendError::DisplayIsolation { source }
}
