// SPDX-License-Identifier: Apache-2.0

//! Owner-side MXC broker. The parent created us in a fresh Job. Both control
//! handles stay outside the ProcessContainer, including with inherited stdio.

use crate::mxc_launch::{Launch, Reply, receive, send};
use mxc_sdk::v1;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::ExitCode;
use windows_sys::Win32::{
    Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation},
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
};

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let parse = |arg: Option<OsString>| arg?.to_str()?.parse::<usize>().ok().filter(|v| *v != 0);
    let (Some(input), Some(output), None) = (parse(args.next()), parse(args.next()), args.next())
    else {
        return ExitCode::FAILURE;
    };
    if input == output {
        return ExitCode::FAILURE;
    }
    let (Ok(mut input), Ok(mut output)) = (control(input), control(output)) else {
        return ExitCode::FAILURE;
    };
    match launch(&mut input, &mut output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = send(&mut output, &Reply::Failed);
            ExitCode::FAILURE
        }
    }
}

#[allow(unsafe_code)]
fn control(value: usize) -> io::Result<File> {
    let raw = value as *mut _;
    // SAFETY: validate each distinct inherited pipe before taking ownership.
    unsafe {
        if GetFileType(raw) != FILE_TYPE_PIPE
            || SetHandleInformation(raw, HANDLE_FLAG_INHERIT, 0) == 0
        {
            return Err(io::Error::other("Invalid MXC control pipe"));
        }
        Ok(File::from_raw_handle(raw))
    }
}

fn launch(input: &mut File, output: &mut File) -> io::Result<()> {
    let launch: Launch = receive(input)?;
    if launch.proxy.is_none() {
        return Err(io::Error::other("Missing MXC receiver"));
    }
    let native = launch.native(false);
    if !crate::mxc_launch::probe(&native).map_err(io::Error::other)? {
        return Err(io::Error::other("MXC enforcement unavailable"));
    }
    let mut options = v1::SpawnExtendedOptions::default();
    if launch.inherit {
        options.stdio = v1::SpawnStdio::Inherit
    }
    let mut process = v1::spawn_with_extended_options(native, options).map_err(io::Error::other)?;
    let result = handoff_and_wait(&mut process, &launch, input, output);
    if result.is_err() {
        let _ = process.kill();
        let _ = process.wait();
    }
    let reply = match result? {
        v1::WaitResult::Exited(code) => Reply::Exited(code),
        v1::WaitResult::TimedOut => Reply::TimedOut,
    };
    send(output, &reply)
}

fn handoff_and_wait(
    process: &mut v1::MxcProcess,
    launch: &Launch,
    input: &mut File,
    output: &mut File,
) -> io::Result<v1::WaitResult> {
    if !process.warnings().is_empty() {
        return Err(io::Error::other("Unexpected MXC warning"));
    }
    let endpoints = if launch.inherit {
        None
    } else {
        Some(
            process
                .take_native_stdio()?
                .ok_or_else(|| io::Error::other("Missing MXC pipes"))?,
        )
    };
    let handle = |pipe: &Option<OwnedHandle>| {
        pipe.as_ref()
            .map(|p| p.as_raw_handle() as usize as u64)
            .ok_or_else(|| io::Error::other("Missing stream"))
    };
    let pipes = match &endpoints {
        None => None,
        Some(p) => Some([handle(&p.stdin)?, handle(&p.stdout)?, handle(&p.stderr)?]),
    };
    send(
        output,
        &Reply::Started {
            pid: process.id(),
            pipes,
        },
    )?;
    // Keep the SDK process pinned. Release pipe copies as soon as the
    // owner acknowledges them so that closing its stdin really delivers EOF.
    let acknowledge = move || {
        let accepted = receive::<bool>(input)?;
        drop(endpoints);
        if !accepted {
            return Err(io::Error::other("MXC registration failed"));
        }
        Ok(())
    };
    if launch.timeout_ms.is_none() {
        acknowledge()?;
        return process.wait();
    }
    // The SDK starts its timer inside wait(). A slow owner must not extend
    // the command deadline while registering the route or copying handles.
    std::thread::scope(|scope| {
        let ack = std::thread::Builder::new()
            .name("cageforge-mxc-ack".into())
            .spawn_scoped(scope, acknowledge)?;
        let result = process.wait();
        ack.join()
            .map_err(|_| io::Error::other("MXC handoff stopped"))??;
        result
    })
}
