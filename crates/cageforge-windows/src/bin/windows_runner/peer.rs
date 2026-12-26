// SPDX-License-Identifier: Apache-2.0

//! Receive loopback connections in the setup-scoped AppContainer. The owner
//! authorizes each live socket before the receiver relays either direction.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::process::ExitCode;

use super::{
    AuthenticatedTransport, desktop::PrivateDesktop, package::Profile,
    process::ProcessAttributeList, token,
};
use crate::native_strings::{wide, wide_path};
use crate::runner_protocol::{RunnerMessage, read_frame, write_frame};

#[allow(unsafe_code)]
fn inherited_pipe(value: u64) -> io::Result<File> {
    use windows_sys::Win32::{
        Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT},
        Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    };
    let value = usize::try_from(value).map_err(io::Error::other)?;
    if value == 0 || value == usize::MAX {
        return Err(io::Error::other("invalid proxy pipe handle"));
    }
    let handle = value as *mut std::ffi::c_void;
    let mut flags = 0;
    if unsafe { GetHandleInformation(handle, &mut flags) } == 0
        || flags & HANDLE_FLAG_INHERIT == 0
        || unsafe { GetFileType(handle) } != FILE_TYPE_PIPE
    {
        return Err(io::Error::other("expected inherited proxy pipe"));
    }
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

fn port_valid(port: u16) -> bool {
    (40000..49152).contains(&port)
}

pub(super) fn run_receiver(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut arg = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .and_then(|v| v.parse::<u64>().ok())
    };
    let (Some(port), Some(commands), Some(events), None) = (arg(), arg(), arg(), args.next())
    else {
        return ExitCode::FAILURE;
    };
    let Ok(port) = u16::try_from(port) else {
        return ExitCode::FAILURE;
    };
    if !port_valid(port) || commands == events {
        return ExitCode::FAILURE;
    }
    let Ok(mut events) = inherited_pipe(events) else {
        return ExitCode::FAILURE;
    };
    match inherited_pipe(commands).and_then(|commands| receive(port, commands, &mut events)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            use crate::runner_protocol::{WindowsRunnerFailureCode, WindowsRunnerFailureStage};
            let failure = super::runner_failure(
                WindowsRunnerFailureStage::Process,
                WindowsRunnerFailureCode::ProxyPeer,
                error.raw_os_error().map(|e| e as u32),
                error.to_string(),
            );
            let _ = write_frame(&mut events, RunnerMessage::Failed { failure });
            ExitCode::FAILURE
        }
    }
}

#[allow(unsafe_code)]
fn listener(port: u16) -> io::Result<TcpListener> {
    use windows_sys::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError, setsockopt,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let _entered = runtime.enter();
    let socket = tokio::net::TcpSocket::new_v4()?;
    let exclusive = 1i32;
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const exclusive).cast(),
            size_of::<i32>() as i32,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    socket.bind((Ipv4Addr::LOCALHOST, port).into())?;
    let bound = socket.listen(128)?.into_std()?;
    bound.set_nonblocking(false)?;
    Ok(bound)
}

fn receive(port: u16, mut commands: File, events: &mut File) -> io::Result<()> {
    let listener = listener(port)?;
    write_frame(events, RunnerMessage::ProxyPeerListening { port }).map_err(io::Error::other)?;
    for client in listener.incoming() {
        let client = client?;
        let address = client.peer_addr()?;
        if address.ip() != Ipv4Addr::LOCALHOST {
            continue;
        }
        let remote_port = address.port();
        let (input, to_owner) = std::io::pipe()?;
        let (from_owner, output) = std::io::pipe()?;
        write_frame(
            events,
            RunnerMessage::ProxyPeerConnection {
                remote_port,
                input: input.as_raw_handle() as usize as u64,
                output: output.as_raw_handle() as usize as u64,
            },
        )
        .map_err(io::Error::other)?;
        let RunnerMessage::ProxyPeerVerdict {
            remote_port: echoed,
            allowed,
        } = read_frame(&mut commands).map_err(io::Error::other)?
        else {
            return Err(io::Error::other("unexpected proxy admission response"));
        };
        if echoed != remote_port {
            return Err(io::Error::other(
                "proxy admission response for another connection",
            ));
        }
        drop((input, output));
        if allowed {
            std::thread::Builder::new()
                .name("cageforge-peer-connection".into())
                .spawn(move || {
                    let _ = forward(client, to_owner, from_owner);
                })?;
        }
    }
    Ok(())
}

fn forward(
    mut socket: TcpStream,
    mut to_owner: std::io::PipeWriter,
    mut from_owner: std::io::PipeReader,
) -> io::Result<()> {
    let mut incoming = socket.try_clone()?;
    let reader = std::thread::Builder::new()
        .name("cageforge-peer-input".into())
        .spawn(move || -> io::Result<()> {
            let mut bytes = [0; 8192];
            loop {
                match incoming.read(&mut bytes) {
                    Ok(0) => return Ok(()),
                    Ok(n) => to_owner.write_all(&bytes[..n])?,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        })?;
    let result = io::copy(&mut from_owner, &mut socket);
    let _ = socket.shutdown(Shutdown::Both);
    reader
        .join()
        .map_err(|_| io::Error::other("proxy input thread panicked"))??;
    result.map(|_| ())
}

#[allow(unsafe_code)]
pub(super) fn supervise(
    transport: &mut AuthenticatedTransport,
    port: u16,
    job: u64,
    commands: u64,
    events: u64,
) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{GetLastError, HANDLE, WAIT_OBJECT_0},
        Security::{
            CreateWellKnownSid, SE_SID, SID_AND_ATTRIBUTES,
            WinCapabilityPrivateNetworkClientServerSid,
        },
        System::{
            SystemServices::SE_GROUP_ENABLED,
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
                EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, STARTUPINFOEXW,
                UpdateProcThreadAttribute, WaitForSingleObject,
            },
        },
    };
    if !port_valid(port) || commands == events || commands == job || events == job || job == 0 {
        return Err(io::Error::other("invalid proxy startup arguments"));
    }
    let command_pipe = inherited_pipe(commands)?;
    let event_pipe = inherited_pipe(events)?;
    let job = usize::try_from(job).map_err(io::Error::other)? as HANDLE;
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let sid = transport.account.sid();
    let base = token::open_base_token().map_err(io::Error::other)?;
    let logon = token::token_logon_sid(base.as_raw_handle()).map_err(io::Error::other)?;
    let desktop = PrivateDesktop::for_account(sid, &logon, &[]).map_err(io::Error::other)?;
    let (mut profile, _) = Profile::acquire_peer(port, sid).map_err(io::Error::other)?;
    let mut private = SE_SID::default();
    let mut size = size_of::<SE_SID>() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinCapabilityPrivateNetworkClientServerSid,
            std::ptr::null_mut(),
            (&raw mut private).cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut capabilities = [
        SID_AND_ATTRIBUTES {
            Sid: (&raw mut private).cast(),
            Attributes: SE_GROUP_ENABLED as u32,
        },
        desktop.capability(),
    ];
    let security = profile.capabilities(&mut capabilities);
    let mut attrs = ProcessAttributeList::new(3).map_err(io::Error::other)?;
    attrs
        .apply_handles([command_pipe.as_raw_handle(), event_pipe.as_raw_handle()])
        .map_err(io::Error::other)?;
    attrs
        .apply_job(job.as_raw_handle())
        .map_err(io::Error::other)?;
    if unsafe {
        UpdateProcThreadAttribute(
            attrs.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const security).cast(),
            size_of_val(&security),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop.startup_name().as_ptr() as _;
    startup.lpAttributeList = attrs.as_mut_ptr();
    let executable = std::env::current_exe()?;
    let working = wide_path(
        executable
            .parent()
            .ok_or_else(|| io::Error::other("missing runner directory"))?,
    );
    let exe = wide_path(&executable);
    // Explicit application name is authoritative. All remaining arguments are integers.
    let mut cmd = wide(&format!(
        "cageforge-windows-command-runner.exe --cageforge-proxy-peer {port} {commands} {events}"
    ));
    let env = account_environment(base.as_raw_handle())?;
    let mut pi = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessW(
            exe.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            env.as_ptr().cast(),
            working.as_ptr(),
            &startup.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };
    drop((command_pipe, event_pipe));
    profile
        .verify(process.as_raw_handle())
        .map_err(io::Error::other)?;
    write_frame(
        &mut transport.response,
        RunnerMessage::ProxyPeerSuspended {
            process_id: pi.dwProcessId,
            process_handle: process.as_raw_handle() as usize as u64,
        },
    )
    .map_err(io::Error::other)?;
    super::require_resume_confirmation(&mut transport.request, pi.dwProcessId)
        .map_err(|err| io::Error::other(err.detail))?;
    super::process::SpawnedProcess::resume_verified(thread).map_err(io::Error::other)?;
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut exit_code = 0;
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    profile.release().map_err(io::Error::other)?;
    if exit_code != 0 {
        return Err(io::Error::other(format!(
            "proxy receiver exited with native status {exit_code:#010x}"
        )));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn account_environment(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<Vec<u16>> {
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    struct Block(*mut std::ffi::c_void);
    impl Drop for Block {
        fn drop(&mut self) {
            unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }
    let mut ptr = std::ptr::null_mut();
    if unsafe { CreateEnvironmentBlock(&mut ptr, token, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _env = Block(ptr);
    let mut cursor = ptr.cast::<u16>();
    let mut result = Vec::new();
    let mut system_root = false;
    while unsafe { *cursor } != 0 {
        let start = cursor;
        while unsafe { *cursor } != 0 {
            cursor = unsafe { cursor.add(1) };
        }
        let line = unsafe { std::slice::from_raw_parts(start, cursor.offset_from(start) as usize) };
        if let Some(eq) = line.iter().position(|v| *v == b'=' as u16) {
            let name = String::from_utf16_lossy(&line[..eq]).to_ascii_uppercase();
            if matches!(
                name.as_str(),
                "APPDATA"
                    | "COMSPEC"
                    | "LOCALAPPDATA"
                    | "PATH"
                    | "PATHEXT"
                    | "PROGRAMDATA"
                    | "PROGRAMFILES"
                    | "PROGRAMFILES(X86)"
                    | "PROGRAMW6432"
                    | "SYSTEMDRIVE"
                    | "SYSTEMROOT"
                    | "TEMP"
                    | "TMP"
                    | "USERPROFILE"
                    | "WINDIR"
            ) {
                system_root |= name == "SYSTEMROOT";
                result.extend_from_slice(line);
                result.push(0);
            }
        }
        cursor = unsafe { cursor.add(1) };
    }
    if !system_root {
        return Err(io::Error::other(
            "offline account environment is missing SystemRoot",
        ));
    }
    result.push(0);
    Ok(result)
}
