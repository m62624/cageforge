// SPDX-License-Identifier: Apache-2.0

//! Windows can block a named peer in a different logon account. Start only the
//! pinned receiver in the owner's AppContainer. The SDK client stays separate.
//! The receiver has no gateway key and cannot authorize a connection.

use super::attribution;
use crate::account_identity::proxy_peer_profile;
use crate::native_strings::{wide, wide_path};
use crate::runner::parent::{BoundaryTerminator, ParentJob};
use crate::setup::{WindowsSetupDetails, verification::PinnedRunnerResources};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, HANDLE_FLAG_INHERIT, SetHandleInformation},
    Security::{
        CreateWellKnownSid, FreeSid,
        Isolation::{
            CreateAppContainerProfile, DeleteAppContainerProfile,
            DeriveAppContainerSidFromAppContainerName,
        },
        SE_SID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
        WinCapabilityPrivateNetworkClientServerSid,
    },
    System::{
        SystemInformation::GetSystemWindowsDirectoryW,
        SystemServices::SE_GROUP_ENABLED,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
            InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW, UpdateProcThreadAttribute,
        },
    },
};

pub(super) struct Launch {
    // Stop the Job before releasing the profile.
    pub(super) boundary: Arc<BoundaryTerminator>,
    _profile: Registration,
}

struct Registration(Option<Vec<u16>>);

struct Sid(*mut std::ffi::c_void);

struct Attributes(Vec<usize>);

impl Registration {
    #[allow(unsafe_code)]
    fn create(name: &str) -> io::Result<(Self, Sid)> {
        let name = wide(name);
        let mut sid = null_mut();
        let mut status = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        let created = status == 0;
        // Never remove a pre-existing profile, including one held by another client.
        if status == windows::core::HRESULT::from_win32(ERROR_ALREADY_EXISTS).0 {
            status = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        }
        if status < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "MXC receiver profile failed ({status:#x})"
            )));
        }
        Ok((Self(created.then_some(name)), Sid(sid)))
    }
}

#[allow(unsafe_code)]
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(name) = &self.0 {
            unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        }
    }
}

#[allow(unsafe_code)]
impl Drop for Sid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

#[allow(unsafe_code)]
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut bytes = 0;
        if unsafe { InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut bytes) } != 0
            || bytes == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut words = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        if unsafe { InitializeProcThreadAttributeList(words.as_mut_ptr().cast(), 3, 0, &mut bytes) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(words))
    }

    // All attribute backing storage must outlive the list and CreateProcessW.
    unsafe fn add<T>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                attribute as usize,
                std::ptr::from_ref(value).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) }
    }
}

#[allow(unsafe_code)]
pub(super) fn start(
    setup: &WindowsSetupDetails,
    resources: &PinnedRunnerResources,
    port: u16,
    commands: io::PipeReader,
    events: io::PipeWriter,
) -> io::Result<(Launch, OwnedHandle)> {
    let name = proxy_peer_profile(setup.owner_sid(), port);
    let expected = crate::peer_firewall::package_sid(&name).map_err(io::Error::other)?;
    let (registration, sid) = Registration::create(&name)?;
    let job = ParentJob::new().map_err(io::Error::other)?;
    let mut private = SE_SID::default();
    let mut size = size_of::<SE_SID>() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinCapabilityPrivateNetworkClientServerSid,
            null_mut(),
            (&raw mut private).cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut capability = SID_AND_ATTRIBUTES {
        Sid: (&raw mut private).cast(),
        Attributes: SE_GROUP_ENABLED as u32,
    };
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: &raw mut capability,
        CapabilityCount: 1,
        Reserved: 0,
    };
    let exe = resources.command_runner_path();
    let directory = wide_path(
        exe.parent()
            .ok_or_else(|| io::Error::other("missing receiver directory"))?,
    );
    let executable = wide_path(exe);
    let handles = [commands.as_raw_handle(), events.as_raw_handle()];
    let jobs = [job.as_raw_handle()];
    let mut command = wide(&format!(
        "cageforge-windows-command-runner.exe --cageforge-proxy-peer {port} {} {}",
        handles[0] as usize, handles[1] as usize
    ));
    let mut root = [0u16; 512];
    let length =
        unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if length == 0 || length >= root.len() {
        return Err(io::Error::other("cannot resolve the Windows directory"));
    }
    // Windows needs LOCALAPPDATA to initialize an AppContainer. Resolve it
    // for the owner, without inheriting the caller's environment or grants.
    let local = crate::setup::state_path::known_directory(
        &windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData,
    )
    .map_err(io::Error::from_raw_os_error)?;
    let mut env: Vec<_> = "LOCALAPPDATA=".encode_utf16().collect();
    env.extend(local.as_os_str().encode_wide());
    env.push(0);
    env.extend("SystemRoot=".encode_utf16());
    env.extend_from_slice(&root[..length]);
    env.extend([0, 0]);
    let mut attributes = Attributes::new()?;
    let mut info = PROCESS_INFORMATION::default();
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // The Job is assigned atomically. Only the two control pipe ends cross
    // the boundary, never the Job handle or the caller's standard streams.
    unsafe {
        attributes.add(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &security)?;
        attributes.add(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.add(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        startup.lpAttributeList = attributes.0.as_mut_ptr().cast();
        for handle in handles {
            if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if CreateProcessW(
            executable.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            env.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    drop((commands, events));
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    let boundary = BoundaryTerminator::new(job, &process).map_err(io::Error::other)?;
    boundary
        .verify_held_process(&process, info.dwProcessId)
        .map_err(io::Error::other)?;
    if attribution::package_for_process(&process).map_err(io::Error::other)? != expected {
        return Err(io::Error::other("unexpected MXC receiver identity"));
    }
    if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
        return Err(io::Error::other("cannot resume the verified MXC receiver"));
    }
    Ok((
        Launch {
            boundary: Arc::new(boundary),
            _profile: registration,
        },
        process,
    ))
}
