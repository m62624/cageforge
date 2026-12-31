// SPDX-License-Identifier: Apache-2.0

//! Launch the pinned MXC receiver and broker with separate identities and Jobs.
//! The receiver lives in an AppContainer. Each trusted broker runs as the
//! owner and creates one SDK ProcessContainer inside its own lifetime Job.

use super::attribution;
use crate::account_identity::proxy_peer_profile;
use crate::native_strings::{wide, wide_path};
use crate::runner::parent::{BoundaryTerminator, ParentJob};
use crate::setup::{WindowsSetupDetails, verification::PinnedRunnerResources};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE, SetHandleInformation,
    },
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
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        SystemInformation::GetSystemWindowsDirectoryW,
        SystemServices::SE_GROUP_ENABLED,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            UpdateProcThreadAttribute,
        },
    },
};

pub(super) struct Launch {
    // Stop the Job before releasing the profile.
    pub(super) boundary: Arc<BoundaryTerminator>,
    _profile: Registration,
}

enum Role<'a> {
    Receiver {
        port: u16,
        security: &'a SECURITY_CAPABILITIES,
        expected: &'a str,
    },
    Broker {
        inherit_stdio: bool,
    },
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
    unsafe fn add<T: ?Sized>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                attribute as usize,
                std::ptr::from_ref(value).cast(),
                size_of_val(value),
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
    let (boundary, process) = start_pinned(
        resources,
        commands,
        events,
        Role::Receiver {
            port,
            security: &security,
            expected: &expected,
        },
    )?;
    Ok((
        Launch {
            boundary,
            _profile: registration,
        },
        process,
    ))
}

pub(crate) fn start_broker(
    resources: &PinnedRunnerResources,
    commands: io::PipeReader,
    events: io::PipeWriter,
    inherit_stdio: bool,
) -> io::Result<(Arc<BoundaryTerminator>, OwnedHandle)> {
    start_pinned(resources, commands, events, Role::Broker { inherit_stdio })
}

#[allow(unsafe_code)]
fn start_pinned(
    resources: &PinnedRunnerResources,
    commands: io::PipeReader,
    events: io::PipeWriter,
    role: Role<'_>,
) -> io::Result<(Arc<BoundaryTerminator>, OwnedHandle)> {
    let (job, mode) = match role {
        Role::Receiver { port, .. } => (ParentJob::new(), format!("--cageforge-proxy-peer {port}")),
        Role::Broker { .. } => (
            ParentJob::for_mxc_broker(),
            "--cageforge-mxc-broker-v1".to_owned(),
        ),
    };
    let job = job.map_err(io::Error::other)?;
    let exe = resources.command_runner_path();
    let directory = wide_path(
        exe.parent()
            .ok_or_else(|| io::Error::other("missing runner directory"))?,
    );
    let executable = wide_path(exe);
    let controls = [commands.as_raw_handle(), events.as_raw_handle()];
    let jobs = [job.as_raw_handle()];
    let mut command = wide(&format!(
        "cageforge-windows-command-runner.exe {mode} {} {}",
        controls[0] as usize, controls[1] as usize
    ));
    let env = environment(matches!(role, Role::Broker { .. }))?;
    let mut handles = controls.to_vec();
    let mut flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Keep private duplicates alive through creation. Never change inheritance
    // on the host application's own standard handles.
    let stdio = if matches!(
        role,
        Role::Broker {
            inherit_stdio: true
        }
    ) {
        let streams = [
            duplicate_stdio(STD_INPUT_HANDLE)?,
            duplicate_stdio(STD_OUTPUT_HANDLE)?,
            duplicate_stdio(STD_ERROR_HANDLE)?,
        ];
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = streams[0].as_raw_handle();
        startup.StartupInfo.hStdOutput = streams[1].as_raw_handle();
        startup.StartupInfo.hStdError = streams[2].as_raw_handle();
        handles.extend(streams.iter().map(AsRawHandle::as_raw_handle));
        Some(streams)
    } else {
        flags |= CREATE_NO_WINDOW;
        None
    };
    let mut attributes = Attributes::new()?;
    let mut info = PROCESS_INFORMATION::default();
    // Install the Job before the first instruction. Neither the Job nor the
    // host ends of the control pipes appear in the inheritance list.
    unsafe {
        if let Role::Receiver { security, .. } = role {
            attributes.add(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, security)?;
        }
        attributes.add(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.add(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_slice())?;
        startup.lpAttributeList = attributes.0.as_mut_ptr().cast();
        for handle in controls {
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
            flags,
            env.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    drop((attributes, stdio, commands, events));
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    let boundary = BoundaryTerminator::new(job, &process).map_err(io::Error::other)?;
    boundary
        .verify_held_process(&process, info.dwProcessId)
        .map_err(io::Error::other)?;
    if let Role::Receiver { expected, .. } = role
        && attribution::package_for_process(&process).map_err(io::Error::other)? != expected
    {
        return Err(io::Error::other("unexpected MXC receiver identity"));
    }
    if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
        return Err(io::Error::other("cannot resume the verified MXC runner"));
    }
    Ok((Arc::new(boundary), process))
}

#[allow(unsafe_code)]
fn duplicate_stdio(kind: u32) -> io::Result<OwnedHandle> {
    let source = unsafe { GetStdHandle(kind) };
    if source.is_null() || source == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("missing standard handle for MXC"));
    }
    let current = unsafe { GetCurrentProcess() };
    let mut handle = null_mut();
    if unsafe {
        DuplicateHandle(
            current,
            source,
            current,
            &mut handle,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DuplicateHandle returned a new owned handle on success.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

// The broker receives the command's environment only as SDK request data.
// Derive its own bootstrap environment from Windows and the current account.
#[allow(unsafe_code)]
fn environment(broker: bool) -> io::Result<Vec<u16>> {
    use crate::setup::state_path::known_directory;
    use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_Profile};

    let mut root = [0u16; 512];
    let length =
        unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if length == 0 || length >= root.len() {
        return Err(io::Error::other("cannot resolve the Windows directory"));
    }
    let root = std::path::PathBuf::from(std::ffi::OsString::from_wide(&root[..length]));
    let local = known_directory(&FOLDERID_LocalAppData).map_err(io::Error::from_raw_os_error)?;
    let mut env = Vec::new();
    let mut push = |name: &str, path: &std::path::Path| {
        env.extend(name.encode_utf16());
        env.extend(path.as_os_str().encode_wide());
        env.push(0);
    };
    push("LOCALAPPDATA=", &local);
    if broker {
        push("PATH=", &root.join("System32"));
    }
    push("SystemRoot=", &root);
    if broker {
        let profile = known_directory(&FOLDERID_Profile).map_err(io::Error::from_raw_os_error)?;
        let temp = local.join("Temp");
        push("TEMP=", &temp);
        push("TMP=", &temp);
        push("USERPROFILE=", &profile);
        push("WINDIR=", &root);
    }
    env.push(0);
    Ok(env)
}
