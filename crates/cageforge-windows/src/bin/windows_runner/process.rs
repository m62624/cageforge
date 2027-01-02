// SPDX-License-Identifier: Apache-2.0

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use thiserror::Error;
use windows_sys::Win32::Foundation::{
    GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, SE_SID, SID_AND_ATTRIBUTES, WinCapabilityInternetClientSid,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute,
};

use crate::runner_protocol::{
    RunnerAccount, RunnerSpawnRequest, RunnerStandardHandles, STDERR_NAME, STDIN_NAME, STDOUT_NAME,
    WindowsRunnerFailureCode, WindowsRunnerFailureStage,
};

use super::{
    desktop::{PrivateDesktop, PrivateDesktopError},
    token::RestrictedPrimaryToken,
};

pub(super) struct SpawnedProcess {
    profile: super::package::Profile,
    process: OwnedHandle,
    process_id: u32,
    finished: bool,
    _desktop: PrivateDesktop,
    _environment: Option<super::security_environment::Environment>,
    _peer_profile: Option<super::package::Profile>,
}

struct PreparedStandardHandles {
    stdin: OwnedHandle,
    stdout: OwnedHandle,
    stderr: OwnedHandle,
}

pub(super) struct ProcessAttributeList {
    storage: Vec<usize>,
    handle_list: Vec<HANDLE>,
    job_list: Vec<HANDLE>,
    initialized: bool,
}

#[derive(Debug, Error)]
pub(super) enum ProcessStartError {
    #[error("suspended network client token: {0}")]
    NetworkToken(super::token::TokenHardeningError),
    #[error("process security environment {step} failed: {code:#x}")]
    SecurityEnvironment { step: &'static str, code: u32 },

    #[error("AppContainer operation {operation:?} failed: {code:#x}")]
    Package {
        operation: WindowsRunnerFailureCode,
        code: u32,
    },
    #[error("spawn request has no command")]
    EmptyCommand,
    #[error("spawn request {field} contains an embedded NUL")]
    EmbeddedNul { field: &'static str },
    #[error("spawn request environment block is not double-NUL terminated")]
    InvalidEnvironmentBlock,
    #[error("spawn request working directory is empty")]
    EmptyWorkingDirectory,
    #[error(transparent)]
    PrivateDesktop(#[from] PrivateDesktopError),
    #[error("parent-supplied Job Object handle is invalid")]
    InvalidJobHandle,
    #[error("parent-supplied {stream} handle does not fit the runner architecture")]
    StandardHandleWidth { stream: &'static str },
    #[error("parent-supplied {stream} handle is null or invalid")]
    InvalidStandardHandle { stream: &'static str },
    #[error("parent supplied the same runner handle for {first} and {second}")]
    DuplicateStandardHandle {
        first: &'static str,
        second: &'static str,
    },
    #[error("parent-supplied {stream} handle aliases the Job Object handle")]
    StandardHandleMatchesJob { stream: &'static str },
    #[error("failed to inspect parent-supplied {stream}: Windows error {code}")]
    StandardHandleInspect { stream: &'static str, code: u32 },
    #[error("parent-supplied {stream} is not marked inheritable")]
    StandardHandleNotInheritable { stream: &'static str },
    #[error("parent-supplied {stream} has unexpected handle flags {flags:#x}")]
    UnexpectedStandardHandleFlags { stream: &'static str, flags: u32 },
    #[error(
        "failed to mark parent-supplied {stream} inheritable for the explicit child list: Windows error {code}"
    )]
    StandardHandleInherit { stream: &'static str, code: u32 },
    #[error("failed to size the process attribute list: Windows error {code}")]
    AttributeListSize { code: u32 },
    #[error("failed to initialize the process attribute list: Windows error {code}")]
    AttributeListInitialize { code: u32 },
    #[error("failed to install the explicit standard-handle list: Windows error {code}")]
    HandleListApply { code: u32 },
    #[error("failed to install atomic Job Object assignment: Windows error {code}")]
    JobListApply { code: u32 },
    #[error("CreateProcessAsUserW failed: Windows error {code}")]
    ProcessCreate { code: u32 },
    #[error("Windows returned no process or thread handle for the child")]
    MissingProcessHandle,
    #[error("waiting for the restricted process failed: Windows error {code}")]
    ProcessWait { code: u32 },
    #[error("waiting for the restricted process returned unexpected status {result:#x}")]
    UnexpectedWait { result: u32 },
    #[error("reading the restricted process exit code failed: Windows error {code}")]
    ExitCodeRead { code: u32 },
}

impl SpawnedProcess {
    #[allow(unsafe_code)]
    pub(super) fn start_suspended(
        token: &RestrictedPrimaryToken,
        request: RunnerSpawnRequest,
        owner_sid: &str,
    ) -> Result<(Self, OwnedHandle), ProcessStartError> {
        validate_request(&request)?;
        let mut command_line = command_line(&request.command);
        command_line.push(0);
        let application = application_name(&request.command[0])?;
        let profile = super::package::Profile::acquire(&request.package_tag, token.user_sid())?;
        let mut working_directory = request.working_directory;
        working_directory.push(0);
        let desktop = PrivateDesktop::create(token)?;
        let sync_name = crate::named_capability::volume_sync_name(owner_sid);
        let volume_sync =
            crate::named_capability::NamedCapability::derive(&sync_name).map_err(|code| {
                ProcessStartError::Package {
                    operation: WindowsRunnerFailureCode::PackageAttribute,
                    code,
                }
            })?;
        let job_value =
            usize::try_from(request.job_handle).map_err(|_| ProcessStartError::InvalidJobHandle)?;
        let job_handle = job_value as *mut c_void;
        if job_handle.is_null() || job_handle == INVALID_HANDLE_VALUE {
            return Err(ProcessStartError::InvalidJobHandle);
        }
        let job = unsafe { OwnedHandle::from_raw_handle(job_handle as RawHandle) };
        if request.file_tags.len() > crate::runner_protocol::MAX_FILE_TAGS
            || request.file_tags.windows(2).any(|tags| tags[0] >= tags[1])
        {
            return Err(ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageAttribute,
                code: windows_sys::Win32::Foundation::ERROR_INVALID_DATA,
            });
        }
        // The native network policy requires at least one file capability.
        // Offline composite policies use their package SID instead.
        let file_tags = if request.file_tags.is_empty()
            && (request.proxy.is_some() || request.account == RunnerAccount::Online)
        {
            std::slice::from_ref(&request.package_tag)
        } else {
            &request.file_tags[..]
        };
        let files = file_tags
            .iter()
            .map(|tag| {
                crate::named_capability::NamedCapability::for_files(tag).map_err(|code| {
                    ProcessStartError::Package {
                        operation: WindowsRunnerFailureCode::PackageAttribute,
                        code,
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut peer_profile = None;
        let environment = if let Some(route) = &request.proxy {
            let (profile, peer_name) =
                super::package::Profile::acquire_peer(route.port, token.user_sid())?;
            peer_profile = Some(profile);
            Some(super::security_environment::Environment::new(
                &peer_name,
                route.port,
                desktop.capability_name(),
                file_tags,
                &sync_name,
            )?)
        } else if request.account == RunnerAccount::Online {
            Some(super::security_environment::Environment::direct(
                desktop.capability_name(),
                file_tags,
                &sync_name,
            )?)
        } else {
            None
        };
        let expected_package = environment
            .as_ref()
            .map(|environment| reference_package(environment, token, job.as_raw_handle(), &desktop))
            .transpose()?;
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = desktop.startup_name().as_ptr() as _;
        let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        {
            let standard = PreparedStandardHandles::new(request.standard_handles, job_value)?;
            let child_handles = standard.raw_handles();
            standard.mark_inheritable()?;
            let mut internet_sid = SE_SID::default();
            let mut capabilities = vec![desktop.capability(), volume_sync.entry()];
            if environment.is_none() {
                capabilities.extend(files.iter().map(|cap| cap.entry()));
            }
            if request.account == RunnerAccount::Online {
                let sid = (&raw mut internet_sid).cast();
                let mut size = size_of::<SE_SID>() as u32;
                if unsafe {
                    CreateWellKnownSid(
                        WinCapabilityInternetClientSid,
                        std::ptr::null_mut(),
                        sid,
                        &mut size,
                    )
                } == 0
                {
                    return Err(ProcessStartError::Package {
                        operation: WindowsRunnerFailureCode::PackageAttribute,
                        code: unsafe { GetLastError() },
                    });
                }
                capabilities.push(SID_AND_ATTRIBUTES {
                    Sid: sid,
                    Attributes: SE_GROUP_ENABLED as u32,
                });
            }
            let mut package = profile.capabilities(&mut capabilities);
            let mut attributes =
                ProcessAttributeList::new(if environment.is_some() { 4 } else { 3 })?;
            if let Some(environment) = &environment {
                environment.attach(attributes.as_mut_ptr())?;
            }
            if unsafe {
                UpdateProcThreadAttribute(attributes.as_mut_ptr(), 0,
                windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw mut package).cast(), size_of_val(&package), std::ptr::null_mut(), std::ptr::null())
            } == 0
            {
                return Err(ProcessStartError::Package {
                    operation: WindowsRunnerFailureCode::PackageAttribute,
                    code: unsafe { GetLastError() },
                });
            }
            attributes.apply_job(job.as_raw_handle())?;
            attributes.apply_handles(child_handles)?;
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = child_handles[0];
            startup.StartupInfo.hStdOutput = child_handles[1];
            startup.StartupInfo.hStdError = child_handles[2];
            startup.lpAttributeList = attributes.as_mut_ptr();
            if unsafe {
                CreateProcessAsUserW(
                    token.raw(),
                    application.as_ptr(),
                    command_line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    CREATE_NO_WINDOW
                        | CREATE_UNICODE_ENVIRONMENT
                        | EXTENDED_STARTUPINFO_PRESENT
                        | windows_sys::Win32::System::Threading::CREATE_SUSPENDED,
                    request.environment_block.as_ptr().cast(),
                    working_directory.as_ptr(),
                    &startup.StartupInfo,
                    &mut process,
                )
            } == 0
            {
                return Err(ProcessStartError::ProcessCreate {
                    code: unsafe { GetLastError() },
                });
            }
        }
        if process.hProcess.is_null() || process.hThread.is_null() || process.dwProcessId == 0 {
            if !process.hProcess.is_null() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(process.hProcess);
                }
            }
            if !process.hThread.is_null() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(process.hThread);
                }
            }
            return Err(ProcessStartError::MissingProcessHandle);
        }
        let process_handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess as RawHandle) };
        let thread = unsafe { OwnedHandle::from_raw_handle(process.hThread as RawHandle) };
        let child = Self {
            profile,
            process: process_handle,
            process_id: process.dwProcessId,
            finished: false,
            _desktop: desktop,
            _environment: environment,
            _peer_profile: peer_profile,
        };
        match (&request.proxy, expected_package) {
            (route, Some(expected)) => {
                let fail = |step, code| ProcessStartError::SecurityEnvironment { step, code };
                let raw = child.process.as_raw_handle();
                let actual = super::package::process_identity(raw)
                    .map_err(|code| fail("read client package SID", code))?;
                if actual != expected {
                    return Err(fail(
                        "unexpected suspended client package SID",
                        windows_sys::Win32::Foundation::ERROR_INVALID_DATA,
                    ));
                }
                super::token::verify_launch_token(
                    token,
                    raw,
                    Some(route.is_some()),
                    child._desktop.capability().Sid,
                    &files,
                    volume_sync.entry().Sid,
                )
                .map_err(ProcessStartError::NetworkToken)?;
                // The runner owns an assign-only handle. The parent verifies membership
                // using its own Job handle before it authorizes the suspended thread to run.
                if unsafe {
                    windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                        job.as_raw_handle(),
                        raw,
                    )
                } == 0
                {
                    return Err(fail("assign suspended client Job", unsafe {
                        GetLastError()
                    }));
                }
            }
            (None, None) => {
                let raw = child.process.as_raw_handle();
                child.profile.verify(raw)?;
                if !files.is_empty() {
                    super::token::verify_launch_token(
                        token,
                        raw,
                        None,
                        child._desktop.capability().Sid,
                        &files,
                        volume_sync.entry().Sid,
                    )
                    .map_err(ProcessStartError::NetworkToken)?;
                }
            }
            _ => {
                return Err(ProcessStartError::SecurityEnvironment {
                    step: "missing launch policy",
                    code: windows_sys::Win32::Foundation::ERROR_INVALID_DATA,
                });
            }
        }
        Ok((child, thread))
    }

    #[allow(unsafe_code)]
    pub(super) fn resume_verified(thread: OwnedHandle) -> Result<(), ProcessStartError> {
        let previous =
            unsafe { windows_sys::Win32::System::Threading::ResumeThread(thread.as_raw_handle()) };
        match previous {
            1 => Ok(()),
            u32::MAX => Err(ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageResume,
                code: unsafe { GetLastError() },
            }),
            _ => Err(ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageResume,
                code: windows_sys::Win32::Foundation::ERROR_INVALID_STATE,
            }),
        }
    }

    pub(super) const fn id(&self) -> u32 {
        self.process_id
    }

    #[allow(unsafe_code)]
    pub(super) fn wait(&mut self) -> Result<u32, ProcessStartError> {
        let wait = unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                self.process.as_raw_handle() as _,
                windows_sys::Win32::System::Threading::INFINITE,
            )
        };
        if wait == windows_sys::Win32::Foundation::WAIT_FAILED {
            return Err(ProcessStartError::ProcessWait {
                code: unsafe { GetLastError() },
            });
        }
        if wait != windows_sys::Win32::Foundation::WAIT_OBJECT_0 {
            return Err(ProcessStartError::UnexpectedWait { result: wait });
        }
        let mut exit_code = 0;
        if unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(
                self.process.as_raw_handle() as _,
                &mut exit_code,
            )
        } == 0
        {
            return Err(ProcessStartError::ExitCodeRead {
                code: unsafe { GetLastError() },
            });
        }
        self.finished = true;
        self.profile.release()?;
        Ok(exit_code)
    }
}

#[allow(unsafe_code)]
impl Drop for SpawnedProcess {
    fn drop(&mut self) {
        if !self.finished {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(
                    self.process.as_raw_handle() as _,
                    125,
                );
                windows_sys::Win32::System::Threading::WaitForSingleObject(
                    self.process.as_raw_handle() as _,
                    5_000,
                );
            }
        }
    }
}

impl PreparedStandardHandles {
    #[allow(unsafe_code)]
    fn new(handles: RunnerStandardHandles, job: usize) -> Result<Self, ProcessStartError> {
        let stdin = standard_handle_value(STDIN_NAME, handles.stdin)?;
        let stdout = standard_handle_value(STDOUT_NAME, handles.stdout)?;
        let stderr = standard_handle_value(STDERR_NAME, handles.stderr)?;
        reject_duplicate(STDIN_NAME, stdin, STDOUT_NAME, stdout)?;
        reject_duplicate(STDIN_NAME, stdin, STDERR_NAME, stderr)?;
        reject_duplicate(STDOUT_NAME, stdout, STDERR_NAME, stderr)?;
        for (stream, handle) in [
            (STDIN_NAME, stdin),
            (STDOUT_NAME, stdout),
            (STDERR_NAME, stderr),
        ] {
            if handle as usize == job {
                return Err(ProcessStartError::StandardHandleMatchesJob { stream });
            }
            validate_inheritable_handle(stream, handle)?;
        }
        Ok(Self {
            stdin: unsafe { OwnedHandle::from_raw_handle(stdin as RawHandle) },
            stdout: unsafe { OwnedHandle::from_raw_handle(stdout as RawHandle) },
            stderr: unsafe { OwnedHandle::from_raw_handle(stderr as RawHandle) },
        })
    }

    fn raw_handles(&self) -> [*mut c_void; 3] {
        [
            self.stdin.as_raw_handle(),
            self.stdout.as_raw_handle(),
            self.stderr.as_raw_handle(),
        ]
    }

    #[allow(unsafe_code)]
    fn mark_inheritable(&self) -> Result<(), ProcessStartError> {
        for (stream, handle) in [
            (STDIN_NAME, self.stdin.as_raw_handle()),
            (STDOUT_NAME, self.stdout.as_raw_handle()),
            (STDERR_NAME, self.stderr.as_raw_handle()),
        ] {
            if unsafe {
                SetHandleInformation(handle as _, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
            } == 0
            {
                return Err(ProcessStartError::StandardHandleInherit {
                    stream,
                    code: unsafe { GetLastError() },
                });
            }
        }
        Ok(())
    }
}

impl ProcessAttributeList {
    #[allow(unsafe_code)]
    pub(super) fn new(attribute_count: u32) -> Result<Self, ProcessStartError> {
        let mut bytes = 0usize;
        let first = unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), attribute_count, 0, &mut bytes)
        };
        if first != 0 || bytes == 0 {
            return Err(ProcessStartError::AttributeListSize {
                code: unsafe { GetLastError() },
            });
        }
        let words = bytes.div_ceil(size_of::<usize>());
        let mut list = Self {
            storage: vec![0usize; words],
            handle_list: Vec::new(),
            job_list: Vec::new(),
            initialized: false,
        };
        if unsafe {
            InitializeProcThreadAttributeList(list.as_mut_ptr(), attribute_count, 0, &mut bytes)
        } == 0
        {
            return Err(ProcessStartError::AttributeListInitialize {
                code: unsafe { GetLastError() },
            });
        }
        list.initialized = true;
        Ok(list)
    }

    #[allow(unsafe_code)]
    pub(super) fn apply_handles<const N: usize>(
        &mut self,
        handles: [*mut c_void; N],
    ) -> Result<(), ProcessStartError> {
        let (handle_list, handle_list_bytes) = self.store_handles(&handles);
        if unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handle_list,
                handle_list_bytes,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(ProcessStartError::HandleListApply {
                code: unsafe { GetLastError() },
            });
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn apply_job(&mut self, job: *mut c_void) -> Result<(), ProcessStartError> {
        let (job_list, job_list_bytes) = self.store_job(job);
        if unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                job_list,
                job_list_bytes,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(ProcessStartError::JobListApply {
                code: unsafe { GetLastError() },
            });
        }
        Ok(())
    }

    fn store_handles(&mut self, handles: &[*mut c_void]) -> (*const c_void, usize) {
        self.handle_list = handles.to_vec();
        (
            self.handle_list.as_ptr().cast(),
            std::mem::size_of_val(self.handle_list.as_slice()),
        )
    }

    fn store_job(&mut self, job: *mut c_void) -> (*const c_void, usize) {
        self.job_list = vec![job];
        (
            self.job_list.as_ptr().cast(),
            std::mem::size_of_val(self.job_list.as_slice()),
        )
    }

    pub(super) fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }
}

#[allow(unsafe_code)]
impl Drop for ProcessAttributeList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
        }
    }
}

#[allow(unsafe_code)]
impl ProcessStartError {
    pub(super) const fn stage(&self) -> WindowsRunnerFailureStage {
        match self {
            Self::NetworkToken(_) => WindowsRunnerFailureStage::Process,
            Self::SecurityEnvironment { .. } => WindowsRunnerFailureStage::Process,
            Self::InvalidJobHandle | Self::JobListApply { .. } => WindowsRunnerFailureStage::Job,
            Self::EmptyCommand
            | Self::EmbeddedNul { .. }
            | Self::InvalidEnvironmentBlock
            | Self::EmptyWorkingDirectory
            | Self::StandardHandleWidth { .. }
            | Self::InvalidStandardHandle { .. }
            | Self::DuplicateStandardHandle { .. }
            | Self::StandardHandleMatchesJob { .. }
            | Self::StandardHandleInspect { .. }
            | Self::StandardHandleNotInheritable { .. }
            | Self::UnexpectedStandardHandleFlags { .. }
            | Self::StandardHandleInherit { .. } => WindowsRunnerFailureStage::Request,
            Self::PrivateDesktop(_) | Self::Package { .. } => WindowsRunnerFailureStage::Process,
            Self::AttributeListSize { .. }
            | Self::AttributeListInitialize { .. }
            | Self::HandleListApply { .. }
            | Self::ProcessCreate { .. }
            | Self::MissingProcessHandle => WindowsRunnerFailureStage::Process,
            Self::ProcessWait { .. } | Self::UnexpectedWait { .. } | Self::ExitCodeRead { .. } => {
                WindowsRunnerFailureStage::Wait
            }
        }
    }

    pub(super) const fn failure_code(&self) -> WindowsRunnerFailureCode {
        match self {
            Self::NetworkToken(error) => error.failure_code(),
            Self::SecurityEnvironment { .. } => WindowsRunnerFailureCode::PackageAttribute,
            Self::EmptyCommand
            | Self::EmbeddedNul { .. }
            | Self::InvalidEnvironmentBlock
            | Self::EmptyWorkingDirectory => WindowsRunnerFailureCode::RequestField,
            Self::Package { operation, .. } => *operation,
            Self::PrivateDesktop(_) => WindowsRunnerFailureCode::PrivateDesktopPrepare,
            Self::InvalidJobHandle => WindowsRunnerFailureCode::JobHandleInvalid,
            Self::StandardHandleWidth { .. }
            | Self::InvalidStandardHandle { .. }
            | Self::DuplicateStandardHandle { .. }
            | Self::StandardHandleMatchesJob { .. }
            | Self::StandardHandleInspect { .. }
            | Self::StandardHandleNotInheritable { .. }
            | Self::UnexpectedStandardHandleFlags { .. }
            | Self::StandardHandleInherit { .. } => WindowsRunnerFailureCode::StandardStreamPrepare,
            Self::AttributeListSize { .. } | Self::AttributeListInitialize { .. } => {
                WindowsRunnerFailureCode::AttributeListCreate
            }
            Self::HandleListApply { .. } => WindowsRunnerFailureCode::HandleListApply,
            Self::JobListApply { .. } => WindowsRunnerFailureCode::JobListApply,
            Self::ProcessCreate { .. } | Self::MissingProcessHandle => {
                WindowsRunnerFailureCode::ProcessStart
            }
            Self::ProcessWait { .. } | Self::UnexpectedWait { .. } => {
                WindowsRunnerFailureCode::ProcessWait
            }
            Self::ExitCodeRead { .. } => WindowsRunnerFailureCode::ExitCodeRead,
        }
    }

    pub(super) const fn native_code(&self) -> Option<u32> {
        match self {
            Self::NetworkToken(error) => error.native_code(),
            Self::SecurityEnvironment { code, .. } => Some(*code),
            Self::StandardHandleInspect { code, .. }
            | Self::StandardHandleInherit { code, .. }
            | Self::AttributeListSize { code }
            | Self::AttributeListInitialize { code }
            | Self::HandleListApply { code }
            | Self::JobListApply { code }
            | Self::ProcessCreate { code }
            | Self::ProcessWait { code }
            | Self::ExitCodeRead { code } => Some(*code),
            Self::Package { code, .. } => Some(*code),
            Self::PrivateDesktop(error) => error.native_code(),
            Self::EmptyCommand
            | Self::EmbeddedNul { .. }
            | Self::InvalidEnvironmentBlock
            | Self::EmptyWorkingDirectory
            | Self::InvalidJobHandle
            | Self::StandardHandleWidth { .. }
            | Self::InvalidStandardHandle { .. }
            | Self::DuplicateStandardHandle { .. }
            | Self::StandardHandleMatchesJob { .. }
            | Self::StandardHandleNotInheritable { .. }
            | Self::UnexpectedStandardHandleFlags { .. }
            | Self::MissingProcessHandle
            | Self::UnexpectedWait { .. } => None,
        }
    }
}

#[allow(unsafe_code)]
fn reference_package(
    environment: &super::security_environment::Environment,
    token: &RestrictedPrimaryToken,
    job: HANDLE,
    desktop: &PrivateDesktop,
) -> Result<Vec<u8>, ProcessStartError> {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, TerminateProcess, WaitForSingleObject,
    };
    let mut directory = vec![0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if n == 0 || n >= directory.len() {
        return Err(ProcessStartError::SecurityEnvironment {
            step: "resolve trusted System32",
            code: unsafe { GetLastError() },
        });
    }
    directory.truncate(n);
    let mut image = directory.clone();
    image.extend(r"\cmd.exe".encode_utf16().chain([0]));
    directory.push(0);
    let mut attributes = ProcessAttributeList::new(2)?;
    attributes.apply_job(job)?;
    environment.attach(attributes.as_mut_ptr())?;
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as _;
    startup.StartupInfo.lpDesktop = desktop.startup_name().as_ptr() as _;
    startup.lpAttributeList = attributes.as_mut_ptr();
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        CreateProcessAsUserW(
            token.raw(),
            image.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            std::ptr::null(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut pi,
        )
    } == 0
    {
        return Err(ProcessStartError::SecurityEnvironment {
            step: "create suspended system witness",
            code: unsafe { GetLastError() },
        });
    }
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
    let _thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };
    let identity = super::package::process_identity(process.as_raw_handle());
    if unsafe { TerminateProcess(process.as_raw_handle(), 125) } == 0
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) } != 0
    {
        return Err(ProcessStartError::SecurityEnvironment {
            step: "terminate suspended witness",
            code: unsafe { GetLastError() },
        });
    }
    identity.map_err(|code| ProcessStartError::SecurityEnvironment {
        step: "read trusted witness package",
        code,
    })
}

fn standard_handle_value(
    stream: &'static str,
    value: u64,
) -> Result<*mut c_void, ProcessStartError> {
    let value =
        usize::try_from(value).map_err(|_| ProcessStartError::StandardHandleWidth { stream })?;
    let handle = value as *mut c_void;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(ProcessStartError::InvalidStandardHandle { stream })
    } else {
        Ok(handle)
    }
}

fn reject_duplicate(
    first: &'static str,
    first_handle: *mut c_void,
    second: &'static str,
    second_handle: *mut c_void,
) -> Result<(), ProcessStartError> {
    if first_handle == second_handle {
        Err(ProcessStartError::DuplicateStandardHandle { first, second })
    } else {
        Ok(())
    }
}

#[allow(unsafe_code)]
fn validate_inheritable_handle(
    stream: &'static str,
    handle: *mut c_void,
) -> Result<(), ProcessStartError> {
    let mut flags = 0;
    if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
        return Err(ProcessStartError::StandardHandleInspect {
            stream,
            code: unsafe { GetLastError() },
        });
    }
    if flags & HANDLE_FLAG_INHERIT == 0 {
        return Err(ProcessStartError::StandardHandleNotInheritable { stream });
    }
    if flags != HANDLE_FLAG_INHERIT {
        return Err(ProcessStartError::UnexpectedStandardHandleFlags { stream, flags });
    }
    Ok(())
}

fn validate_request(request: &RunnerSpawnRequest) -> Result<(), ProcessStartError> {
    if request.command.is_empty() || request.command[0].is_empty() {
        return Err(ProcessStartError::EmptyCommand);
    }
    if request.command.iter().any(|argument| argument.contains(&0)) {
        return Err(ProcessStartError::EmbeddedNul { field: "command" });
    }
    if request.working_directory.is_empty() {
        return Err(ProcessStartError::EmptyWorkingDirectory);
    }
    if request.working_directory.contains(&0) {
        return Err(ProcessStartError::EmbeddedNul {
            field: "working directory",
        });
    }
    if request.environment_block.len() < 2 || !request.environment_block.ends_with(&[0, 0]) {
        return Err(ProcessStartError::InvalidEnvironmentBlock);
    }
    Ok(())
}

// CreateProcessAsUserW does not search PATH for lpApplicationName. Bind
// just the bare interpreter name to the OS copy. Keep the reviewed argv
// and every explicitly selected path intact.
fn application_name(program: &[u16]) -> Result<Vec<u16>, ProcessStartError> {
    use std::os::windows::ffi::OsStrExt;

    let mut application = if is_cmd_name(program) {
        crate::cmd::system_cmd()
            .map_err(|code| ProcessStartError::ProcessCreate { code })?
            .encode_wide()
            .collect()
    } else {
        program.to_vec()
    };
    application.push(0);
    Ok(application)
}

fn command_line(arguments: &[Vec<u16>]) -> Vec<u16> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let mut result = Vec::new();
    // CreateProcessAsUserW receives cmd.exe as lpApplicationName.  Unlike a
    // normal C runtime executable, the command interpreter treats the raw
    // command line as its own syntax and expects /c (and the command) there,
    // not a duplicated executable token.  Microsoft documents this form for
    // launching the command interpreter with an explicit application name.
    let first_argument = usize::from(
        arguments
            .first()
            .is_some_and(|argument| is_command_interpreter(argument)),
    );
    if first_argument == 1 {
        let program = OsString::from_wide(&arguments[0]);
        let args = arguments[1..]
            .iter()
            .map(|s| OsString::from_wide(s))
            .collect::<Vec<_>>();
        if let Some(tail) = crate::cmd::literal_tail(&program, &args) {
            return tail.encode_utf16().collect();
        }
    }
    for (index, argument) in arguments.iter().enumerate().skip(first_argument) {
        if index != first_argument {
            result.push(b' ' as u16);
        }
        quote_argument(argument, &mut result);
    }
    result
}

fn is_command_interpreter(program: &[u16]) -> bool {
    let name_start = program
        .iter()
        .rposition(|unit| *unit == b'\\' as u16 || *unit == b'/' as u16)
        .map_or(0, |index| index + 1);
    is_cmd_name(&program[name_start..])
}

fn is_cmd_name(name: &[u16]) -> bool {
    name.len() == 7
        && name.iter().zip(b"cmd.exe").all(|(unit, expected)| {
            (*unit <= u8::MAX as u16) && (*unit as u8).eq_ignore_ascii_case(expected)
        })
}

fn quote_argument(argument: &[u16], output: &mut Vec<u16>) {
    let quote = b'"' as u16;
    let slash = b'\\' as u16;
    let needs_quotes = argument.is_empty()
        || argument
            .iter()
            .any(|unit| matches!(*unit, 0x09 | 0x20 | 0x22));
    if !needs_quotes {
        output.extend_from_slice(argument);
        return;
    }
    output.push(quote);
    let mut slashes = 0usize;
    for unit in argument.iter().copied() {
        if unit == slash {
            slashes += 1;
        } else if unit == quote {
            output.extend(std::iter::repeat_n(slash, slashes * 2 + 1));
            output.push(quote);
            slashes = 0;
        } else {
            output.extend(std::iter::repeat_n(slash, slashes));
            output.push(unit);
            slashes = 0;
        }
    }
    output.extend(std::iter::repeat_n(slash, slashes * 2));
    output.push(quote);
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;

    use super::{
        ProcessAttributeList, ProcessStartError, command_line, reject_duplicate,
        standard_handle_value,
    };

    #[test]
    fn process_attributes_retain_their_own_backing_arrays() {
        let source_handles = [
            0x101usize as *mut c_void,
            0x102usize as *mut c_void,
            0x103usize as *mut c_void,
        ];
        let job = 0x201usize as *mut c_void;
        let mut attributes = ProcessAttributeList {
            storage: Vec::new(),
            handle_list: Vec::new(),
            job_list: Vec::new(),
            initialized: false,
        };

        let (handle_list, handle_bytes) = attributes.store_handles(&source_handles);
        let (job_list, job_bytes) = attributes.store_job(job);

        assert_ne!(handle_list, source_handles.as_ptr().cast());
        assert_eq!(handle_list, attributes.handle_list.as_ptr().cast());
        assert_eq!(attributes.handle_list, source_handles);
        assert_eq!(handle_bytes, std::mem::size_of_val(&source_handles));
        assert_eq!(job_list, attributes.job_list.as_ptr().cast());
        assert_eq!(attributes.job_list, [job]);
        assert_eq!(job_bytes, std::mem::size_of::<*mut c_void>());
    }

    #[test]
    fn command_line_uses_windows_backslash_quote_rules() {
        let arguments = [
            r"C:\Program Files\tool.exe".encode_utf16().collect(),
            r#"plain\"quoted"#.encode_utf16().collect(),
            r"ends with\\".encode_utf16().collect(),
            Vec::new(),
        ];
        let actual = String::from_utf16(&command_line(&arguments)).expect("valid UTF-16");

        assert_eq!(
            actual,
            r#""C:\Program Files\tool.exe" "plain\\\"quoted" "ends with\\\\" """#
        );
    }

    #[test]
    fn only_the_bare_cmd_exe_name_selects_the_system_interpreter() {
        use std::os::windows::ffi::OsStrExt;

        let system = crate::cmd::system_cmd().unwrap();
        assert!(std::path::Path::new(&system).is_absolute());
        let expected: Vec<_> = system.encode_wide().chain([0]).collect();
        for bare in ["cmd.exe", "CMD.EXE", "Cmd.Exe"] {
            let name: Vec<_> = bare.encode_utf16().collect();
            assert_eq!(super::application_name(&name).unwrap(), expected);
        }
        for other in [
            "cmd",
            "other.exe",
            r".\cmd.exe",
            r"C:\project\cmd.exe",
            "tools/cmd.exe",
        ] {
            let name: Vec<_> = other.encode_utf16().collect();
            let unchanged: Vec<_> = other.encode_utf16().chain([0]).collect();
            assert_eq!(super::application_name(&name).unwrap(), unchanged);
        }
    }

    #[test]
    fn command_interpreter_line_omits_the_explicit_application_token() {
        let arguments = [
            r"C:\Windows\System32\cmd.exe".encode_utf16().collect(),
            "/d".encode_utf16().collect(),
            "/c".encode_utf16().collect(),
            "echo".encode_utf16().collect(),
            "cageforge-windows-smoke".encode_utf16().collect(),
        ];
        let actual = String::from_utf16(&command_line(&arguments)).expect("valid UTF-16");

        assert_eq!(actual, "/d /c echo cageforge-windows-smoke");
    }

    #[test]
    fn standard_handle_values_reject_null_invalid_and_aliases_before_ownership() {
        assert!(matches!(
            standard_handle_value("stdin", 0),
            Err(ProcessStartError::InvalidStandardHandle { stream: "stdin" })
        ));
        assert!(matches!(
            reject_duplicate(
                "stdin",
                0x1234usize as *mut c_void,
                "stdout",
                0x1234usize as *mut c_void,
            ),
            Err(ProcessStartError::DuplicateStandardHandle {
                first: "stdin",
                second: "stdout"
            })
        ));
    }
}
