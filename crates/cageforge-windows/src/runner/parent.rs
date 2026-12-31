// SPDX-License-Identifier: Apache-2.0

//! Trusted parent-side ownership for Windows runner resources.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, GetLastError, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::SystemServices::{
    JOB_OBJECT_ASSIGN_PROCESS, JOB_OBJECT_UILIMIT_ALL,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    TerminateProcess, WaitForSingleObject,
};

pub(crate) struct BoundaryTerminator {
    job: Mutex<Option<ParentJob>>,
    runner_process: OwnedHandle,
}

#[derive(Debug, Error)]
pub(crate) enum ParentBoundaryError {
    #[error(transparent)]
    Job(#[from] ParentJobError),
    #[error("failed to duplicate the runner process boundary: Windows error {code}")]
    RunnerDuplicate { code: u32 },
    #[error("Windows returned an invalid duplicated runner process handle")]
    InvalidRunnerDuplicate,
    #[error("the Windows process-boundary state lock was poisoned")]
    StatePoisoned,
    #[error("failed to terminate the authenticated command runner: Windows error {code}")]
    RunnerTerminate { code: u32 },
    #[error("waiting for the authenticated command runner failed: Windows error {code}")]
    RunnerWait { code: u32 },
    #[error("waiting for the authenticated command runner returned unexpected status {result:#x}")]
    RunnerWaitUnexpected { result: u32 },
    #[error("the authenticated command runner did not terminate within the safety deadline")]
    RunnerTerminationTimeout,
    #[error("failed to read the authenticated command-runner exit code: Windows error {code}")]
    RunnerExitCode { code: u32 },
    #[error("failed to open reported sandbox process {process_id}: Windows error {code}")]
    ChildProcessOpen { process_id: u32, code: u32 },
    #[error(
        "failed to verify Job Object membership for sandbox process {process_id}: Windows error {code}"
    )]
    ChildJobQuery { process_id: u32, code: u32 },
    #[error("reported sandbox process {process_id} is not a member of the parent-owned Job Object")]
    ChildOutsideJob { process_id: u32 },
}

pub(crate) struct ParentJob {
    handle: OwnedHandle,
}

#[derive(Debug, Error)]
pub(crate) enum ParentJobError {
    #[error("failed to create the Windows Job Object: Windows error {code}")]
    Create { code: u32 },
    #[error("failed to enable Job Object kill-on-close: Windows error {code}")]
    Configure { code: u32 },
    #[error("failed to enable Job Object user-interface isolation: Windows error {code}")]
    UiConfigure { code: u32 },
    #[error("failed to read back Job Object limits: Windows error {code}")]
    ReadBack { code: u32 },
    #[error("failed to read back Job Object user-interface isolation: Windows error {code}")]
    UiReadBack { code: u32 },
    #[error("Job Object read-back did not contain exactly kill-on-close")]
    LimitMismatch,
    #[error("Job Object read-back did not contain every user-interface isolation limit")]
    UiLimitMismatch,
    #[error(
        "failed to duplicate assign-only Job Object authority into the runner: Windows error {code}"
    )]
    DuplicateAssignOnly { code: u32 },
    #[error("Windows returned an invalid duplicated Job Object handle")]
    InvalidDuplicate,
    #[error("failed to terminate the complete Windows Job Object: Windows error {code}")]
    Terminate { code: u32 },
    #[error("failed to read active Windows Job Object processes: Windows error {code}")]
    ActiveProcessRead { code: u32 },
    #[error("Windows returned a truncated Job Object accounting record")]
    ActiveProcessReadBack,
    #[error(
        "the terminated Windows Job Object still contains {active_processes} active processes after the safety deadline"
    )]
    TerminationTimeout { active_processes: u32 },
}

#[derive(Debug, Error)]
pub(crate) enum RunnerHandleDuplicateError {
    #[error(
        "failed to duplicate a standard handle into the authenticated runner: Windows error {code}"
    )]
    Duplicate { code: u32 },
    #[error("Windows returned an invalid standard handle duplicated into the authenticated runner")]
    InvalidDuplicate,
}

impl BoundaryTerminator {
    #[allow(unsafe_code)]
    pub(crate) fn trace_query_job(&self) -> std::io::Result<OwnedHandle> {
        let guard = self
            .job
            .lock()
            .map_err(|_| std::io::Error::other("job lock poisoned"))?;
        let job = guard
            .as_ref()
            .ok_or_else(|| std::io::Error::other("job has ended"))?;
        let mut duplicate = std::ptr::null_mut();
        let current = unsafe { GetCurrentProcess() };
        if unsafe {
            DuplicateHandle(
                current,
                job.handle.as_raw_handle(),
                current,
                &mut duplicate,
                windows_sys::Win32::System::SystemServices::JOB_OBJECT_QUERY,
                0,
                0,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
    }

    #[allow(unsafe_code)]
    pub(crate) fn new(
        job: ParentJob,
        runner_process: &OwnedHandle,
    ) -> Result<Self, ParentBoundaryError> {
        let mut duplicate = std::ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                runner_process.as_raw_handle() as _,
                GetCurrentProcess(),
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(ParentBoundaryError::RunnerDuplicate {
                code: unsafe { GetLastError() },
            });
        }
        if duplicate.is_null() {
            return Err(ParentBoundaryError::InvalidRunnerDuplicate);
        }
        Ok(Self {
            job: Mutex::new(Some(job)),
            runner_process: unsafe { OwnedHandle::from_raw_handle(duplicate as RawHandle) },
        })
    }

    // Only an exclusively owned runner can leave the idle slot. An old
    // watchdog or process owner must never be able to signal the next Job.
    pub(super) fn renew_job(&mut self) -> Result<u64, ParentBoundaryError> {
        let job = ParentJob::new()?;
        let handle = job.duplicate_assign_only_into(self.runner_process.as_raw_handle())?;
        *self
            .job
            .get_mut()
            .map_err(|_| ParentBoundaryError::StatePoisoned)? = Some(job);
        Ok(handle)
    }

    pub(crate) fn terminate(&self, exit_code: u32) -> Result<(), ParentBoundaryError> {
        let job_result = self.terminate_job(exit_code);
        let runner_result = self.terminate_runner(exit_code);
        // The Job Object and the authenticated runner are independent parts
        // of the boundary.  Always attempt both: a failed Job operation must
        // not suppress the runner termination attempt and leave the trusted
        // process alive until a later retry.
        match (job_result, runner_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn wait_runner(
        &self,
        timeout: Duration,
    ) -> Result<Option<u32>, ParentBoundaryError> {
        let maximum_timeout = u128::from(u32::MAX - 1);
        let timeout_millis = timeout.as_millis().min(maximum_timeout) as u32;
        let result = unsafe {
            WaitForSingleObject(self.runner_process.as_raw_handle() as _, timeout_millis)
        };
        match result {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut exit_code = 0;
                if unsafe {
                    GetExitCodeProcess(self.runner_process.as_raw_handle() as _, &mut exit_code)
                } == 0
                {
                    Err(ParentBoundaryError::RunnerExitCode {
                        code: unsafe { GetLastError() },
                    })
                } else {
                    Ok(Some(exit_code))
                }
            }
            WAIT_FAILED => Err(ParentBoundaryError::RunnerWait {
                code: unsafe { GetLastError() },
            }),
            result => Err(ParentBoundaryError::RunnerWaitUnexpected { result }),
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn duplicate_inheritable_handle(
        &self,
        source: RawHandle,
    ) -> Result<u64, RunnerHandleDuplicateError> {
        let mut duplicate = std::ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                source as _,
                self.runner_process.as_raw_handle() as _,
                &mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(RunnerHandleDuplicateError::Duplicate {
                code: unsafe { GetLastError() },
            });
        }
        if duplicate.is_null() {
            return Err(RunnerHandleDuplicateError::InvalidDuplicate);
        }
        Ok(duplicate as usize as u64)
    }

    #[allow(unsafe_code)]
    pub(crate) fn peer_process_handle(
        &self,
        runner_handle: u64,
        expected_pid: u32,
    ) -> std::io::Result<OwnedHandle> {
        use windows_sys::Win32::System::Threading::{GetProcessId, PROCESS_DUP_HANDLE};
        let value = usize::try_from(runner_handle).map_err(std::io::Error::other)?;
        let mut result = std::ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                self.runner_process.as_raw_handle(),
                value as _,
                GetCurrentProcess(),
                &mut result,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE,
                0,
                0,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let result = unsafe { OwnedHandle::from_raw_handle(result) };
        if unsafe { GetProcessId(result.as_raw_handle()) } != expected_pid {
            return Err(std::io::Error::other(
                "unexpected receiver process identity",
            ));
        }
        let _verified = self
            .verified_child_process(expected_pid)
            .map_err(std::io::Error::other)?;
        Ok(result)
    }

    #[allow(unsafe_code)]
    pub(crate) fn verified_child_process(
        &self,
        process_id: u32,
    ) -> Result<OwnedHandle, ParentBoundaryError> {
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return Err(ParentBoundaryError::ChildProcessOpen {
                process_id,
                code: unsafe { GetLastError() },
            });
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process as RawHandle) };
        self.verify_held_process(&process, process_id)?;
        Ok(process)
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify_held_process(
        &self,
        process: &OwnedHandle,
        process_id: u32,
    ) -> Result<(), ParentBoundaryError> {
        // `&self` keeps the BoundaryTerminator (and its owned Job HANDLE)
        // alive for the complete native query; release the state lock before
        // entering Win32 so another lifecycle observer cannot be blocked.
        let job_handle = {
            let job = self
                .job
                .lock()
                .map_err(|_| ParentBoundaryError::StatePoisoned)?;
            let Some(job) = job.as_ref() else {
                return Err(ParentBoundaryError::ChildOutsideJob { process_id });
            };
            job.handle.as_raw_handle()
        };
        let mut assigned = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle() as _, job_handle as _, &mut assigned) }
            == 0
        {
            return Err(ParentBoundaryError::ChildJobQuery {
                process_id,
                code: unsafe { GetLastError() },
            });
        }
        if assigned == 0 {
            Err(ParentBoundaryError::ChildOutsideJob { process_id })
        } else {
            Ok(())
        }
    }

    pub(crate) fn terminate_job(&self, exit_code: u32) -> Result<(), ParentBoundaryError> {
        // `&self` keeps the BoundaryTerminator (and its owned Job HANDLE)
        // alive for the complete termination and bounded wait; release the
        // state lock before entering Win32.
        let job_handle = {
            let job = self
                .job
                .lock()
                .map_err(|_| ParentBoundaryError::StatePoisoned)?;
            let Some(current) = job.as_ref() else {
                return Ok(());
            };
            current.handle.as_raw_handle()
        };
        if let Err(error) = ParentJob::terminate_handle(job_handle, exit_code) {
            // The runner owns an assign-only duplicate of this Job handle.
            // Dropping the parent copy here would therefore not trigger
            // kill-on-close and would also prevent Drop from retrying a
            // termination whose completion was not confirmed.
            return Err(error.into());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn terminate_runner(&self, exit_code: u32) -> Result<(), ParentBoundaryError> {
        if self.wait_runner(Duration::ZERO)?.is_some() {
            return Ok(());
        }
        if unsafe { TerminateProcess(self.runner_process.as_raw_handle() as _, exit_code) } == 0 {
            return Err(ParentBoundaryError::RunnerTerminate {
                code: unsafe { GetLastError() },
            });
        }
        if self.wait_runner(Duration::from_secs(5))?.is_some() {
            Ok(())
        } else {
            Err(ParentBoundaryError::RunnerTerminationTimeout)
        }
    }
}

#[allow(unsafe_code)]
impl Drop for BoundaryTerminator {
    fn drop(&mut self) {
        let job = match self.job.get_mut() {
            Ok(job) => job,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(job) = job.take() {
            let _ = job.terminate(125);
        }
        if self.wait_runner(Duration::ZERO).ok().flatten().is_none() {
            unsafe {
                TerminateProcess(self.runner_process.as_raw_handle() as _, 125);
                WaitForSingleObject(self.runner_process.as_raw_handle() as _, 5_000);
            }
        }
    }
}

impl ParentJob {
    pub(crate) fn new() -> Result<Self, ParentJobError> {
        Self::create(JOB_OBJECT_UILIMIT_ALL)
    }

    // The trusted broker must be able to create the SDK's nested Job.
    // MXC applies its own UI isolation to the workload inside this Job.
    pub(crate) fn for_mxc_broker() -> Result<Self, ParentJobError> {
        Self::create(0)
    }

    #[allow(unsafe_code)]
    fn create(ui: u32) -> Result<Self, ParentJobError> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(ParentJobError::Create {
                code: unsafe { GetLastError() },
            });
        }
        let job = Self {
            handle: unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) },
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.handle.as_raw_handle() as _,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(ParentJobError::Configure {
                code: unsafe { GetLastError() },
            });
        }
        let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: ui,
        };
        if ui != 0
            && unsafe {
                SetInformationJobObject(
                    job.handle.as_raw_handle() as _,
                    JobObjectBasicUIRestrictions,
                    (&raw const ui_limits).cast(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            } == 0
        {
            return Err(ParentJobError::UiConfigure {
                code: unsafe { GetLastError() },
            });
        }
        job.verify_limits(ui)?;
        Ok(job)
    }

    #[allow(unsafe_code)]
    pub(crate) fn duplicate_assign_only_into(
        &self,
        runner_process: *mut c_void,
    ) -> Result<u64, ParentJobError> {
        let mut duplicate = std::ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.handle.as_raw_handle() as _,
                runner_process,
                &mut duplicate,
                JOB_OBJECT_ASSIGN_PROCESS,
                0,
                0,
            )
        } == 0
        {
            return Err(ParentJobError::DuplicateAssignOnly {
                code: unsafe { GetLastError() },
            });
        }
        if duplicate.is_null() {
            return Err(ParentJobError::InvalidDuplicate);
        }
        Ok(duplicate as usize as u64)
    }

    #[allow(unsafe_code)]
    pub(crate) fn terminate(&self, exit_code: u32) -> Result<(), ParentJobError> {
        Self::terminate_handle(self.handle.as_raw_handle(), exit_code)
    }

    #[allow(unsafe_code)]
    fn terminate_handle(handle: RawHandle, exit_code: u32) -> Result<(), ParentJobError> {
        if unsafe { TerminateJobObject(handle as _, exit_code) } == 0 {
            return Err(ParentJobError::Terminate {
                code: unsafe { GetLastError() },
            });
        }
        Self::wait_until_empty_handle(handle, Duration::from_secs(5))
    }

    #[allow(unsafe_code)]
    fn verify_limits(&self, expected_ui: u32) -> Result<(), ParentJobError> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut returned = 0;
        if unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle() as _,
                JobObjectExtendedLimitInformation,
                (&raw mut limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(ParentJobError::ReadBack {
                code: unsafe { GetLastError() },
            });
        }
        if returned < size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32
            || limits.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        {
            return Err(ParentJobError::LimitMismatch);
        }
        let mut ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        returned = 0;
        if unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle() as _,
                JobObjectBasicUIRestrictions,
                (&raw mut ui_limits).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(ParentJobError::UiReadBack {
                code: unsafe { GetLastError() },
            });
        }
        if returned < size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32
            || ui_limits.UIRestrictionsClass != expected_ui
        {
            return Err(ParentJobError::UiLimitMismatch);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn active_processes_handle(handle: RawHandle) -> Result<u32, ParentJobError> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let mut returned = 0;
        if unsafe {
            QueryInformationJobObject(
                handle as _,
                JobObjectBasicAccountingInformation,
                (&raw mut accounting).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(ParentJobError::ActiveProcessRead {
                code: unsafe { GetLastError() },
            });
        }
        if returned < size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32 {
            return Err(ParentJobError::ActiveProcessReadBack);
        }
        Ok(accounting.ActiveProcesses)
    }

    fn wait_until_empty_handle(handle: RawHandle, timeout: Duration) -> Result<(), ParentJobError> {
        let deadline = Instant::now() + timeout;
        loop {
            let active_processes = Self::active_processes_handle(handle)?;
            if active_processes == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ParentJobError::TerminationTimeout { active_processes });
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl AsRawHandle for ParentJob {
    fn as_raw_handle(&self) -> RawHandle {
        self.handle.as_raw_handle()
    }
}
