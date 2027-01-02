// SPDX-License-Identifier: Apache-2.0

//! Linux child lifecycle and timeout handling.

mod display;
#[path = "process/timeout.rs"]
pub(crate) mod timeout;

use crate::ChildCompletion;
use crate::error::{LinuxBackendError, StatusFrameError};
use crate::filesystem::protected_create::ProtectedCreateMonitor;
use crate::filesystem::synthetic::SyntheticMountTarget;
use crate::network::GatewayRuntime;
use crate::status_transport::{HelperExecutionResult, read_status};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};
use timeout::TimeoutWatchdog;

const BOUNDARY_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const BOUNDARY_RECOVERY_INTERVAL: Duration = Duration::from_secs(1);
const BOUNDARY_POLL_INTERVAL: Duration = Duration::from_millis(5);
const BOUNDARY_RECOVERY_THREAD_NAME: &str = "cageforge-linux-boundary-recovery";

/// A child launched inside the Linux backend boundary.
pub struct LinuxChild {
    child: Option<Child>,
    child_reaped: bool,
    completion: Option<Completion>,
    timeout_watchdog: Option<TimeoutWatchdog>,
    display: Option<display::DisplayWatch>,
    synthetic_targets: Vec<SyntheticMountTarget>,
    protected_create_monitor: Option<ProtectedCreateMonitor>,
    gateway_runtime: Option<GatewayRuntime>,
    status_channel: Option<UnixStream>,
    pub(crate) observe_access: bool,
    pub(crate) live_reader: Option<crate::access_transport::LiveReader>,
    delivered_live: bool,
    access_report: Option<crate::access_transport::AccessReport>,
    recovery_attempted: bool,
}

#[derive(Clone, Copy)]
enum Completion {
    Complete(ChildCompletion),
    TimedOut,
}

impl LinuxChild {
    pub(crate) fn new(
        child: Child,
        timeout_watchdog: Option<TimeoutWatchdog>,
        synthetic_targets: Vec<SyntheticMountTarget>,
        protected_create_monitor: Option<ProtectedCreateMonitor>,
        gateway_runtime: Option<GatewayRuntime>,
        status_channel: UnixStream,
    ) -> Self {
        Self {
            child: Some(child),
            child_reaped: false,
            completion: None,
            timeout_watchdog,
            display: None,
            synthetic_targets,
            protected_create_monitor,
            gateway_runtime,
            status_channel: Some(status_channel),
            live_reader: None,
            delivered_live: false,
            observe_access: false,
            access_report: None,
            recovery_attempted: false,
        }
    }

    pub(crate) fn watch_display(
        &mut self,
        services: crate::gui::services::Services,
    ) -> Result<(), LinuxBackendError> {
        self.display = Some(
            display::DisplayWatch::start(self.id(), services)
                .map_err(|source| LinuxBackendError::DisplayIsolation { source })?,
        );
        Ok(())
    }

    /// Returns the child process identifier.
    pub fn id(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    /// Returns the child's standard input pipe, if one was requested.
    pub fn stdin(&mut self) -> Option<&mut ChildStdin> {
        self.child.as_mut().and_then(|child| child.stdin.as_mut())
    }

    /// Returns the child's standard output pipe, if one was requested.
    pub fn stdout(&mut self) -> Option<&mut ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.as_mut())
    }

    /// Returns the child's standard error pipe, if one was requested.
    pub fn stderr(&mut self) -> Option<&mut ChildStderr> {
        self.child.as_mut().and_then(|child| child.stderr.as_mut())
    }

    /// Takes the child's standard-input pipe, if one was requested.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|child| child.stdin.take())
    }

    /// Takes the child's standard-output pipe, if one was requested.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    /// Takes the child's standard-error pipe, if one was requested.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|child| child.stderr.take())
    }

    /// Checks whether the child has exited.
    pub fn try_wait(&mut self) -> Result<Option<ChildCompletion>, LinuxBackendError> {
        if let Some(completion) = self.completion {
            self.cleanup_boundaries()?;
            return completion.result().map(Some);
        }
        if let Err(error) = self.check_protected_create_health() {
            if self.terminate_after_boundary_failure() {
                let _ = self.cleanup_boundaries();
            }
            return Err(error);
        }
        if let Err(error) = self.check_gateway_health() {
            if self.terminate_after_boundary_failure() {
                let _ = self.cleanup_boundaries();
            }
            return Err(error);
        }
        if let Err(error) = self.check_timeout_health() {
            if self.terminate_after_boundary_failure() {
                let _ = self.cleanup_boundaries();
            }
            return Err(error);
        }
        let status = self
            .child_mut()?
            .try_wait()
            .map_err(|source| LinuxBackendError::ProcessWaitFailed { source })?;
        if let Some(status) = status {
            self.child_reaped = true;
            return self.finish_status(status).map(Some);
        }
        if self
            .timeout_watchdog
            .as_ref()
            .is_some_and(TimeoutWatchdog::timed_out)
        {
            let status = self
                .child_mut()?
                .wait()
                .map_err(|source| LinuxBackendError::ProcessWaitFailed { source })?;
            self.child_reaped = true;
            return self.finish_status(status).map(Some);
        }
        Ok(None)
    }

    /// Waits for the child while enforcing its prepared timeout policy.
    pub fn wait(&mut self) -> Result<ChildCompletion, LinuxBackendError> {
        if let Some(completion) = self.completion {
            self.cleanup_boundaries()?;
            return completion.result();
        }
        if self.timeout_watchdog.is_some()
            || self.gateway_runtime.is_some()
            || self.protected_create_monitor.is_some()
        {
            loop {
                if let Some(status) = self.try_wait()? {
                    return Ok(status);
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let boundary_status = self
            .child_mut()?
            .wait()
            .map_err(|source| LinuxBackendError::ProcessWaitFailed { source })?;
        self.child_reaped = true;
        self.finish_status(boundary_status)
    }

    /// Terminates and confirms the complete Bubblewrap process boundary.
    /// A forced stop without a command status reports [`ChildCompletion::Terminated`].
    pub fn kill(&mut self) -> Result<(), LinuxBackendError> {
        self.terminate_boundary()?;
        if self.completion.is_none() {
            // A deadline can already have stopped an unpolled command.
            // Never present Bubblewrap's own status as the command's signal.
            let timed_out = self.finish_timeout_watchdog()?
                && self
                    .child_mut()?
                    .try_wait()
                    .map_err(|source| LinuxBackendError::ProcessWaitFailed { source })?
                    .is_some_and(|status| status.signal() == Some(libc::SIGKILL));
            self.completion = Some(if timed_out {
                Completion::TimedOut
            } else {
                Completion::Complete(ChildCompletion::Terminated)
            });
        }
        self.cleanup_boundaries()
    }

    fn cleanup_synthetic_targets(&mut self) -> Result<(), LinuxBackendError> {
        let mut first_error = None;
        let mut remaining = Vec::new();
        while let Some(mut target) = self.synthetic_targets.pop() {
            match target.cleanup() {
                Ok(()) => {}
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    remaining.push(target);
                }
            }
        }
        remaining.reverse();
        self.synthetic_targets = remaining;
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn command_status(&mut self) -> Result<ChildCompletion, LinuxBackendError> {
        let Some(mut channel) = self.status_channel.take() else {
            return Err(LinuxBackendError::CommandStatusFailed {
                source: StatusFrameError::MissingFrame,
            });
        };
        self.delivered_live = self.live_reader.take().is_some();
        match read_status(&mut channel) {
            Ok(HelperExecutionResult::CommandExited(status)) => {
                if self.observe_access {
                    self.access_report =
                        crate::access_transport::AccessReport::receive(&mut channel);
                }
                Ok(ChildCompletion::Exited(status))
            }
            Ok(HelperExecutionResult::HelperFailed(failure)) => {
                Err(LinuxBackendError::HardeningHelperRuntimeFailed { failure })
            }
            Err(source) => Err(LinuxBackendError::CommandStatusFailed { source }),
        }
    }

    fn finish_status(
        &mut self,
        boundary_status: ExitStatus,
    ) -> Result<ChildCompletion, LinuxBackendError> {
        // A pidfd can still accept a signal after exit and before reaping.
        // The signal alone cannot turn an earlier command exit into a timeout.
        let result = match self.finish_timeout_watchdog() {
            Ok(true) if boundary_status.signal() == Some(libc::SIGKILL) => Ok(Completion::TimedOut),
            Ok(_) => match self
                .display
                .take()
                .map(display::DisplayWatch::finish)
                .transpose()
            {
                Err(error) => Err(error),
                Ok(Some(false)) => Ok(Completion::Complete(ChildCompletion::Terminated)),
                _ => self.command_status().map(Completion::Complete),
            },
            Err(error) => Err(error),
        };
        // A cleanup retry must reuse the authenticated result. The status
        // channel is consumed exactly once, even when cleanup fails.
        self.completion = result.as_ref().ok().copied();
        self.cleanup_boundaries()?;
        result?.result()
    }

    fn check_gateway_health(&mut self) -> Result<(), LinuxBackendError> {
        match &mut self.gateway_runtime {
            Some(runtime) => runtime.check_health(),
            None => Ok(()),
        }
    }

    fn check_protected_create_health(&mut self) -> Result<(), LinuxBackendError> {
        match &mut self.protected_create_monitor {
            Some(monitor) => monitor.check_health(),
            None => Ok(()),
        }
    }

    fn check_timeout_health(&mut self) -> Result<(), LinuxBackendError> {
        match &mut self.timeout_watchdog {
            Some(watchdog) => watchdog.check_health(),
            None => Ok(()),
        }
    }

    fn finish_timeout_watchdog(&mut self) -> Result<bool, LinuxBackendError> {
        let Some(watchdog) = self.timeout_watchdog.as_mut() else {
            return Ok(false);
        };
        let timed_out = watchdog.shutdown()?;
        self.timeout_watchdog = None;
        Ok(timed_out)
    }

    fn cleanup_boundaries(&mut self) -> Result<(), LinuxBackendError> {
        // After an explicit kill or a timeout the service may see an abrupt
        // EOF. Reap it but preserve the operation that ended the boundary.
        if let Some(display) = self.display.take() {
            let _ = display.finish();
        }
        let mut first_error = None;
        if self.timeout_watchdog.is_some() {
            match self.finish_timeout_watchdog() {
                Ok(_) => {}
                Err(error) => first_error = Some(error),
            }
        }
        if let Some(runtime) = self.gateway_runtime.as_mut() {
            match runtime.shutdown() {
                Ok(()) => self.gateway_runtime = None,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(monitor) = self.protected_create_monitor.as_mut() {
            match monitor.shutdown() {
                Ok(()) => self.protected_create_monitor = None,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        self.status_channel = None;
        if let Err(error) = self.cleanup_synthetic_targets()
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn terminate_after_boundary_failure(&mut self) -> bool {
        self.terminate_boundary().is_ok()
    }

    fn terminate_boundary(&mut self) -> Result<(), LinuxBackendError> {
        if self.child_reaped {
            return Ok(());
        }
        terminate_child_and_confirm(self.child_mut()?)?;
        self.child_reaped = true;
        Ok(())
    }

    fn child_mut(&mut self) -> Result<&mut Child, LinuxBackendError> {
        self.child
            .as_mut()
            .ok_or(LinuxBackendError::BoundaryOwnedByRecovery)
    }

    fn take_recovery_owner(&mut self) -> Option<Self> {
        Some(Self {
            child: self.child.take(),
            child_reaped: self.child_reaped,
            completion: self.completion,
            timeout_watchdog: self.timeout_watchdog.take(),
            display: self.display.take(),
            synthetic_targets: std::mem::take(&mut self.synthetic_targets),
            protected_create_monitor: self.protected_create_monitor.take(),
            gateway_runtime: self.gateway_runtime.take(),
            status_channel: self.status_channel.take(),
            access_report: self.access_report.take(),
            live_reader: self.live_reader.take(),
            delivered_live: self.delivered_live,
            observe_access: self.observe_access,
            recovery_attempted: true,
        })
    }

    fn recover_until_terminated(mut self) {
        loop {
            let confirmed =
                self.child_reaped || self.child.as_mut().is_some_and(terminate_and_confirm);
            if confirmed {
                self.child_reaped = true;
            }
            if confirmed && self.cleanup_boundaries().is_ok() {
                return;
            }
            thread::sleep(BOUNDARY_RECOVERY_INTERVAL);
        }
    }
}

impl Completion {
    fn result(self) -> Result<ChildCompletion, LinuxBackendError> {
        match self {
            Self::Complete(completion) => Ok(completion),
            Self::TimedOut => Err(LinuxBackendError::ProcessTimedOut),
        }
    }
}

impl cageforge_backend_api::SandboxChild for LinuxChild {
    type Error = LinuxBackendError;

    fn id(&self) -> u32 {
        LinuxChild::id(self)
    }

    fn stdin(&mut self) -> Option<&mut dyn std::io::Write> {
        LinuxChild::stdin(self).map(|stream| stream as &mut dyn std::io::Write)
    }

    fn stdout(&mut self) -> Option<&mut dyn std::io::Read> {
        LinuxChild::stdout(self).map(|stream| stream as &mut dyn std::io::Read)
    }

    fn stderr(&mut self) -> Option<&mut dyn std::io::Read> {
        LinuxChild::stderr(self).map(|stream| stream as &mut dyn std::io::Read)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        LinuxChild::take_stdin(self)
            .map(|stream| Box::new(stream) as Box<dyn std::io::Write + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        LinuxChild::take_stdout(self)
            .map(|stream| Box::new(stream) as Box<dyn std::io::Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        LinuxChild::take_stderr(self)
            .map(|stream| Box::new(stream) as Box<dyn std::io::Read + Send>)
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        LinuxChild::try_wait(self)
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        LinuxChild::wait(self)
    }

    fn collect_completed_trace(
        &self,
        recorder: &mut cageforge_backend_api::DiagnosticTraceRecorder,
    ) {
        if let Some(report) = &self.access_report {
            let collect = |r: &mut cageforge_backend_api::DiagnosticTraceRecorder| {
                r.record_linux_accesses(&report.events, report.dropped, report.available)
            };
            if self.delivered_live {
                if let Some(sink) = recorder.sink() {
                    sink.dropped(report.live_dropped);
                }
                recorder.summary_only(collect);
            } else {
                collect(recorder);
            }
        } else if self.observe_access {
            recorder.record_linux_accesses(&[], 0, false);
        }
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        LinuxChild::kill(self)
    }
}

impl Drop for LinuxChild {
    fn drop(&mut self) {
        if self.recovery_attempted {
            // A recovery owner must retain enforcement if its thread cannot
            // finish. Releasing any remaining resource could expose a live
            // boundary without its policy.
            std::mem::forget(self.child.take());
            std::mem::forget(self.timeout_watchdog.take());
            std::mem::forget(self.gateway_runtime.take());
            std::mem::forget(self.protected_create_monitor.take());
            std::mem::forget(std::mem::take(&mut self.synthetic_targets));
            return;
        }
        if !self.child_reaped
            && self
                .child
                .as_mut()
                .is_some_and(|child| matches!(child.try_wait(), Ok(Some(_))))
        {
            self.child_reaped = true;
        }
        let boundary_terminated =
            self.child_reaped || self.child.as_mut().is_some_and(terminate_and_confirm);
        if boundary_terminated {
            if self.cleanup_boundaries().is_err()
                && let Some(recovery) = self.take_recovery_owner()
            {
                let _ = thread::Builder::new()
                    .name(BOUNDARY_RECOVERY_THREAD_NAME.to_owned())
                    .spawn(move || recovery.recover_until_terminated());
            }
        } else {
            if let Some(recovery) = self.take_recovery_owner() {
                let _ = thread::Builder::new()
                    .name(BOUNDARY_RECOVERY_THREAD_NAME.to_owned())
                    .spawn(move || recovery.recover_until_terminated());
            }
        }
    }
}

fn terminate_and_confirm(child: &mut Child) -> bool {
    terminate_child_and_confirm(child).is_ok()
}

fn terminate_child_and_confirm(child: &mut Child) -> Result<(), LinuxBackendError> {
    if let Err(source) = child.kill() {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) | Err(_) => return Err(LinuxBackendError::ProcessWaitFailed { source }),
        }
    }
    let deadline = Instant::now() + BOUNDARY_WAIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => thread::sleep(BOUNDARY_POLL_INTERVAL),
            Ok(None) => return Err(LinuxBackendError::BoundaryTerminationUnconfirmed),
            Err(source) => return Err(LinuxBackendError::ProcessWaitFailed { source }),
        }
    }
}
