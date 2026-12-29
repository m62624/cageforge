// SPDX-License-Identifier: Apache-2.0

//! Public Windows child lifecycle over the authenticated command runner.

mod audit;

pub(crate) use audit::AuditStart;

use crate::ChildCompletion;
use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::capability::store::CapabilityActiveLease;
use crate::error::WindowsBackendError;
use crate::filesystem::acl::FilesystemAclEnforcement;
use crate::network::WindowsProxyRoute;
use crate::runner::parent::BoundaryTerminator;
use crate::runner::session::{RunnerSession, RunnerSessionError};

const BOUNDARY_RECOVERY_INTERVAL: Duration = Duration::from_secs(1);
const BOUNDARY_RECOVERY_THREAD_NAME: &str = "cageforge-windows-boundary-recovery";

/// A child launched inside the complete Windows sandbox boundary.
pub struct WindowsChild {
    container: Option<crate::mxc::Child>,
    live: Option<audit::LiveAudit>,
    audit_start: AuditStart,
    session: Option<RunnerSession>,
    network_route: Option<WindowsProxyRoute>,
    filesystem_enforcement: Option<FilesystemAclEnforcement>,
    active_lease: Option<CapabilityActiveLease>,
}

// Both engines retain confirmed command deadlines separately from native
// exits. A cleanup request must not turn a deadline into an explicit stop.
#[derive(Clone, Copy)]
pub(crate) enum Completion {
    Complete(ChildCompletion),
    TimedOut,
}

struct WindowsBoundaryRecovery {
    session: Option<RunnerSession>,
    boundary: Option<Arc<BoundaryTerminator>>,
    network_route: Option<WindowsProxyRoute>,
    filesystem_enforcement: Option<FilesystemAclEnforcement>,
    active_lease: Option<CapabilityActiveLease>,
    released: bool,
}

impl WindowsChild {
    pub(crate) fn start_live_audit(
        &mut self,
        sink: std::sync::Arc<dyn cageforge_backend_api::TraceSink>,
    ) {
        if let Some(session) = self.session.as_ref() {
            self.live =
                audit::LiveAudit::start(session.verified_process(), self.audit_start.clone(), sink)
                    .ok();
        }
    }

    pub(crate) const fn new(
        session: RunnerSession,
        audit_start: AuditStart,
        active_lease: CapabilityActiveLease,
        filesystem_enforcement: FilesystemAclEnforcement,
        network_route: Option<WindowsProxyRoute>,
    ) -> Self {
        Self {
            container: None,
            live: None,
            audit_start,
            session: Some(session),
            network_route,
            filesystem_enforcement: Some(filesystem_enforcement),
            active_lease: Some(active_lease),
        }
    }

    pub(crate) fn from_container(child: crate::mxc::Child) -> Self {
        Self {
            container: Some(child),
            live: None,
            audit_start: AuditStart::EMPTY,
            session: None,
            network_route: None,
            filesystem_enforcement: None,
            active_lease: None,
        }
    }

    /// Returns the sandboxed user-process identifier.
    pub fn id(&self) -> u32 {
        if let Some(child) = &self.container {
            return child.id();
        }
        match &self.session {
            Some(session) => session.id(),
            None => 0,
        }
    }

    /// Returns the command's standard-input transport when pipe mode was requested.
    pub fn stdin(&mut self) -> Option<&mut dyn Write> {
        if let Some(child) = &mut self.container {
            return child.stdin.as_mut().map(|s| s.as_mut() as &mut dyn Write);
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::stdin)
            .map(|input| input as &mut dyn Write)
    }

    /// Returns the command's standard-output transport when pipe mode was requested.
    pub fn stdout(&mut self) -> Option<&mut dyn Read> {
        if let Some(child) = &mut self.container {
            return child.stdout.as_mut().map(|s| s.as_mut() as &mut dyn Read);
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::stdout)
            .map(|output| output as &mut dyn Read)
    }

    /// Returns the command's standard-error transport when pipe mode was requested.
    pub fn stderr(&mut self) -> Option<&mut dyn Read> {
        if let Some(child) = &mut self.container {
            return child.stderr.as_mut().map(|s| s.as_mut() as &mut dyn Read);
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::stderr)
            .map(|output| output as &mut dyn Read)
    }

    /// Takes the command's standard-input transport when pipe mode was requested.
    pub fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        if let Some(child) = &mut self.container {
            return child.stdin.take();
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::take_stdin)
            .map(|s| Box::new(s) as Box<dyn Write + Send>)
    }

    /// Takes the command's standard-output transport when pipe mode was requested.
    pub fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        if let Some(child) = &mut self.container {
            return child.stdout.take();
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::take_stdout)
            .map(|s| Box::new(s) as Box<dyn Read + Send>)
    }

    /// Takes the command's standard-error transport when pipe mode was requested.
    pub fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        if let Some(child) = &mut self.container {
            return child.stderr.take();
        }
        self.session
            .as_mut()
            .and_then(RunnerSession::take_stderr)
            .map(|s| Box::new(s) as Box<dyn Read + Send>)
    }

    /// Closes piped standard input so the child observes end-of-file.
    pub fn close_stdin(&mut self) -> Result<(), WindowsBackendError> {
        if self.container.is_some() {
            drop(self.take_stdin());
            return Ok(());
        }
        self.session_mut()?.close_stdin();
        Ok(())
    }

    /// Checks whether the command has exited without blocking.
    pub fn try_wait(&mut self) -> Result<Option<ChildCompletion>, WindowsBackendError> {
        if let Some(child) = &mut self.container {
            return child.try_wait();
        }
        if let Err(error) = self.check_network_health() {
            if self
                .session
                .as_mut()
                .is_some_and(|session| session.kill().is_ok())
            {
                // A successful kill proves that the complete Job Object and
                // runner boundary terminated. A failed kill leaves every
                // enforcement resource owned until Drop can retry it.
                self.release_completed_boundaries();
            }
            return Err(error);
        }
        match self.session_mut()?.try_wait() {
            Ok(Some(status)) => {
                self.release_completed_boundaries();
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                if self.session.as_ref().is_some_and(RunnerSession::finished) {
                    // A timeout is reported as an error to preserve the
                    // command result, but a successful watchdog termination
                    // already proved that the complete boundary is gone.
                    self.release_completed_boundaries()
                } else if self
                    .session
                    .as_mut()
                    .is_some_and(|session| session.kill().is_ok())
                {
                    // The recovery kill is also a proof when it succeeds.
                    // If it fails, keep the lease and enforcement handles
                    // until Drop can make another bounded attempt.
                    self.release_completed_boundaries()
                }
                Err(WindowsBackendError::runner_session(error))
            }
        }
    }

    /// Waits for completion while enforcing the prepared timeout.
    pub fn wait(&mut self) -> Result<ChildCompletion, WindowsBackendError> {
        if let Some(child) = &mut self.container {
            return child.wait();
        }
        if self.network_route.is_some() {
            loop {
                if let Some(status) = self.try_wait()? {
                    return Ok(status);
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let result = match self.session_mut()?.wait() {
            Ok(status) => {
                self.release_completed_boundaries();
                Ok(status)
            }
            Err(error) => {
                if self.session.as_ref().is_some_and(RunnerSession::finished) {
                    // Preserve the typed timeout error while releasing the
                    // resources whose boundary termination was confirmed.
                    self.release_completed_boundaries()
                }
                Err(WindowsBackendError::runner_session(error))
            }
        };
        // On error the session may still own a live runner or Job Object.
        // Keeping the lease is fail-closed; the caller can retry/Drop the
        // child, which performs the bounded termination attempt.
        result
    }

    /// Confirms termination of the complete process tree. Subsequent waits
    /// preserve a prior exit or timeout, or return [`ChildCompletion::Terminated`].
    pub fn kill(&mut self) -> Result<(), WindowsBackendError> {
        if let Some(child) = &mut self.container {
            return child.kill();
        }
        let result = self
            .session_mut()?
            .kill()
            .map_err(WindowsBackendError::runner_session);
        if result.is_ok() {
            // RunnerSession returns Ok only after the complete Job Object and
            // runner boundary have terminated successfully. Release all
            // enforcement resources at that point; an error path leaves them
            // owned until Drop can retry the boundary.
            self.release_completed_boundaries();
        }
        result
    }

    fn check_network_health(&self) -> Result<(), WindowsBackendError> {
        match &self.network_route {
            Some(route) => route.check_health().map_err(WindowsBackendError::from),
            None => Ok(()),
        }
    }

    fn release_completed_boundaries(&mut self) {
        self.network_route.take();
        if let Some(enforcement) = self.filesystem_enforcement.take() {
            enforcement.release();
        }
        self.active_lease.take();
    }

    fn session_mut(&mut self) -> Result<&mut RunnerSession, WindowsBackendError> {
        self.session.as_mut().ok_or_else(|| {
            WindowsBackendError::runner_session(RunnerSessionError::LifecycleConsumed)
        })
    }
}

impl Completion {
    pub(crate) fn result<E>(self, timed_out: E) -> Result<ChildCompletion, E> {
        match self {
            Self::Complete(status) => Ok(status),
            Self::TimedOut => Err(timed_out),
        }
    }
}

impl cageforge_backend_api::SandboxChild for WindowsChild {
    type Error = WindowsBackendError;

    fn id(&self) -> u32 {
        WindowsChild::id(self)
    }

    fn stdin(&mut self) -> Option<&mut dyn std::io::Write> {
        WindowsChild::stdin(self)
    }

    fn stdout(&mut self) -> Option<&mut dyn std::io::Read> {
        WindowsChild::stdout(self)
    }

    fn stderr(&mut self) -> Option<&mut dyn std::io::Read> {
        WindowsChild::stderr(self)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        WindowsChild::take_stdin(self)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        WindowsChild::take_stdout(self)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        WindowsChild::take_stderr(self)
    }

    fn collect_completed_trace(
        &self,
        recorder: &mut cageforge_backend_api::DiagnosticTraceRecorder,
    ) {
        if let Some(session) = self.session.as_ref().filter(|session| session.finished()) {
            session.collect_kernel_file(recorder);
            if self.live.is_some() {
                recorder.summary_only(|r| {
                    audit::collect(session.verified_process(), &self.audit_start, r)
                });
            } else {
                audit::collect(session.verified_process(), &self.audit_start, recorder);
            }
        }
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        WindowsChild::try_wait(self)
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        WindowsChild::wait(self)
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        WindowsChild::kill(self)
    }
}

impl Drop for WindowsChild {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        let Some(boundary) = session.boundary() else {
            // A completed session command has already confirmed an empty Job
            // and returned its runner to the owning session.
            return;
        };
        let recovery = WindowsBoundaryRecovery {
            boundary: Some(boundary),
            session: Some(session),
            network_route: self.network_route.take(),
            filesystem_enforcement: self.filesystem_enforcement.take(),
            active_lease: self.active_lease.take(),
            released: false,
        };
        recovery.start_or_retain();
    }
}

impl WindowsBoundaryRecovery {
    fn start_or_retain(mut self) {
        if self.try_terminate() {
            self.release_after_confirmed_boundary();
            return;
        }
        let _ = thread::Builder::new()
            .name(BOUNDARY_RECOVERY_THREAD_NAME.to_owned())
            .spawn(move || self.recover_until_terminated());
    }

    fn recover_until_terminated(mut self) {
        loop {
            if self.try_terminate() {
                self.release_after_confirmed_boundary();
                return;
            }
            thread::sleep(BOUNDARY_RECOVERY_INTERVAL);
        }
    }

    fn try_terminate(&self) -> bool {
        self.boundary
            .as_ref()
            .is_some_and(|boundary| boundary.terminate(125).is_ok())
    }

    fn release_after_confirmed_boundary(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.mark_termination_confirmed();
            drop(session);
        }
        self.boundary.take();
        self.network_route.take();
        self.filesystem_enforcement.take();
        self.active_lease.take();
        self.released = true;
    }
}

impl Drop for WindowsBoundaryRecovery {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        // If the recovery thread cannot be created or terminates unexpectedly,
        // do not release enforcement while the process boundary may still be
        // alive. Keep every owner until an external recovery action succeeds.
        std::mem::forget(self.session.take());
        std::mem::forget(self.boundary.take());
        std::mem::forget(self.network_route.take());
        std::mem::forget(self.filesystem_enforcement.take());
        std::mem::forget(self.active_lease.take());
    }
}

pub(crate) fn recover_failed_session_start(
    boundary: Arc<BoundaryTerminator>,
    network_route: Option<WindowsProxyRoute>,
    filesystem_enforcement: FilesystemAclEnforcement,
    active_lease: CapabilityActiveLease,
) {
    WindowsBoundaryRecovery {
        session: None,
        boundary: Some(boundary),
        network_route,
        filesystem_enforcement: Some(filesystem_enforcement),
        active_lease: Some(active_lease),
        released: false,
    }
    .start_or_retain();
}
