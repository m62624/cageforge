// SPDX-License-Identifier: Apache-2.0

//! Static and dynamic execution contracts shared by native backends.

use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};

use cageforge_policy::PathResolutionContext;

use crate::{
    BackendRequest, ChildCompletion, DiagnosticTraceRecorder, LaunchWarning,
    PreparedBackendRequest, SandboxBackend, SandboxExecutionError, TraceOperation, TraceOutcome,
};

struct ErasedChild<C> {
    warnings: Vec<LaunchWarning>,
    child: C,
}

/// Execution through a reusable backend without naming its native child or error type.
///
/// Use `Box<dyn Backend>` for ownership or `Arc<dyn Backend>` to share a
/// backend across threads. Each launch retains its own effective policy and
/// child boundary. Native setup must already be complete before constructing
/// the backend; this interface never installs system components implicitly.
///
/// The blanket implementation uses the backend's [`PreparedExecution::prepare`] and
/// [`PreparedExecution::spawn`] in sequence on the same instance. Implementing a backend
/// remains a trusted integration responsibility, including native enforcement.
pub trait Backend: SandboxBackend + Send + Sync {
    /// Bind an isolated backend to this session. The returned owner pins its
    /// resources until shutdown. Return `None` to share the original backend.
    fn session_backend(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn Backend>>, SandboxExecutionError> {
        Ok(None)
    }

    /// Check a new session policy on this instance before publication.
    /// A custom backend may validate additional constraints at admission.
    fn check_session_policy(
        &self,
        _request: BackendRequest<'_>,
        _context: &PathResolutionContext,
    ) -> Result<(), SandboxExecutionError> {
        Ok(())
    }

    /// Prepares and starts a command in a new sandbox boundary.
    ///
    /// Preparation failure prevents spawn. The returned child owns its native
    /// resources independently of the borrowed request and backend reference.
    fn launch(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>;

    /// Observes the public launch lifecycle without changing the result.
    /// Native backends record preparation and spawn independently.
    /// Native backends can additionally deliver supported observations to the recorder’s sink.
    fn launch_with_trace(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        recorder: &mut DiagnosticTraceRecorder,
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
    {
        recorder.observe(TraceOperation::Launch, || self.launch(request, context))
    }

    /// Calls the observer once per advisory after successful preparation and before spawn.
    /// The child retains the same warnings for callers that consume launch results.
    /// Custom dynamic implementations that produce advisories override this method.
    /// The default preserves the unobserved launch path for backends without advisories.
    fn launch_with_warnings(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        trace: Option<&mut DiagnosticTraceRecorder>,
        _on_warning: &mut dyn FnMut(&LaunchWarning),
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
    {
        match trace {
            Some(recorder) => self.launch_with_trace(request, context, recorder),
            None => self.launch(request, context),
        }
    }
}

/// Common preparation and process-launch contract for native Cageforge
/// backends.
pub trait PreparedExecution: SandboxBackend {
    /// Reserve a private session instance without holding a mutation lock.
    fn session_instance(&self) -> Result<Option<std::sync::Arc<dyn Backend>>, Self::Error>
    where
        Self: Sized,
    {
        Ok(None)
    }

    /// The native child handle returned by [`Self::spawn`].
    type Child: SandboxChild<Error = Self::Error>;

    /// The native error type for preparation and launch.
    type Error: std::error::Error + 'static;

    /// Validates a command and effective policy against this backend.
    fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error>
    where
        Self: Sized;

    /// Prepare the request for immediate consumption by the native spawn path.
    /// Backends can defer checks that must run again just before creation.
    /// The spawn path must finish all deferred checks before it starts a process.
    fn prepare_for_launch<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error>
    where
        Self: Sized,
    {
        self.prepare(request, context)
    }

    /// Launches one command in a new native sandbox boundary.
    fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<Self::Child, Self::Error>
    where
        Self: Sized;

    /// Launches with optional native observation for this execution.
    fn spawn_traced<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
        _sink: Option<std::sync::Arc<dyn crate::TraceSink>>,
    ) -> Result<Self::Child, Self::Error>
    where
        Self: Sized,
    {
        self.spawn(prepared)
    }
}

/// Common lifecycle operations for one native sandbox instance.
pub trait SandboxChild {
    /// Returns preparation advisories retained by the dynamic launch API.
    fn warnings(&self) -> &[LaunchWarning] {
        &[]
    }

    /// The native process or boundary identifier.
    fn id(&self) -> u32;

    /// Returns the piped standard input stream, if requested.
    fn stdin(&mut self) -> Option<&mut dyn Write>;

    /// Returns the piped standard output stream, if requested.
    fn stdout(&mut self) -> Option<&mut dyn Read>;

    /// Returns the piped standard error stream, if requested.
    fn stderr(&mut self) -> Option<&mut dyn Read>;

    /// Takes ownership of the piped standard input stream, when supported.
    ///
    /// This is used by adapters that must perform blocking stream I/O without
    /// holding the child lifecycle lock. The default keeps existing custom
    /// backends source-compatible; such adapters expose no detachable stream
    /// through that integration path.
    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        None
    }

    /// Takes ownership of the piped standard output stream, when supported.
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        None
    }

    /// Takes ownership of the piped standard error stream, when supported.
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        None
    }

    /// The native lifecycle error type.
    type Error: std::error::Error + 'static;

    /// Reports the first confirmed completion, or `None` while still running.
    /// A command deadline is an error even after termination is confirmed.
    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error>;

    /// Wait for up to `timeout` without changing the process deadline.
    /// A zero interval polls once. On `None` the caller still owns the live
    /// process and can wait again. Drain both piped outputs while waiting.
    fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<ChildCompletion>, Self::Error> {
        wait_for(timeout, Duration::from_millis(10), || self.try_wait())
    }

    /// Waits for completion while enforcing the prepared timeout policy.
    fn wait(&mut self) -> Result<ChildCompletion, Self::Error>;

    /// Collects available native evidence after a successful wait. Call once per
    /// traced run, before recording its exit. Collection is independent of the exit status.
    fn collect_completed_trace(&self, _recorder: &mut DiagnosticTraceRecorder) {}

    /// Terminates and confirms the complete sandbox boundary. Subsequent
    /// waits preserve an earlier result or report [`ChildCompletion::Terminated`]
    /// when no native command status was available.
    fn kill(&mut self) -> Result<(), Self::Error>;
}

pub(crate) fn wait_for<E>(
    timeout: Duration,
    interval: Duration,
    mut poll: impl FnMut() -> Result<Option<ChildCompletion>, E>,
) -> Result<Option<ChildCompletion>, E> {
    let started = Instant::now();
    loop {
        if let Some(status) = poll()? {
            return Ok(Some(status));
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(interval));
    }
}

impl<C> SandboxChild for ErasedChild<C>
where
    C: SandboxChild,
    C::Error: Send + Sync,
{
    type Error = SandboxExecutionError;

    fn warnings(&self) -> &[LaunchWarning] {
        &self.warnings
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn stdin(&mut self) -> Option<&mut dyn Write> {
        self.child.stdin()
    }

    fn stdout(&mut self) -> Option<&mut dyn Read> {
        self.child.stdout()
    }

    fn stderr(&mut self) -> Option<&mut dyn Read> {
        self.child.stderr()
    }

    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.child.take_stdin()
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child.take_stdout()
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child.take_stderr()
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        self.child
            .try_wait()
            .map_err(|source| SandboxExecutionError::TryWait {
                source: Box::new(source),
            })
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        self.child
            .wait()
            .map_err(|source| SandboxExecutionError::Wait {
                source: Box::new(source),
            })
    }

    fn collect_completed_trace(&self, recorder: &mut DiagnosticTraceRecorder) {
        self.child.collect_completed_trace(recorder);
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        self.child
            .kill()
            .map_err(|source| SandboxExecutionError::Kill {
                source: Box::new(source),
            })
    }
}

impl<B> Backend for B
where
    B: PreparedExecution + Send + Sync,
    B::Child: Send + 'static,
    B::Error: Send + Sync,
{
    fn session_backend(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn Backend>>, SandboxExecutionError> {
        self.session_instance()
            .map_err(|source| SandboxExecutionError::Prepare {
                source: Box::new(source),
            })
    }

    fn check_session_policy(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
    ) -> Result<(), SandboxExecutionError> {
        self.prepare(request, context)
            .map(|_| ())
            .map_err(|source| SandboxExecutionError::Prepare {
                source: Box::new(source),
            })
    }

    fn launch(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
    {
        self.launch_with_warnings(request, context, None, &mut |_| {})
    }

    fn launch_with_trace(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        recorder: &mut DiagnosticTraceRecorder,
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
    {
        self.launch_with_warnings(request, context, Some(recorder), &mut |_| {})
    }

    fn launch_with_warnings(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        trace: Option<&mut DiagnosticTraceRecorder>,
        on_warning: &mut dyn FnMut(&LaunchWarning),
    ) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
    {
        let Some(recorder) = trace else {
            return launch_backend(self, request, context, None, on_warning);
        };
        recorder.record(TraceOperation::Launch, TraceOutcome::Started);
        let result = launch_backend(self, request, context, Some(recorder), on_warning);
        recorder.record(
            TraceOperation::Launch,
            if result.is_ok() {
                TraceOutcome::Completed
            } else {
                TraceOutcome::Failed
            },
        );
        result
    }
}

fn launch_backend<B>(
    backend: &B,
    request: BackendRequest<'_>,
    context: &PathResolutionContext,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    on_warning: &mut dyn FnMut(&LaunchWarning),
) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
where
    B: PreparedExecution + Send + Sync,
    B::Child: Send + 'static,
    B::Error: Send + Sync,
{
    let prepared = match trace.as_deref_mut() {
        Some(recorder) => recorder.observe(TraceOperation::PrepareBackend, || {
            backend.prepare_for_launch(request, context)
        }),
        None => backend.prepare_for_launch(request, context),
    }
    .map_err(|source| SandboxExecutionError::Prepare {
        source: Box::new(source),
    })?;
    let warnings = prepared.warnings().to_vec();
    for warning in &warnings {
        on_warning(warning);
    }
    let child = match trace {
        Some(recorder) => {
            let sink = recorder.sink();
            recorder.observe(TraceOperation::SpawnWorkload, || {
                backend.spawn_traced(prepared, sink)
            })
        }
        None => backend.spawn(prepared),
    }
    .map_err(|source| SandboxExecutionError::Spawn {
        source: Box::new(source),
    })?;
    Ok(Box::new(ErasedChild { child, warnings }))
}
