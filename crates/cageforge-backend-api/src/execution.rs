// SPDX-License-Identifier: Apache-2.0

//! Static and dynamic execution contracts shared by native backends.

use std::{
    error::Error,
    io::{Read, Write},
    process::ExitStatus,
};

use cageforge_policy::PathResolutionContext;

use crate::{
    BackendRequest, DiagnosticTraceRecorder, LaunchWarning, PreparedBackendRequest, SandboxBackend,
    TraceOperation, TraceOutcome,
};

/// Execution through a reusable backend without naming its native child or error type.
///
/// Use `Box<dyn DynSandbox>` for ownership or `Arc<dyn DynSandbox>` to share a
/// backend across threads. Each launch retains its own effective policy and
/// child boundary. Native setup must already be complete before constructing
/// the backend; this interface never installs system components implicitly.
///
/// The blanket implementation uses the backend's [`Sandbox::prepare`] and
/// [`Sandbox::spawn`] in sequence on the same instance. Implementing a backend
/// remains a trusted integration responsibility, including native enforcement.
pub trait DynSandbox: SandboxBackend + Send + Sync {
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

/// A failed dynamic execution operation, retaining its concrete native cause.
///
/// [`Error::source`] exposes the original backend error, including its nested
/// source chain and `downcast_ref` support. Errors do not consume or detach a
/// live child: its native lifecycle still controls termination and recovery.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SandboxExecutionError {
    /// The selected backend rejected preparation before starting a process.
    #[error("sandbox preparation failed: {source}")]
    Prepare {
        /// The original native preparation error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Native process or boundary creation failed.
    #[error("sandbox launch failed: {source}")]
    Spawn {
        /// The original native launch error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Checking command completion failed.
    #[error("sandbox status check failed: {source}")]
    TryWait {
        /// The original native status error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Waiting for command completion failed, including a native timeout.
    #[error("sandbox wait failed: {source}")]
    Wait {
        /// The original native wait error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Terminating or cleaning up the complete boundary failed.
    #[error("sandbox termination failed: {source}")]
    Kill {
        /// The original native termination error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// An original failure accompanied by independently reported failures.
    #[error("{primary}")]
    #[non_exhaustive]
    WithRelated {
        /// The failure that determines the operation's result and source chain.
        #[source]
        primary: Box<dyn Error + Send + Sync>,
        /// Separately observed typed failures, in their original order.
        related: Vec<Self>,
    },
}

/// Typed host-side access failures for process and standard-stream adapters.
/// These report failures of the requested API operation, not a native policy
/// decision or a change to the workload lifecycle.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessAccessError {
    /// The process handle has been closed.
    #[error("The sandbox process handle is closed.")]
    ProcessClosed,
    /// The adapter cannot access its runtime state.
    #[error("The sandbox runtime state is unavailable.")]
    RuntimeStateUnavailable,
    /// The adapter cannot access its process state.
    #[error("The sandbox process state is unavailable.")]
    ProcessStateUnavailable,
    /// The adapter cannot access its standard-stream state.
    #[error("The standard stream state is unavailable.")]
    StreamStateUnavailable,
    /// The requested standard stream is not currently available to this call.
    #[error("The requested standard stream is unavailable.")]
    StreamUnavailable,
    /// The requested direction is not a supported standard-stream operation.
    #[error("The requested standard stream does not support this operation.")]
    StreamDirectionUnsupported,
    /// The requested read size is outside the adapter's supported bounds.
    #[error("The requested read size is outside the supported bounds.")]
    InvalidReadSize,
    /// A standard-stream read returned an I/O failure.
    #[error("The standard stream read failed: {source}")]
    ReadFailed {
        /// Original typed I/O failure.
        #[source]
        source: std::io::Error,
    },
    /// A standard-stream write returned an I/O failure.
    #[error("The standard stream write failed: {source}")]
    WriteFailed {
        /// Original typed I/O failure.
        #[source]
        source: std::io::Error,
    },
}

struct ErasedChild<C> {
    warnings: Vec<LaunchWarning>,
    child: C,
}

/// Common preparation and process-launch contract for native Cageforge
/// backends.
pub trait Sandbox: SandboxBackend {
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

    /// Checks for completion without waiting for the command.
    fn try_wait(&mut self) -> Result<Option<ExitStatus>, Self::Error>;

    /// Waits for completion while enforcing the prepared timeout policy.
    fn wait(&mut self) -> Result<ExitStatus, Self::Error>;

    /// Collects available native evidence after a successful wait. Call once per
    /// traced run, before recording its exit. Collection is independent of the exit status.
    fn collect_completed_trace(&self, _recorder: &mut DiagnosticTraceRecorder) {}

    /// Terminates and confirms the complete sandbox boundary.
    fn kill(&mut self) -> Result<(), Self::Error>;
}

impl SandboxExecutionError {
    /// Associates an independently returned failure with this primary error.
    /// This method does not execute or retry any operation. The caller must
    /// already have received both typed failures. Repeated codes remain
    /// separate, the primary display/source chain is unchanged, and the
    /// original secondary errors remain available even if a report is bounded.
    pub fn with_related(self, secondary: Self) -> Self {
        match self {
            Self::WithRelated {
                primary,
                mut related,
            } => {
                related.push(secondary);
                Self::WithRelated { primary, related }
            }
            primary => Self::WithRelated {
                primary: Box::new(primary),
                related: vec![secondary],
            },
        }
    }

    /// Returns the independently retained typed failures, excluding the primary.
    pub fn related_errors(&self) -> &[Self] {
        match self {
            Self::WithRelated { related, .. } => related,
            _ => &[],
        }
    }
}

impl<B> DynSandbox for B
where
    B: Sandbox + Send + Sync,
    B::Child: Send + 'static,
    B::Error: Send + Sync,
{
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

    fn try_wait(&mut self) -> Result<Option<ExitStatus>, Self::Error> {
        self.child
            .try_wait()
            .map_err(|source| SandboxExecutionError::TryWait {
                source: Box::new(source),
            })
    }

    fn wait(&mut self) -> Result<ExitStatus, Self::Error> {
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

fn launch_backend<B>(
    backend: &B,
    request: BackendRequest<'_>,
    context: &PathResolutionContext,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    on_warning: &mut dyn FnMut(&LaunchWarning),
) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError>
where
    B: Sandbox + Send + Sync,
    B::Child: Send + 'static,
    B::Error: Send + Sync,
{
    let prepared = match trace.as_deref_mut() {
        Some(recorder) => recorder.observe(TraceOperation::PrepareBackend, || {
            backend.prepare(request, context)
        }),
        None => backend.prepare(request, context),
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
