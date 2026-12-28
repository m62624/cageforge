// SPDX-License-Identifier: Apache-2.0

//! Owns a launch recorder through native child completion.

use std::io::{Read, Write};

use crate::temp::{PrivateTemp, TempStorage};
use crate::{
    Backend, BackendRequest, ChildCompletion, DiagnosticTraceOptions, DiagnosticTraceRecorder,
    LaunchWarning, PathResolutionContext, SandboxChild, SandboxExecutionError, TraceJournal,
    native_diagnostic_report,
};

struct LoggedChild {
    child: Child,
    trace: Option<(DiagnosticTraceRecorder, TraceJournal)>,
    lease: Option<std::sync::Arc<PrivateTemp>>,
}

type Child = Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>;

impl LoggedChild {
    fn completed(&mut self, status: ChildCompletion) {
        self.lease.take();
        if let Some((mut recorder, _journal)) = self.trace.take() {
            self.child.collect_completed_trace(&mut recorder);
            recorder.record_workload_exit(status);
        }
    }

    fn observed_error(&mut self, error: &SandboxExecutionError) {
        if let Some((recorder, _)) = &mut self.trace {
            recorder.record_failure(&native_diagnostic_report(error));
        }
    }
}

impl SandboxChild for LoggedChild {
    type Error = SandboxExecutionError;

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn warnings(&self) -> &[LaunchWarning] {
        self.child.warnings()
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
        let result = self
            .child
            .try_wait()
            .inspect_err(|err| self.observed_error(err))?;
        if let Some(status) = result {
            self.completed(status);
        }
        Ok(result)
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        let status = self
            .child
            .wait()
            .inspect_err(|err| self.observed_error(err))?;
        self.completed(status);
        Ok(status)
    }

    fn collect_completed_trace(&self, recorder: &mut DiagnosticTraceRecorder) {
        self.child.collect_completed_trace(recorder);
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        self.child
            .kill()
            .inspect_err(|err| self.observed_error(err))?;
        self.lease.take();
        // A session may release its last handle here without a later wait.
        // Preserve a prior exit or deadline and never synthesize an exit code.
        if self.trace.is_some() {
            match self.child.try_wait() {
                Ok(Some(status)) => self.completed(status),
                Ok(None) => {}
                Err(error) => self.observed_error(&error),
            }
        }
        Ok(())
    }
}

/// Launches with an optional JSONL journal owned by this command. A successful
/// wait drains the journal. Native launch and process errors keep their types.
pub fn launch_with_journal(
    backend: &dyn Backend,
    request: BackendRequest<'_>,
    context: &PathResolutionContext,
    journal: Option<TraceJournal>,
) -> Result<Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>, SandboxExecutionError> {
    launch_managed(backend, request, context, journal, None)
}

pub(crate) fn launch_managed(
    backend: &dyn Backend,
    request: BackendRequest<'_>,
    context: &PathResolutionContext,
    journal: Option<TraceJournal>,
    session: Option<&TempStorage>,
) -> Result<Child, SandboxExecutionError> {
    let local = TempStorage::default();
    let bound = session.unwrap_or(&local).bind(request, context)?;
    let request = bound.request(request);
    let lease = if session.is_none() {
        bound.lease.clone()
    } else {
        None
    };
    let Some(journal) = journal else {
        let child = backend.launch(request, &bound.context)?;
        return Ok(retain_temp(child, lease));
    };
    let mut recorder =
        DiagnosticTraceRecorder::new(DiagnosticTraceOptions::new(0, 0)).with_sink(journal.sink());
    match backend.launch_with_trace(request, &bound.context, &mut recorder) {
        Ok(child) => Ok(Box::new(LoggedChild {
            child,
            trace: Some((recorder, journal)),
            lease,
        })),
        Err(error) => {
            recorder.record_failure(&native_diagnostic_report(&error));
            Err(error)
        }
    }
}

pub(crate) fn retain_temp(child: Child, lease: Option<std::sync::Arc<PrivateTemp>>) -> Child {
    if lease.is_none() {
        return child;
    }
    Box::new(LoggedChild {
        child,
        trace: None,
        lease,
    })
}
