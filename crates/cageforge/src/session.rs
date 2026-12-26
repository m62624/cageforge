// SPDX-License-Identifier: Apache-2.0

//! Session admission and shutdown. The registry lock protects ownership only.
//! Native calls, pipe I/O and child termination run outside this lock.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::ExitStatus;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

use crate::{
    Backend, BackendRequest, Child, ChildCompletion, Command, LaunchPlan, LaunchWarning,
    PathResolutionContext, RunError, Sandbox, SandboxChild, SandboxExecutionError, SharedChild,
    TraceJournal, journal_launch::launch_managed, temp::TempStorage,
};

/// A reusable native environment with one immutable policy.
/// Dropping it stops outstanding commands. Use shutdown to observe errors.
pub struct Session {
    sandbox: Sandbox,
    scope: Arc<BackendSession>,
}

struct Admission<'a>(&'a BackendSession);

/// Shared session supervision for native language adapters.
#[doc(hidden)]
pub struct BackendSession {
    state: Mutex<State>,
    changed: Condvar,
    temp: TempStorage,
}

struct State {
    resources: Option<Arc<dyn Backend>>,
    starting: usize,
    closing: bool,
    draining: bool,
    children: Vec<Weak<SharedChild>>,
}

/// A policy-bound launch consumed by its first command.
pub struct OneShot(Sandbox);

struct SessionChild {
    control: Arc<SharedChild>,
    stdin: Option<Box<dyn Write + Send>>,
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
}

impl Session {
    /// Prepare a command without changing session permissions.
    pub fn command(&self, program: impl Into<OsString>) -> Command {
        self.sandbox
            .scoped_command(program.into(), Arc::downgrade(&self.scope))
    }

    /// Plan a command for review. Empty argv selects the configured template.
    pub fn plan(&self, argv: Vec<OsString>) -> Result<LaunchPlan, RunError> {
        let mut plan = self.sandbox.plan(argv)?;
        plan.session = Some(Arc::downgrade(&self.scope));
        Ok(plan)
    }

    /// Stop accepting commands and terminate remaining process trees.
    /// A failed shutdown may be retried. It never affects other sessions.
    pub fn shutdown(&self) -> Result<(), RunError> {
        Ok(self.scope.shutdown()?)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.scope.shutdown();
    }
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.starting -= 1;
        self.0.changed.notify_all();
    }
}

impl BackendSession {
    /// Start a session on the selected backend. Hold no database writer.
    pub fn start(backend: Arc<dyn Backend>) -> Result<Self, SandboxExecutionError> {
        let backend = backend.session_backend()?.unwrap_or(backend);
        Ok(Self {
            state: Mutex::new(State {
                resources: Some(backend),
                starting: 0,
                closing: false,
                draining: false,
                children: Vec::new(),
            }),
            changed: Condvar::new(),
            temp: TempStorage::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn ensure_open(&self) -> Result<(), RunError> {
        if self.lock().closing {
            Err(RunError::SessionClosed)
        } else {
            Ok(())
        }
    }

    /// Run one authorized request and register its child before ending admission.
    pub fn launch(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        journal: Option<TraceJournal>,
    ) -> Result<Child, SandboxExecutionError> {
        let mut state = self.lock();
        if state.closing {
            return Err(SandboxExecutionError::Spawn {
                source: Box::new(RunError::SessionClosed),
            });
        }
        let backend = Arc::clone(state.resources.as_ref().expect("open session"));
        state.starting += 1;
        drop(state);
        let _admission = Admission(self);
        let mut child = launch_managed(
            backend.as_ref(),
            request,
            context,
            journal,
            Some(&self.temp),
        )?;
        let stdin = child.take_stdin();
        let stdout = child.take_stdout();
        let stderr = child.take_stderr();
        let control = Arc::new(SharedChild::new(child));
        let mut state = self.lock();
        state.children.retain(|entry| entry.strong_count() > 0);
        state.children.push(Arc::downgrade(&control));
        drop(state);
        Ok(Box::new(SessionChild {
            control,
            stdin,
            stdout,
            stderr,
        }))
    }

    /// Block new work, wait for admissions, and confirm child termination.
    pub fn shutdown(&self) -> Result<(), SandboxExecutionError> {
        let mut state = self.lock();
        state.closing = true;
        state = self
            .changed
            .wait_while(state, |s| s.starting != 0 || s.draining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.resources.is_none() {
            return Ok(());
        }
        state.draining = true;
        let children: Vec<_> = state.children.iter().filter_map(Weak::upgrade).collect();
        drop(state);
        let mut result = Ok(());
        for child in children {
            if let Err(error) = child.kill() {
                result = result.and(Err(error));
            }
        }
        let mut state = self.lock();
        if result.is_ok() {
            state.children.clear();
            let resources = state.resources.take();
            drop(state);
            drop(resources);
            self.temp.clear();
            state = self.lock();
        }
        state.draining = false;
        self.changed.notify_all();
        result
    }
}

impl Drop for BackendSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl OneShot {
    /// Consume this launch and set its program.
    pub fn command(self, program: impl Into<OsString>) -> Command {
        self.0.command(program)
    }

    /// Consume this launch to review the configured command or an argv override.
    pub fn plan(self, argv: Vec<OsString>) -> Result<LaunchPlan, RunError> {
        self.0.plan(argv)
    }
}

impl SessionChild {
    fn status(completion: ChildCompletion) -> Result<ExitStatus, SandboxExecutionError> {
        match completion {
            ChildCompletion::Exited(status) => Ok(status),
            ChildCompletion::Terminated => Err(SandboxExecutionError::Wait {
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "session command terminated",
                )),
            }),
        }
    }
}

impl SandboxChild for SessionChild {
    type Error = SandboxExecutionError;

    fn id(&self) -> u32 {
        self.control.id()
    }

    fn warnings(&self) -> &[LaunchWarning] {
        self.control.warnings()
    }

    fn stdin(&mut self) -> Option<&mut dyn Write> {
        self.stdin.as_mut().map(|s| s.as_mut() as &mut dyn Write)
    }

    fn stdout(&mut self) -> Option<&mut dyn Read> {
        self.stdout.as_mut().map(|s| s.as_mut() as &mut dyn Read)
    }

    fn stderr(&mut self) -> Option<&mut dyn Read> {
        self.stderr.as_mut().map(|s| s.as_mut() as &mut dyn Read)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.stdin.take()
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stdout.take()
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stderr.take()
    }

    fn wait(&mut self) -> Result<ExitStatus, Self::Error> {
        self.stdin.take();
        Self::status(self.control.wait()?)
    }

    fn try_wait(&mut self) -> Result<Option<ExitStatus>, Self::Error> {
        self.control.try_wait()?.map(Self::status).transpose()
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        self.control.kill()
    }
}

impl Sandbox {
    /// Prepare a new session. Its commands share only this policy and verified resources.
    pub fn start(&self) -> Result<Session, RunError> {
        let scope = BackendSession::start(self.session_backend()?)?;
        Ok(Session {
            sandbox: self.clone(),
            scope: Arc::new(scope),
        })
    }

    /// Select a single independent launch.
    pub fn one_shot(&self) -> OneShot {
        OneShot(self.clone())
    }
}

// Inject a blocked spawn and a failed kill to check admission ordering.
// Real process scheduling cannot place shutdown at these exact boundaries.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendCapabilities, BackendIdentity, SandboxBackend};
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    struct TestBackend {
        identity: BackendIdentity,
        kills: Arc<AtomicUsize>,
        pause: Option<Arc<Barrier>>,
        fail_first: bool,
    }

    struct Running(Arc<AtomicUsize>, bool);

    impl SandboxBackend for TestBackend {
        fn identity(&self) -> &BackendIdentity {
            &self.identity
        }

        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::new()
        }
    }

    impl Backend for TestBackend {
        fn launch(
            &self,
            _: BackendRequest<'_>,
            _: &PathResolutionContext,
        ) -> Result<Child, SandboxExecutionError> {
            if let Some(sync) = &self.pause {
                sync.wait();
                sync.wait();
            }
            Ok(Box::new(Running(self.kills.clone(), self.fail_first)))
        }
    }

    impl SandboxChild for Running {
        type Error = SandboxExecutionError;
        fn id(&self) -> u32 {
            1
        }

        fn stdin(&mut self) -> Option<&mut dyn Write> {
            None
        }

        fn stdout(&mut self) -> Option<&mut dyn Read> {
            None
        }

        fn stderr(&mut self) -> Option<&mut dyn Read> {
            None
        }

        fn try_wait(&mut self) -> Result<Option<ExitStatus>, Self::Error> {
            Ok(None)
        }

        fn wait(&mut self) -> Result<ExitStatus, Self::Error> {
            unreachable!()
        }

        fn kill(&mut self) -> Result<(), Self::Error> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 && self.1 {
                return Err(SandboxExecutionError::Wait {
                    source: Box::new(std::io::Error::other("test")),
                });
            }
            Ok(())
        }
    }

    fn fixture(fail_first: bool, pause: Option<Arc<Barrier>>) -> (Session, Arc<AtomicUsize>) {
        let kills = Arc::new(AtomicUsize::default());
        let backend = TestBackend {
            identity: BackendIdentity::new(),
            kills: kills.clone(),
            fail_first,
            pause,
        };
        (
            Session {
                sandbox: Sandbox::builder().build().unwrap(),
                scope: Arc::new(BackendSession::start(Arc::new(backend)).unwrap()),
            },
            kills,
        )
    }

    #[test]
    fn shutdown_retries_failed_termination_without_reopening() {
        let (a, ka) = fixture(true, None);
        let (b, kb) = fixture(false, None);
        let _first = a.command("first").spawn().unwrap();
        let _second = b.command("second").spawn().unwrap();
        let staged = a.command("staged");
        let approved = a
            .command("next")
            .plan()
            .unwrap()
            .into_authorized(None)
            .unwrap();
        assert!(a.shutdown().is_err());
        assert!(matches!(approved.launch(), Err(RunError::SessionClosed)));
        a.shutdown().unwrap();
        a.shutdown().unwrap();
        assert_eq!(ka.load(Ordering::SeqCst), 2);
        assert_eq!(kb.load(Ordering::SeqCst), 0);
        drop(a);
        assert!(matches!(staged.spawn(), Err(RunError::SessionClosed)));
        drop(b);
        assert_eq!(kb.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn shutdown_waits_for_admission_and_concurrent_callers_share_termination() {
        let sync = Arc::new(Barrier::new(2));
        let (session, kills) = fixture(false, Some(sync.clone()));
        std::thread::scope(|threads| {
            let opening = threads.spawn(|| session.command("tool").spawn().unwrap());
            sync.wait();
            let first = threads.spawn(|| session.shutdown());
            while !session.scope.lock().closing {
                std::thread::yield_now();
            }
            let second = threads.spawn(|| session.shutdown());
            assert!(matches!(
                session.command("late").spawn(),
                Err(RunError::SessionClosed)
            ));
            sync.wait();
            let mut child = opening.join().unwrap();
            first.join().unwrap().unwrap();
            second.join().unwrap().unwrap();
            assert!(child.wait().is_err());
            assert_eq!(kills.load(Ordering::SeqCst), 1);
        });
    }
}
