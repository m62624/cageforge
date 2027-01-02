// SPDX-License-Identifier: Apache-2.0

//! Session admission and shutdown. The registry lock protects ownership only.
//! Native calls, pipe I/O and child termination run outside this lock.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

use std::time::{Duration, Instant};

use crate::{
    Backend, BackendRequest, Child, ChildCompletion, Command, LaunchPlan, LaunchWarning,
    PathResolutionContext, RunError, Sandbox, SandboxChild, SandboxExecutionError, SharedChild,
    TraceJournal, journal_launch::launch_managed, native::confirmed_timeout, temp::TempStorage,
};

/// A reusable environment. Each accepted command keeps its original policy.
/// Dropping it stops outstanding commands. Use shutdown to observe errors.
pub struct Session {
    sandbox: Sandbox,
    pub(crate) scope: Arc<BackendSession>,
}

// Count operations until resources have been released outside the lock.
struct Admission<'a>(&'a Mutex<State>, &'a Condvar);

/// Supervises admitted children and holds their native resources.
#[doc(hidden)]
pub struct BackendSession {
    budget: cageforge_policy_compose::SessionBudget,
    state: Arc<Mutex<State>>,
    changed: Arc<Condvar>,
}

struct State {
    resources: Option<Arc<Environment>>,
    policy: Option<Sandbox>,
    pending: usize,
    closing: bool,
    draining: bool,
    children: Vec<Active>,
    approvals: VecDeque<(crate::GrantId, Option<u64>)>,
}

// A child that has not confirmed exit keeps the exact environment it used,
// including the private scratch directory and the native session lease.
struct Active {
    control: Arc<SharedChild>,
    _environment: Arc<Environment>,
}

struct Environment {
    backend: Arc<dyn Backend>,
    temp: TempStorage,
}

/// A policy-bound launch consumed by its first command.
pub struct OneShot(Sandbox);

struct SessionChild {
    registry: Weak<Mutex<State>>,
    changed: Arc<Condvar>,
    control: Arc<SharedChild>,
    stdin: Option<Box<dyn Write + Send>>,
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
}

impl Session {
    pub(crate) fn policy(&self) -> Result<Sandbox, RunError> {
        self.scope.current_policy(&self.sandbox)
    }

    pub(crate) fn initial_route(&self) -> crate::NetworkRoute {
        self.sandbox.network_route()
    }

    /// Read the effective IP route for the next command. An approved change
    /// takes effect when [Self::apply] succeeds. Running commands keep their route.
    pub fn network_route(&self) -> Result<crate::NetworkRoute, RunError> {
        Ok(self.policy()?.network_route())
    }

    /// Read the current aggregate proxy limits. For per-gateway settings,
    /// see [Self::gateway].
    pub fn network_limits(&self) -> Result<crate::NetworkLimits, RunError> {
        Ok(self.policy()?.network_limits())
    }

    /// Read cumulative admitted proxy payload bytes and active connections.
    /// All generations share these counters, including isolated approvals.
    /// Direct network traffic never passes through a proxy.
    pub fn network_usage(&self) -> Result<crate::NetworkUsage, RunError> {
        self.scope.ensure_open()?;
        Ok(self.scope.budget.meter().usage_snapshot())
    }

    /// Configure a command. It uses the current session policy when you
    /// plan it, build an approval request or launch it.
    pub fn command(&self, program: impl Into<OsString>) -> Command {
        self.sandbox
            .clone()
            .bound_command(program.into(), Some(Arc::downgrade(&self.scope)))
    }

    /// Select the profile program and arguments. Options affect only this invocation.
    /// Uses the same policy timing as [Self::command]. Returns an error
    /// when the profile does not specify a program.
    pub fn template_command(&self) -> Result<Command, RunError> {
        self.sandbox
            .clone()
            .bound_template(Some(Arc::downgrade(&self.scope)))
    }

    /// Read the owner's private Linux display choice. Each command and its
    /// descendants use their own display even after [Self::apply].
    pub fn linux_gui(&self) -> Result<crate::LinuxGuiMode, RunError> {
        self.scope.ensure_open()?;
        Ok(self.sandbox.linux_gui())
    }

    /// Read the gateway settings chosen when this session was opened.
    /// [Applying a grant](Self::apply) can change which destinations are
    /// reachable. It preserves the gateway timeouts and resource limits.
    pub fn gateway(&self) -> Result<&crate::GatewayConfig, RunError> {
        self.scope.ensure_open()?;
        Ok(self.sandbox.gateway())
    }

    /// Show the current policy for future commands. This does not run a program.
    pub fn explain(&self) -> Result<String, RunError> {
        self.policy()?.explain()
    }

    /// Bind a complete command to this session's current policy.
    /// The plan remains independent of later edits to the original command.
    pub fn plan(&self, command: &crate::CommandRequest) -> Result<LaunchPlan, RunError> {
        let mut plan = self.policy()?.plan(command)?;
        plan.session = Some(Arc::downgrade(&self.scope));
        Ok(plan)
    }

    /// Check whether all accepted commands have finished. Keep admission open.
    /// A confirmed timeout counts as finished. The child retains its error.
    pub fn is_idle(&self) -> Result<bool, RunError> {
        Ok(self.scope.is_idle()?)
    }

    /// Wait for all accepted commands to finish. Keep accepting new commands.
    /// A script waiting for a signal is still active. Return false on timeout.
    pub fn wait_idle(&self, timeout: Duration) -> Result<bool, RunError> {
        Ok(self.scope.wait_idle(timeout)?)
    }

    /// Stop accepting commands and wait for natural exit.
    /// On timeout, running commands continue. The session still rejects new commands.
    /// Retry this call or use [Session::shutdown] to stop the remaining commands.
    pub fn close(&self, timeout: Duration) -> Result<(), RunError> {
        self.scope.close(timeout)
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
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.pending -= 1;
        self.1.notify_all();
    }
}

impl State {
    fn check_admission(&self, base: Option<&Sandbox>) -> Result<(), RunError> {
        if self.closing {
            return Err(RunError::SessionClosed);
        }
        if let (Some(required), Some(current)) = (base, &self.policy)
            && !required.same_version(current)
        {
            return Err(RunError::StaleRequest);
        }
        Ok(())
    }
}

impl BackendSession {
    /// Start a session on the selected backend. Hold no database writer.
    pub fn start(backend: Arc<dyn Backend>) -> Result<Self, SandboxExecutionError> {
        let backend = backend.session_backend()?.unwrap_or(backend);
        Ok(Self {
            budget: cageforge_policy_compose::SessionBudget::new(crate::NetworkLimits::UNLIMITED),
            state: Arc::new(Mutex::new(State {
                resources: Some(Arc::new(Environment {
                    backend,
                    temp: TempStorage::default(),
                })),
                policy: None,
                pending: 0,
                closing: false,
                draining: false,
                children: Vec::new(),
                approvals: VecDeque::new(),
            })),
            changed: Arc::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn network_meter(&self) -> cageforge_policy_compose::NetworkMeter {
        self.budget.meter()
    }

    pub(crate) fn ensure_open(&self) -> Result<(), RunError> {
        self.lock().check_admission(None)
    }

    pub(crate) fn current_policy(&self, initial: &Sandbox) -> Result<Sandbox, RunError> {
        let state = self.lock();
        state.check_admission(None)?;
        Ok(state.policy.as_ref().unwrap_or(initial).clone())
    }

    pub(crate) fn check_version(&self, base: &Sandbox) -> Result<(), RunError> {
        self.lock().check_admission(Some(base))
    }

    // Remember an exact preflight for this version only. Never store an
    // expansion, any arguments, environment values or review text here.
    pub(crate) fn remember(
        &self,
        base: &Sandbox,
        key: crate::GrantId,
        until: Option<u64>,
    ) -> Result<(), RunError> {
        const LIMIT: usize = 256;
        let mut state = self.lock();
        state.check_admission(Some(base))?;
        state.approvals.retain(|(id, _)| *id != key);
        if state.approvals.len() == LIMIT {
            state.approvals.pop_front();
        }
        state.approvals.push_back((key, until));
        Ok(())
    }

    pub(crate) fn remembered(
        &self,
        base: &Sandbox,
        key: crate::GrantId,
        now: u64,
    ) -> Result<bool, RunError> {
        let mut state = self.lock();
        state.check_admission(Some(base))?;
        state
            .approvals
            .retain(|(_, expiry)| expiry.is_none_or(|time| time > now));
        Ok(state.approvals.iter().any(|(id, _)| *id == key))
    }

    pub(crate) fn check_update(&self, base: &Sandbox, updated: &Sandbox) -> Result<(), RunError> {
        self.check_bound(base, true, |backend| {
            updated.check_publication(backend, &crate::temp::TempStorage::default())
        })
    }

    // A review borrows the live generation only for the native check.
    // Count it as an admission so shutdown waits for the resources to drop.
    pub(crate) fn check_bound(
        &self,
        base: &Sandbox,
        isolated: bool,
        check: impl FnOnce(&dyn Backend) -> Result<(), RunError>,
    ) -> Result<(), RunError> {
        let _admission;
        let resources = {
            let mut state = self.lock();
            state.check_admission(Some(base))?;
            let resources = state.resources.clone().ok_or(RunError::SessionClosed)?;
            state.pending += 1;
            _admission = Admission(&self.state, &self.changed);
            resources
        };
        let fresh = if isolated {
            resources.backend.session_backend()?
        } else {
            None
        };
        check(fresh.as_deref().unwrap_or(resources.backend.as_ref()))?;
        self.check_version(base)
    }

    pub(crate) fn publish(
        &self,
        base: &Sandbox,
        updated: Sandbox,
        check: impl Fn() -> Result<(), RunError>,
    ) -> Result<(), RunError> {
        let _admission;
        let prior = {
            let mut state = self.lock();
            state.check_admission(Some(base))?;
            let prior = state.resources.clone().ok_or(RunError::SessionClosed)?;
            state.pending += 1;
            _admission = Admission(&self.state, &self.changed);
            prior
        };
        let backend = prior
            .backend
            .session_backend()?
            .unwrap_or_else(|| prior.backend.clone());
        let environment = Arc::new(Environment {
            backend,
            temp: TempStorage::default(),
        });
        updated.check_publication(environment.backend.as_ref(), &environment.temp)?;
        check()?;
        let mut state = self.lock();
        state.check_admission(Some(base))?;
        if !state
            .resources
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(old, &prior))
        {
            return Err(RunError::StaleRequest);
        }
        // Publication is the only mutation. Approval, failed preparation,
        // stale grants and changes to other sessions cannot affect the meter.
        self.budget.set_limits(updated.network_limits());
        state.approvals.clear();
        let old_policy = state.policy.replace(updated);
        let old_environment = state.resources.replace(environment);
        drop(state);
        drop((old_policy, old_environment));
        Ok(())
    }

    /// Run one authorized request and register its child before ending admission.
    pub fn launch(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        journal: Option<TraceJournal>,
    ) -> Result<Child, SandboxExecutionError> {
        // Only the low-level backend interface requires an execution error.
        self.launch_bound(request, context, journal, None, false)
            .map_err(|error| match error {
                RunError::Execution(source) => source,
                other => SandboxExecutionError::Spawn {
                    source: Box::new(other),
                },
            })
    }

    pub(crate) fn launch_bound(
        &self,
        request: BackendRequest<'_>,
        context: &PathResolutionContext,
        journal: Option<TraceJournal>,
        policy: Option<&Sandbox>,
        isolated: bool,
    ) -> Result<Child, RunError> {
        let mut state = self.lock();
        // Check and reserve under one lock, before any backend call.
        state.check_admission(policy)?;
        state.pending += 1;
        let _admission = Admission(&self.state, &self.changed);
        let environment = Arc::clone(state.resources.as_ref().expect("open session"));
        drop(state);
        let environment = if isolated {
            let backend = environment
                .backend
                .session_backend()?
                .unwrap_or_else(|| Arc::clone(&environment.backend));
            Arc::new(Environment {
                backend,
                temp: TempStorage::default(),
            })
        } else {
            environment
        };
        let mut child = launch_managed(
            environment.backend.as_ref(),
            request,
            context,
            journal,
            Some(&environment.temp),
        )?;
        let stdin = child.take_stdin();
        let stdout = child.take_stdout();
        let stderr = child.take_stderr();
        let control = Arc::new(SharedChild::new(child));
        self.lock().children.push(Active {
            control: control.clone(),
            _environment: environment,
        });
        Ok(Box::new(SessionChild {
            registry: Arc::downgrade(&self.state),
            changed: self.changed.clone(),
            control,
            stdin,
            stdout,
            stderr,
        }))
    }

    /// Poll native completion without consuming output or waiting for stdin.
    pub fn is_idle(&self) -> Result<bool, SandboxExecutionError> {
        let children: Vec<_> = {
            let state = self.lock();
            if state.draining {
                return Ok(false);
            }
            state
                .children
                .iter()
                .map(|entry| entry.control.clone())
                .collect()
        };
        for child in children {
            match child.try_wait() {
                Ok(None) => continue,
                Ok(Some(_)) => {}
                Err(error) if confirmed_timeout(&error) => {}
                Err(error) => return Err(error),
            }
            retire(&self.state, &self.changed, &child);
        }
        let state = self.lock();
        Ok(!state.draining && state.pending == 0 && state.children.is_empty())
    }

    /// Observe completion without changing admission.
    pub fn wait_idle(&self, timeout: Duration) -> Result<bool, SandboxExecutionError> {
        let start = Instant::now();
        loop {
            if self.is_idle()? {
                return Ok(true);
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Ok(false);
            }
            // Notifications wake admissions and explicit waits. Polling also
            // notices native exit when nobody called Child::wait.
            let _wait = self
                .changed
                .wait_timeout(self.lock(), remaining.min(Duration::from_millis(5)))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Close admission and drain without killing on timeout.
    pub fn close(&self, timeout: Duration) -> Result<(), RunError> {
        self.lock().closing = true;
        if !self.wait_idle(timeout)? {
            return Err(RunError::CloseTimeout);
        }
        Ok(self.shutdown()?)
    }

    /// Block new work, wait for admissions, and confirm child termination.
    pub fn shutdown(&self) -> Result<(), SandboxExecutionError> {
        let mut state = self.lock();
        state.closing = true;
        state = self
            .changed
            .wait_while(state, |s| s.pending != 0 || s.draining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.resources.is_none() {
            return Ok(());
        }
        state.draining = true;
        let children: Vec<_> = state
            .children
            .iter()
            .map(|entry| entry.control.clone())
            .collect();
        drop(state);
        let mut result = Ok(());
        for child in children {
            if let Err(error) = child.kill() {
                result = result.and(Err(error));
            }
        }
        let mut state = self.lock();
        if result.is_ok() {
            // A concurrent wait can retire the last child while kill runs.
            state = self
                .changed
                .wait_while(state, |s| s.pending != 0)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let children = std::mem::take(&mut state.children);
            state.approvals.clear();
            let resources = state.resources.take();
            let policy = state.policy.take();
            drop(state);
            drop(children);
            drop((resources, policy));
            state = self.lock();
        }
        state.draining = false;
        self.changed.notify_all();
        result
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        self.temp.clear();
    }
}

// Release backend resources and remove private directories outside the lock.
fn retire(registry: &Mutex<State>, changed: &Condvar, child: &Arc<SharedChild>) {
    let _retirement;
    let removed = {
        let mut state = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(index) = state
            .children
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.control, child))
        else {
            return;
        };
        state.pending += 1;
        _retirement = Admission(registry, changed);
        state.children.swap_remove(index)
    };
    drop(removed);
}

impl Drop for BackendSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl OneShot {
    /// Consume this launch and set its program.
    pub fn command(self, program: impl Into<OsString>) -> Command {
        self.0.bound_command(program.into(), None).once()
    }

    /// Consume this launch and select the configured program and arguments.
    /// Returns an error when there is no profile command.
    pub fn template_command(self) -> Result<Command, RunError> {
        self.0.bound_template(None).map(Command::once)
    }

    /// Bind an independent command to this single launch.
    pub fn plan(self, command: &crate::CommandRequest) -> Result<LaunchPlan, RunError> {
        self.0.plan(command).map(LaunchPlan::once)
    }
}

impl SessionChild {
    fn finished(&self) {
        if let Some(registry) = self.registry.upgrade() {
            retire(&registry, &self.changed, &self.control);
        }
    }

    fn on_error(&self, error: &SandboxExecutionError) {
        if confirmed_timeout(error) {
            self.finished();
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

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        self.stdin.take();
        let completion = self
            .control
            .wait()
            .inspect_err(|error| self.on_error(error))?;
        self.finished();
        Ok(completion)
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        let completion = self
            .control
            .try_wait()
            .inspect_err(|error| self.on_error(error))?;
        if completion.is_some() {
            self.finished();
        }
        Ok(completion)
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        self.control.kill()?;
        self.finished();
        Ok(())
    }
}

impl Drop for SessionChild {
    fn drop(&mut self) {
        self.stdin.take();
        // Keep a failed cleanup registered so shutdown can retry it.
        let _ = self.kill();
    }
}

impl Sandbox {
    /// Prepare a new session. Its commands share only this policy and verified resources.
    pub fn start(&self) -> Result<Session, RunError> {
        let scope = BackendSession::start(self.session_backend()?)?;
        scope.budget.set_limits(self.network_limits());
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

// Inject blocked admission, blocked cleanup and a failed kill to check ordering.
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
        on_drop: Option<Arc<Barrier>>,
        supports_proxy: bool,
    }

    struct Running {
        stopped: bool,
        poll_failure: bool,
        kills: Arc<AtomicUsize>,
        fail_first: bool,
        pause_kill: Option<Arc<Barrier>>,
    }

    impl TestBackend {
        fn pause_admission(&self) {
            if let Some(sync) = &self.pause {
                sync.wait();
                sync.wait();
            }
        }
    }

    impl Drop for TestBackend {
        fn drop(&mut self) {
            if let Some(sync) = &self.on_drop {
                sync.wait();
                sync.wait();
            }
        }
    }

    impl SandboxBackend for TestBackend {
        fn identity(&self) -> &BackendIdentity {
            &self.identity
        }

        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::new()
        }
    }

    impl Backend for TestBackend {
        fn check_session_policy(
            &self,
            request: BackendRequest<'_>,
            _: &PathResolutionContext,
        ) -> Result<(), SandboxExecutionError> {
            self.pause_admission();
            if !self.supports_proxy
                && request
                    .required_capabilities()
                    .supports(crate::BackendCapability::NetworkResolvedTargets)
            {
                return Err(SandboxExecutionError::Prepare {
                    source: Box::new(std::io::Error::other("fixture has no proxy")),
                });
            }
            Ok(())
        }

        fn launch(
            &self,
            request: BackendRequest<'_>,
            _: &PathResolutionContext,
        ) -> Result<Child, SandboxExecutionError> {
            self.pause_admission();
            Ok(Box::new(Running {
                stopped: false,
                poll_failure: request.command().command().program() == "poll-error",
                kills: self.kills.clone(),
                fail_first: self.fail_first,
                pause_kill: None,
            }))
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

        fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
            if std::mem::take(&mut self.poll_failure) {
                return Err(SandboxExecutionError::TryWait {
                    source: Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut)),
                });
            }
            Ok(self.stopped.then_some(ChildCompletion::Terminated))
        }

        fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
            unreachable!()
        }

        fn kill(&mut self) -> Result<(), Self::Error> {
            if let Some(sync) = self.pause_kill.take() {
                sync.wait();
                sync.wait();
            }
            if self.kills.fetch_add(1, Ordering::SeqCst) == 0 && self.fail_first {
                return Err(SandboxExecutionError::Wait {
                    source: Box::new(std::io::Error::other("test")),
                });
            }
            self.stopped = true;
            Ok(())
        }
    }

    fn fixture(fail_first: bool, pause: Option<Arc<Barrier>>) -> (Session, Arc<AtomicUsize>) {
        session_fixture(fail_first, pause, false)
    }

    fn session_fixture(
        fail_first: bool,
        pause: Option<Arc<Barrier>>,
        supports_proxy: bool,
    ) -> (Session, Arc<AtomicUsize>) {
        let kills = Arc::new(AtomicUsize::default());
        let backend = TestBackend {
            identity: BackendIdentity::new(),
            kills: kills.clone(),
            fail_first,
            pause,
            on_drop: None,
            supports_proxy,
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
    fn repeated_command_plans_share_one_network_snapshot() {
        use crate::{DomainAccess, NetworkDecision, PermissionMode};
        let (mut session, _) = session_fixture(false, None, true);
        let mut builder = Sandbox::builder().approval(PermissionMode::OnDemand);
        // Keep everyday CI light. The manual profile runs the same planning
        // and authorization path against a much larger snapshot.
        let size = if std::env::var_os("CAGEFORGE_CIDR_STRESS").is_some() {
            100_000
        } else {
            1024
        };
        for n in 0..size {
            let base = std::net::Ipv4Addr::from(0x0800_0000u32 + n);
            builder = builder.net(format!("{base}/32:443"), DomainAccess::Allow);
        }
        session.sandbox = builder.build().unwrap();
        let initial = session.policy().unwrap();
        let original = initial.policy().network().domains();
        let start = Barrier::new(32);
        let check = |index: i32| {
            let state = session.policy().unwrap();
            let plan = session
                .command("tool")
                .arg(index.to_string())
                .env("DEMO", index.to_string())
                .timeout(Duration::from_secs(2))
                .plan()
                .unwrap();
            assert!(std::ptr::eq(original, plan.policy().network().domains()));
            let effective = plan.effective_policy().unwrap();
            assert_eq!(
                effective
                    .network()
                    .decision_for_domain("8.0.0.1:443")
                    .unwrap(),
                NetworkDecision::Allow
            );
            assert_eq!(
                effective
                    .network()
                    .decision_for_domain("8.0.0.1:80")
                    .unwrap(),
                NetworkDecision::Deny
            );
            let permissions = state.resolved_permissions().unwrap();
            assert!(permissions.network().len() >= size as usize);
            plan.into_authorized().unwrap();
            permissions
        };
        let first = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..32)
                .map(|index| {
                    let start = &start;
                    let check = &check;
                    scope.spawn(move || {
                        start.wait();
                        check(index)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        for capabilities in first.iter() {
            assert!(std::ptr::eq(first[0].network(), capabilities.network()));
        }
        for i in 32..1_000 {
            assert!(std::ptr::eq(first[0].network(), check(i).network()));
        }
        assert_eq!(initial.projection_builds(), 1);
        let independent = initial.one_shot().command("tool").plan().unwrap();
        assert!(std::ptr::eq(
            original,
            independent.policy().network().domains()
        ));
        independent.into_authorized().unwrap();
        session.shutdown().unwrap();
    }

    #[test]
    fn retirement_remains_busy_while_the_last_environment_is_dropped() {
        let (session, kills) = fixture(false, None);
        let sync = Arc::new(Barrier::new(2));
        let control = Arc::new(SharedChild::new(Box::new(Running {
            stopped: false,
            poll_failure: false,
            kills: kills.clone(),
            fail_first: false,
            pause_kill: None,
        })));
        let backend = TestBackend {
            identity: BackendIdentity::new(),
            kills,
            pause: None,
            fail_first: false,
            on_drop: Some(sync.clone()),
            supports_proxy: false,
        };
        let scope = &session.scope;
        scope.lock().children.push(Active {
            control: control.clone(),
            _environment: Arc::new(Environment {
                backend: Arc::new(backend),
                temp: TempStorage::default(),
            }),
        });
        std::thread::scope(|threads| {
            threads.spawn(|| retire(&scope.state, &scope.changed, &control));
            sync.wait();
            let idle = session.is_idle();
            sync.wait();
            assert!(!idle.unwrap());
        });
        assert!(session.is_idle().unwrap());
        session.shutdown().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn display_survives_file_grants_and_proxy_changes_within_the_ceiling() {
        use crate::{
            Access, DomainAccess, GrantAuthority, LinuxGuiMode as Mode, NetworkRoute,
            PermissionMode, PermissionScope, PolicyCeiling,
        };
        let directory = tempfile::tempdir().unwrap();
        let owner = PolicyCeiling::builder()
            .net("example.org:443", DomainAccess::Allow)
            .build()
            .unwrap();
        for mode in [Mode::Wayland, Mode::X11, Mode::Auto] {
            let (mut session, _) = session_fixture(false, None, true);
            session.sandbox = Sandbox::builder()
                .approval(PermissionMode::OnDemand)
                .ceiling(&owner)
                .linux_gui(mode)
                .build()
                .unwrap();
            let first = session.command("first").plan().unwrap();
            let changes = session
                .request()
                .path(directory.path(), Access::Read)
                .build()
                .unwrap();
            assert_eq!(changes.proposed_policy().linux_gui(), mode);
            let host = GrantAuthority::new();
            let pending = session
                .request()
                .path(directory.path(), Access::ReadWrite)
                .build()
                .unwrap();
            let stale = host.approve(&pending, PermissionScope::Session).unwrap();
            let grant = host.approve(&changes, PermissionScope::Session).unwrap();
            session.apply(grant).unwrap();
            assert_eq!(session.linux_gui().unwrap(), mode);
            assert_eq!(first.linux_gui(), mode);
            assert!(matches!(first.check(), Err(RunError::StaleRequest)));
            let before = session.explain().unwrap();
            let policy = session.policy().unwrap();
            assert!(matches!(session.apply(stale), Err(RunError::StaleRequest)));
            assert!(session.policy().unwrap().same_version(&policy));
            assert_eq!(session.explain().unwrap(), before);
            assert_eq!(session.linux_gui().unwrap(), mode);
            assert!(matches!(
                session
                    .request()
                    .net("example.org:80", DomainAccess::Allow)
                    .build(),
                Err(RunError::CeilingExceeded { .. })
            ));
            assert_eq!(session.explain().unwrap(), before);
            for route in [
                NetworkRoute::Proxy,
                NetworkRoute::Offline,
                NetworkRoute::Proxy,
            ] {
                let previous = session.command("previous").plan().unwrap();
                let request = session.request();
                let update = if route == NetworkRoute::Offline {
                    request.offline()
                } else {
                    request.net("example.org:443", DomainAccess::Allow)
                }
                .build()
                .unwrap();
                assert_eq!(update.current_route(), previous.network_route());
                assert_eq!(update.proposed_route(), route);
                assert_eq!(update.proposed_policy().linux_gui(), mode);
                update.check().unwrap();
                let grant = host.approve(&update, PermissionScope::Session).unwrap();
                assert_eq!(session.network_route().unwrap(), previous.network_route());
                session.apply(grant).unwrap();
                assert!(matches!(previous.check(), Err(RunError::StaleRequest)));
                let next = session.command("next").plan().unwrap();
                assert_eq!(next.network_route(), route);
                assert_eq!(next.linux_gui(), mode);
                assert_eq!(next.gateway(), session.gateway().unwrap());
            }
            session.shutdown().unwrap();
            assert!(matches!(session.linux_gui(), Err(RunError::SessionClosed)));
        }
    }

    #[test]
    fn grants_are_session_local_and_publication_invalidates_old_requests() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};
        let (mut first, _) = fixture(false, None);
        let (mut other, _) = fixture(false, None);
        let path = tempfile::tempdir().unwrap();
        first.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .build()
            .unwrap();
        other.sandbox = first.sandbox.clone();
        let host = GrantAuthority::new();
        let ask = || {
            first
                .request()
                .path(path.path(), Access::Read)
                .build()
                .unwrap()
        };
        let a = ask();
        assert_eq!(a.reason(), None);
        assert!(matches!(
            host.approve(&a, PermissionScope::Launch),
            Err(RunError::ScopeMismatch)
        ));
        assert!(matches!(
            host.approve(&a, PermissionScope::Persistent),
            Err(RunError::ScopeMismatch)
        ));
        assert!(matches!(
            other.apply(host.approve(&a, PermissionScope::Session).unwrap()),
            Err(RunError::ForeignGrant)
        ));
        let b = ask();
        let builder = first.command("deferred");
        let plan = first.command("planned").plan().unwrap();
        let pending = host.approve(&b, PermissionScope::Session).unwrap();
        first
            .apply(host.approve(&a, PermissionScope::Session).unwrap())
            .unwrap();
        assert!(matches!(first.apply(pending), Err(RunError::StaleRequest)));
        assert!(matches!(
            host.approve(&a, PermissionScope::Session),
            Err(RunError::StaleRequest)
        ));
        assert!(matches!(plan.check(), Err(RunError::StaleRequest)));
        assert!(builder.spawn().is_ok());
        assert!(
            !first
                .policy()
                .unwrap()
                .same_version(&other.policy().unwrap())
        );
        assert!(
            other
                .request()
                .path(path.path(), Access::Read)
                .build()
                .is_ok()
        );
    }

    // Exercise the exact point at which an existing proxy observes a new
    // budget, independently of network scheduling or native server timing.
    #[test]
    fn session_network_limits_are_atomic_and_do_not_reset_usage() {
        use crate::{
            GrantAuthority, NetworkLimits, PermissionChange, PermissionMode, PermissionScope,
            PermissionSet, PolicyCeiling,
        };
        use std::num::{NonZeroU32, NonZeroU64};
        let limits = |mib: u64, connections| NetworkLimits {
            bytes: NonZeroU64::new(mib << 20),
            connections: NonZeroU32::new(connections),
        };
        let initial = limits(100, 2);
        let maximum = limits(1024, 4);
        let owner = PolicyCeiling::builder()
            .network_limits(maximum)
            .build()
            .unwrap();
        let (mut session, _) = session_fixture(false, None, true);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .network_limits(initial)
            .ceiling(&owner)
            .build()
            .unwrap();
        session.scope.budget.set_limits(initial);
        let request = |limits| session.request().network_limits(limits).build();
        let meter = || {
            session
                .command("client")
                .plan()
                .unwrap()
                .effective_policy()
                .unwrap()
                .network()
                .meter()
                .unwrap()
        };
        let old = meter();
        let slot = old.try_connect().unwrap();
        old.try_charge(80 << 20).unwrap();
        let previous = session.network_usage().unwrap();
        assert_eq!(previous.connections, 1);
        assert!(request(initial).is_err());
        for (invalid, field) in [
            (limits(2048, 2), "network_limits.bytes"),
            (limits(0, 2), "network_limits.bytes"),
            (limits(100, 5), "network_limits.connections"),
            (limits(100, 0), "network_limits.connections"),
        ] {
            assert!(
                matches!(request(invalid), Err(RunError::CeilingExceeded {field: actual}) if field == actual)
            );
        }
        let host = GrantAuthority::new();
        let approve =
            |r: &crate::SessionRequest| host.approve(r, PermissionScope::Session).unwrap();
        let stale = approve(&request(maximum).unwrap());
        let increase = request(limits(500, 4)).unwrap();
        increase.check().unwrap();
        assert_eq!(
            increase.changes(),
            &[PermissionChange::NetworkLimits {
                before: initial,
                after: limits(500, 4)
            }]
        );
        assert!(increase.narrow(PermissionSet::new()).is_err());
        assert!(host.approve(&increase, PermissionScope::Launch).is_err());
        let (other, _) = fixture(false, None);
        assert!(matches!(
            other.apply(approve(&increase)),
            Err(RunError::ForeignGrant)
        ));
        let grant = approve(&increase);
        assert_eq!(session.network_limits().unwrap(), initial);
        assert!(old.try_charge(21 << 20).is_err());
        session.apply(grant).unwrap();
        assert!(matches!(session.apply(stale), Err(RunError::StaleRequest)));
        assert_eq!(session.network_limits().unwrap(), limits(500, 4));
        assert_eq!(session.network_usage().unwrap(), previous);
        assert!(old.try_charge(21 << 20).is_err());
        let new = meter();
        assert!(new.try_charge(421 << 20).is_err());
        new.try_charge(20 << 20).unwrap();
        let mixed = request(limits(1024, 1)).unwrap();
        let reduced = mixed.narrow(PermissionSet::new()).unwrap();
        assert_eq!(reduced.proposed_network_limits(), limits(500, 1));
        session.apply(approve(&reduced)).unwrap();
        assert!(new.try_connect().is_none());
        drop(slot);
        assert!(old.try_connect().is_some());
        session
            .apply(approve(&request(limits(50, 1)).unwrap()))
            .unwrap();
        assert!(new.try_charge(1).is_err());
        assert!(meter().try_charge(1).is_err());
        assert_eq!(session.network_usage().unwrap().bytes, 100 << 20);
        session.apply(approve(&request(maximum).unwrap())).unwrap();
        assert_eq!(session.network_limits().unwrap(), maximum);
        assert_eq!(session.network_usage().unwrap().bytes, 100 << 20);
        session.shutdown().unwrap();
        assert!(session.network_usage().is_err());
    }

    #[test]
    fn session_network_limits_track_unlimited_usage_and_require_on_demand() {
        use crate::{
            DomainAccess, GrantAuthority, NetworkLimits, NetworkRoute, PermissionMode,
            PermissionScope,
        };
        let limited = NetworkLimits {
            bytes: std::num::NonZeroU64::new(5),
            connections: None,
        };
        for mode in [
            PermissionMode::Disabled,
            PermissionMode::Preflight,
            PermissionMode::OnDemand,
            PermissionMode::PreflightAndOnDemand,
        ] {
            let (mut session, _) = session_fixture(false, None, true);
            session.sandbox = Sandbox::builder().approval(mode).build().unwrap();
            let old = session
                .command("client")
                .plan()
                .unwrap()
                .effective_policy()
                .unwrap()
                .network()
                .meter()
                .unwrap();
            old.try_charge(5).unwrap();
            let change = session.request().network_limits(limited).build();
            if matches!(mode, PermissionMode::Disabled | PermissionMode::Preflight) {
                assert!(change.is_err());
                continue;
            }
            let host = GrantAuthority::new();
            let apply = |r: crate::SessionRequest| {
                session
                    .apply(host.approve(&r, PermissionScope::Session).unwrap())
                    .unwrap()
            };
            apply(change.unwrap());
            assert!(old.try_charge(1).is_err());
            let open = session
                .request()
                .net("api.example.org:443", DomainAccess::Allow)
                .build()
                .unwrap();
            assert_eq!(open.current_route(), NetworkRoute::Offline);
            assert_eq!(open.proposed_route(), NetworkRoute::Proxy);
            assert_eq!(open.proposed_network_limits(), limited);
            apply(open);
            let plan = session.command("client").plan().unwrap();
            assert_eq!(plan.network_limits(), limited);
            assert!(
                plan.effective_policy()
                    .unwrap()
                    .network()
                    .meter()
                    .unwrap()
                    .try_charge(1)
                    .is_err()
            );
            apply(
                session
                    .request()
                    .network_limits(NetworkLimits::UNLIMITED)
                    .build()
                    .unwrap(),
            );
            old.try_charge(1).unwrap();
            assert_eq!(session.network_usage().unwrap().bytes, 6);
        }
    }

    // Run separately in release mode. Only the native backend is stubbed.
    // Build, projection, grant validation and session publication are real.
    #[test]
    #[ignore = "manual CIDR review and publication measurements"]
    fn profile_network_approval_batches() {
        use crate::{
            DomainAccess::{Allow, Deny},
            GrantAuthority, PermissionMode, PermissionScope,
        };
        use std::{net::Ipv4Addr, time::Instant};
        let authority = GrantAuthority::new();
        let target = |i: u32| format!("{}/32:443", Ipv4Addr::from(0x0800_0000 + i));
        for count in [10_000, 100_000] {
            let (mut session, _) = session_fixture(false, None, true);
            let started = Instant::now();
            let mut sandbox = Sandbox::builder().approval(PermissionMode::OnDemand);
            for i in 0..count {
                sandbox = sandbox.net(target(i), Allow);
            }
            session.sandbox = sandbox.build().unwrap();
            eprintln!("{count} rules: builder {:?}", started.elapsed());
            for access in [Deny, Allow] {
                let mut request = session.request();
                for i in 0..1000 {
                    request = request.net(target(i * (count / 1000)), access);
                }
                let started = Instant::now();
                let change = request.build().unwrap();
                let built = started.elapsed();
                assert_eq!(change.changes().len(), 1000);
                let started = Instant::now();
                let projected = change.proposed_permissions().unwrap();
                let projected_time = started.elapsed();
                let expected = if access == Allow { count } else { count - 1000 };
                assert_eq!(projected.network().len(), expected as usize);
                let started = Instant::now();
                let approval = authority
                    .approve(&change, PermissionScope::Session)
                    .unwrap();
                let approved = started.elapsed();
                let started = Instant::now();
                session.apply(approval).unwrap();
                let applied = started.elapsed();
                eprintln!(
                    "{count} {access:?}: build {built:?} project {projected_time:?} approve {approved:?} apply {applied:?}"
                );
            }
            session.shutdown().unwrap();
        }
    }

    #[test]
    #[ignore = "manual overlapping CIDR interval measurements"]
    fn profile_nested_port_approvals() {
        use crate::{
            DomainAccess::{Allow, Deny},
            GrantAuthority, PermissionMode, PermissionScope, PolicyCeiling,
        };
        use std::time::Instant;
        let authority = GrantAuthority::new();
        for count in [1_000, 10_000] {
            let (mut session, _) = session_fixture(false, None, true);
            let target = |end| format!("8.8.8.0/24:1-{end}");
            let mut ceiling = PolicyCeiling::builder();
            for end in 1..=count {
                ceiling = ceiling.net(target(end), Allow);
            }
            session.sandbox = Sandbox::builder()
                .approval(PermissionMode::OnDemand)
                .ceiling(&ceiling.build().unwrap())
                .net(target(count), Allow)
                .build()
                .unwrap();
            for access in [Deny, Allow] {
                let mut request = session.request();
                for end in 1..=count {
                    request = request.net(target(end), access);
                }
                let started = Instant::now();
                let change = request.build().unwrap();
                let built = started.elapsed();
                assert_eq!(change.changes().len(), count);
                let started = Instant::now();
                let projected = change.proposed_permissions().unwrap();
                let projected_time = started.elapsed();
                assert_eq!(projected.network().is_empty(), access == Deny);
                session
                    .apply(
                        authority
                            .approve(&change, PermissionScope::Session)
                            .unwrap(),
                    )
                    .unwrap();
                eprintln!("{count} {access:?}: build {built:?} project {projected_time:?}");
            }
            session.shutdown().unwrap();
        }
    }

    #[test]
    fn applying_disjoint_intervals_never_fills_an_unapproved_port_or_subnet() {
        use crate::{
            DomainAccess::{Allow, Deny},
            GrantAuthority, NetworkDecision, PermissionMode, PermissionScope,
        };
        let (mut session, _) = session_fixture(false, None, true);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .offline()
            .build()
            .unwrap();
        let authority = GrantAuthority::new();
        let apply = |rules: &[&str], access| {
            let mut request = session.request();
            for rule in rules {
                request = request.net(*rule, access);
            }
            let request = request.build().unwrap();
            session
                .apply(
                    authority
                        .approve(&request, PermissionScope::Session)
                        .unwrap(),
                )
                .unwrap();
        };
        let check = |closed: bool| {
            let plan = session.command("client").plan().unwrap();
            let policy = plan.effective_policy().unwrap();
            for octet in 0..=9 {
                for port in 7999..=8011 {
                    let active = (8000..=8010).contains(&port) && port != 8005;
                    let revoked = closed && octet == 1 && (8003..=8007).contains(&port);
                    let expected = active && (octet < 4 || octet == 8) && !revoked;
                    let endpoint = format!("8.8.8.{octet}:{port}");
                    assert_eq!(
                        policy.network().decision_for_domain(&endpoint).unwrap()
                            == NetworkDecision::Allow,
                        expected,
                        "{endpoint} closed={closed}"
                    );
                }
            }
        };
        apply(
            &[
                "8.8.8.0/30:8000-8004",
                "8.8.8.0/30:8006-8010",
                "8.8.8.8/32:8000-8004",
                "8.8.8.8/32:8006-8010",
            ],
            Allow,
        );
        check(false);
        for _ in 0..3 {
            apply(&["8.8.8.1/32:8003-8007"], Deny);
            check(true);
            apply(&["8.8.8.1/32:8003-8004", "8.8.8.1/32:8006-8007"], Allow);
            check(false);
        }
    }

    #[test]
    fn nested_port_denials_keep_direct_and_dns_restrictions_separate() {
        use crate::{
            DomainAccess::{Allow, Deny},
            GrantAuthority, NetworkDecision, PermissionMode, PermissionScope,
        };
        let (mut session, _) = session_fixture(false, None, true);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .net("8.8.8.0/24:1-2000", Allow)
            .net("service.example:1-2000", Allow)
            .build()
            .unwrap();
        let authority = GrantAuthority::new();
        let apply = |r: &crate::SessionRequest| {
            session
                .apply(authority.approve(r, PermissionScope::Session).unwrap())
                .unwrap();
        };
        let mut close = session
            .request()
            .net("8.8.8.8:512-1500", Deny)
            .net("8.8.8.8/32:384-640", Deny);
        for end in 1..=1024 {
            close = close.net(format!("8.8.8.0/24:1-{end}"), Deny);
        }
        apply(&close.build().unwrap());
        let reopen = session
            .request()
            .net("8.8.8.8:256-768", Allow)
            .net("8.8.8.8/32:512-640", Allow)
            .build()
            .unwrap();
        let review: serde_json::Value =
            serde_json::from_str(&reopen.review_json().unwrap()).unwrap();
        assert_eq!(
            review["dns_reopened"],
            serde_json::json!(["8.8.8.8/32:256-768"])
        );
        apply(&reopen);
        let plan = session.command("tool").plan().unwrap();
        let effective = plan.effective_policy().unwrap();
        let net = effective.network();
        for host in ["8.8.8.7", "8.8.8.8", "8.8.8.9"] {
            for port in [
                1, 255, 256, 511, 512, 640, 641, 768, 769, 1024, 1025, 1500, 1501,
            ] {
                let reopened = host == "8.8.8.8" && (256..=768).contains(&port);
                let direct = net.decision_for_domain(&format!("{host}:{port}")).unwrap();
                let resolved = net
                    .decision_for_domain_with_resolved_ips(
                        &format!("service.example:{port}"),
                        &[host.parse().unwrap()],
                    )
                    .unwrap();
                let denied = port <= 1024 || (host == "8.8.8.8" && (512..=1500).contains(&port));
                assert_eq!(
                    direct == NetworkDecision::Allow,
                    reopened || !denied,
                    "{host}:{port}"
                );
                assert_eq!(
                    resolved == NetworkDecision::Allow,
                    reopened || port > 1024,
                    "{host}:{port}"
                );
            }
        }
        session.shutdown().unwrap();
    }

    #[test]
    fn reopening_part_of_a_temporary_prefix_requires_a_fresh_session_grant() {
        use crate::{
            DomainAccess::{Allow, Deny},
            GrantAuthority, NetworkDecision, PermissionMode, PermissionScope, PermissionSet,
        };
        let (mut session, _) = session_fixture(false, None, true);
        let (mut peer, _) = session_fixture(false, None, true);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .net("8.8.8.0/24:440-446", Allow)
            .net("8.8.8.42/32:443", Deny)
            .net("[fd12::/48]:440-446", Allow)
            .net("service.example:440-446", Allow)
            .build()
            .unwrap();
        peer.sandbox = session.sandbox.clone();
        let authority = GrantAuthority::new();
        let approve =
            |r: &crate::SessionRequest| authority.approve(r, PermissionScope::Session).unwrap();
        let check = |s: &crate::Session, endpoint: &str, allowed: bool| {
            let plan = s.command("tool").plan().unwrap();
            let result = plan
                .effective_policy()
                .unwrap()
                .network()
                .decision_for_domain(endpoint)
                .unwrap();
            assert_eq!(result == NetworkDecision::Allow, allowed, "{endpoint}");
        };
        let dns = |ip: &str, allowed: bool| {
            let plan = session.command("tool").plan().unwrap();
            let result = plan
                .effective_policy()
                .unwrap()
                .network()
                .decision_for_domain_with_resolved_ips(
                    "service.example:443",
                    &[ip.parse().unwrap()],
                )
                .unwrap();
            assert_eq!(result == NetworkDecision::Allow, allowed, "{ip}");
        };
        let close = session
            .request()
            .net("8.8.8.0/24:441-445", Deny)
            .net("[fd12::/48]:443", Deny)
            .net("service.example:440-442", Deny)
            .build()
            .unwrap();
        let pending = approve(&close);
        assert!(matches!(
            peer.apply(approve(&close)),
            Err(RunError::ForeignGrant)
        ));
        let active = approve(&close);
        check(&session, "8.8.8.9:443", true);
        dns("8.8.8.9", true);
        session.apply(active).unwrap();
        assert!(matches!(
            session.apply(pending),
            Err(RunError::StaleRequest)
        ));
        check(&peer, "8.8.8.9:443", true);
        check(&session, "8.8.8.9:443", false);
        dns("8.8.8.9", false);
        assert!(matches!(
            session.request().net("8.8.8.0/24:443", Allow).build(),
            Err(RunError::AccessConflict)
        ));
        let reopen = session
            .request()
            .net("8.8.8.9:443", Allow)
            .net("[fd12:0:0:1::/64]:443", Allow)
            .net("service.example:441", Allow)
            .build()
            .unwrap();
        let subset = reopen
            .narrow(
                PermissionSet::new()
                    .with_network(crate::NetworkCapability::new("8.8.8.9:443").unwrap()),
            )
            .unwrap();
        let review: serde_json::Value =
            serde_json::from_str(&subset.review_json().unwrap()).unwrap();
        assert_eq!(
            review["dns_reopened"],
            serde_json::json!(["8.8.8.9/32:443"])
        );
        session.apply(approve(&reopen)).unwrap();
        dns("8.8.8.9", true);
        dns("8.8.8.10", false);
        for (name, allowed) in [
            ("8.8.8.9:443", true),
            ("8.8.8.9:442", false),
            ("8.8.8.9:444", false),
            ("8.8.8.10:443", false),
            ("8.8.8.10:446", true),
            ("8.8.8.42:443", false),
            ("[fd12:0:0:1::ff]:443", true),
            ("[fd12:0:0:2::ff]:443", false),
            ("service.example:440", false),
            ("service.example:441", true),
            ("service.example:442", false),
        ] {
            check(&session, name, allowed);
        }
        session
            .apply(approve(&session.request().offline().build().unwrap()))
            .unwrap();
        session
            .apply(approve(
                &session
                    .request()
                    .net("8.8.8.16/28:443", Allow)
                    .build()
                    .unwrap(),
            ))
            .unwrap();
        check(&session, "8.8.8.16:443", true);
        check(&session, "8.8.8.9:443", false);
        check(&session, "service.example:443", false);
        assert!(matches!(
            session.request().net("8.8.8.42:443", Allow).build(),
            Err(RunError::AccessConflict)
        ));
        session.shutdown().unwrap();
        peer.shutdown().unwrap();
    }

    #[test]
    fn session_network_changes_respect_ports_owner_and_offline_reset() {
        use crate::{
            Access, DomainAccess, FilesystemDecision, GrantAuthority,
            NetworkDecision::{Allow, Deny},
            NetworkRoute, PermissionMode, PermissionScope, PolicyCeiling,
        };
        let (mut session, _) = session_fixture(false, None, true);
        let project = tempfile::tempdir().unwrap();
        let owner = PolicyCeiling::builder()
            .net("*.example.org:443", DomainAccess::Allow)
            .net("api.example.org:8443", DomainAccess::Allow)
            .net("blocked.example.org", DomainAccess::Deny)
            .build()
            .unwrap();
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .ceiling(&owner)
            .path(project.path(), Access::Read)
            .net("*.example.org:443", DomainAccess::Allow)
            .net("api.example.org:8443", DomainAccess::Allow)
            .net("private.example.org", DomainAccess::Deny)
            .build()
            .unwrap();

        let host = GrantAuthority::new();
        let apply = |request: crate::SessionRequest| {
            request.check().unwrap();
            let grant = host.approve(&request, PermissionScope::Session).unwrap();
            session.apply(grant).unwrap();
        };
        let verify = |route, api, alternate, peer| {
            let plan = session.command("client").plan().unwrap();
            assert_eq!(plan.gateway(), session.sandbox.gateway());
            assert_eq!(session.network_route().unwrap(), route);
            assert_eq!(plan.network_route(), route);
            let policy = plan.effective_policy().unwrap();
            for (endpoint, expected) in [
                ("api.example.org:443", api),
                ("api.example.org:8443", alternate),
                ("peer.example.org:443", peer),
                ("api.example.org:80", Deny),
                ("example.org:443", Deny),
                ("private.example.org:443", Deny),
                ("blocked.example.org:443", Deny),
            ] {
                assert_eq!(
                    policy.network().decision_for_domain(endpoint).unwrap(),
                    expected,
                    "{endpoint}"
                );
            }
            assert_eq!(
                plan.policy()
                    .filesystem()
                    .access_for_path(project.path(), plan.context())
                    .unwrap(),
                FilesystemDecision::Read
            );
        };
        let change = |endpoint: &str, access| session.request().net(endpoint, access).build();
        let already_denied = |endpoint: &str| {
            let result = change(endpoint, DomainAccess::Deny);
            assert!(
                matches!(result, Err(RunError::AccessConflict)),
                "{endpoint}"
            );
        };
        verify(NetworkRoute::Proxy, Allow, Allow, Allow);
        for pattern in ["*.example.org:443", "api.example.org:444-443"] {
            let result = change(pattern, DomainAccess::Deny);
            assert!(matches!(result, Err(RunError::Policy(_))), "{pattern}");
        }
        for endpoint in [
            "elsewhere.test",
            "example.org",
            "private.example.org",
            "blocked.example.org",
            "api.example.org:80",
        ] {
            already_denied(endpoint);
        }
        let close = change("api.example.org:443", DomainAccess::Deny).unwrap();
        assert!(matches!(
            host.approve(&close, PermissionScope::Launch),
            Err(RunError::ScopeMismatch)
        ));
        let grant = host.approve(&close, PermissionScope::Session).unwrap();
        // Approval alone cannot affect a running session.
        verify(NetworkRoute::Proxy, Allow, Allow, Allow);
        session.apply(grant).unwrap();
        assert!(matches!(close.check(), Err(RunError::StaleRequest)));
        verify(NetworkRoute::Proxy, Deny, Allow, Allow);
        already_denied("api.example.org:443");
        apply(change("api.example.org:443", DomainAccess::Allow).unwrap());
        verify(NetworkRoute::Proxy, Allow, Allow, Allow);
        apply(change("api.example.org", DomainAccess::Deny).unwrap());
        verify(NetworkRoute::Proxy, Deny, Deny, Allow);
        already_denied("api.example.org");
        apply(change("peer.example.org", DomainAccess::Deny).unwrap());
        verify(NetworkRoute::Proxy, Deny, Deny, Deny);
        already_denied("peer.example.org");
        apply(session.request().offline().build().unwrap());
        verify(NetworkRoute::Offline, Deny, Deny, Deny);
        already_denied("api.example.org");
        for endpoint in [
            "api.example.org",
            "api.example.org:80",
            "example.org:443",
            "blocked.example.org:443",
        ] {
            let result = change(endpoint, DomainAccess::Allow);
            let Err(RunError::CeilingExceeded { field }) = result else {
                panic!("owner should block {endpoint}");
            };
            assert_eq!(field, "network.domains");
        }
        assert!(matches!(
            change("private.example.org:443", DomainAccess::Allow),
            Err(RunError::AccessConflict)
        ));
        verify(NetworkRoute::Offline, Deny, Deny, Deny);
        apply(change("api.example.org:443", DomainAccess::Allow).unwrap());
        verify(NetworkRoute::Proxy, Allow, Deny, Deny);
        session.shutdown().unwrap();
        assert!(matches!(
            session.network_route(),
            Err(RunError::SessionClosed)
        ));
    }

    #[cfg(feature = "config")]
    #[test]
    fn direct_client_cannot_publish_part_of_a_mixed_proxy_change() {
        use crate::{Access, Config, DomainAccess, GrantAuthority, NetworkRoute, PermissionScope};
        let (mut session, _) = fixture(false, None);
        let data = tempfile::tempdir().unwrap();
        let extra = tempfile::tempdir().unwrap();
        let profile = Config::from_toml(
            r#"
            default_profile = "client"
            [profiles.client.approval]
            mode = "on-demand"
            [profiles.client.command]
            program = "client"
            [profiles.client.filesystem]
            paths = [{path = ".", access = "read-write"}]
            [profiles.client.network]
            mode = "enabled"
            domain_mode = "enabled"
            local_network_access = "allow"
            unix_socket_mode = "enabled"
            gateway.dns_timeout_ms = 1234
            [profiles.client.platforms.windows.local_ipc]
            windows_named_pipe_mode = "os_policy"
        "#,
        )
        .unwrap()
        .resolve_default()
        .unwrap();
        session.sandbox = Sandbox::from_profile(&profile, data.path(), None).unwrap();
        let before = session.explain().unwrap();
        let propose = |session: &Session| {
            session
                .request()
                .path(data.path(), Access::Read)
                .path(extra.path(), Access::Read)
                .net("service.test:443", DomainAccess::Deny)
                .build()
                .unwrap()
        };
        let change = propose(&session);
        assert_eq!(change.current_route(), NetworkRoute::Direct);
        assert_eq!(change.proposed_route(), NetworkRoute::Proxy);
        assert_eq!(change.additional().filesystem().len(), 1);
        assert_eq!(change.revoked().filesystem().len(), 1);
        assert_eq!(change.revoked().network().len(), 1);
        assert!(change.check().is_err());
        let grant = GrantAuthority::new()
            .approve(&change, PermissionScope::Session)
            .unwrap();
        assert!(session.apply(grant).is_err());
        assert_eq!(session.explain().unwrap(), before);
        assert_eq!(session.network_route().unwrap(), NetworkRoute::Direct);
        assert!(session.policy().unwrap().same_version(&session.sandbox));
        session.shutdown().unwrap();

        let (mut compatible, _) = session_fixture(false, None, true);
        compatible.sandbox = session.sandbox.clone();
        let cap = crate::NetworkLimits {
            bytes: std::num::NonZeroU64::new(100),
            connections: None,
        };
        assert!(compatible.request().network_limits(cap).build().is_err());
        let change = propose(&compatible);
        let deferred = compatible.template_command().unwrap().arg("later");
        let grant = GrantAuthority::new()
            .approve(&change, PermissionScope::Session)
            .unwrap();
        compatible.apply(grant).unwrap();
        // A process from the initial Direct generation can still be running.
        assert!(compatible.request().network_limits(cap).build().is_err());
        let plan = deferred.plan().unwrap();
        assert_eq!(plan.command().command().args()[0], "later");
        assert_eq!(compatible.network_route().unwrap(), NetworkRoute::Proxy);
        assert_eq!(plan.network_route(), NetworkRoute::Proxy);
        assert_eq!(plan.gateway(), profile.network_gateway());
        assert_eq!(
            plan.policy().network().unix_socket_mode(),
            crate::UnixSocketMode::Enabled
        );
        compatible.shutdown().unwrap();
    }

    #[test]
    fn only_one_concurrent_extension_can_publish() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};
        let (mut session, _) = fixture(false, None);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .build()
            .unwrap();
        let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let grants = roots.each_ref().map(|dir| {
            let request = session
                .request()
                .path(dir.path(), Access::Read)
                .build()
                .unwrap();
            GrantAuthority::new()
                .approve(&request, PermissionScope::Session)
                .unwrap()
        });
        let start = Barrier::new(2);
        let results = std::thread::scope(|s| {
            let run = |grant| {
                start.wait();
                session.apply(grant)
            };
            grants
                .map(|grant| s.spawn(move || run(grant)))
                .map(|t| t.join().unwrap())
        });
        assert_eq!(results.iter().filter(|v| v.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|v| matches!(v, Err(RunError::StaleRequest)))
                .count(),
            1
        );
    }

    #[test]
    fn plan_and_launch_review_recheck_admission_after_native_preparation() {
        for review in [false, true] {
            let sync = Arc::new(Barrier::new(2));
            let (mut session, kills) = fixture(false, Some(sync.clone()));
            session.sandbox = Sandbox::builder()
                .approval(crate::PermissionMode::Preflight)
                .build()
                .unwrap();
            let plan = session.command("tool").plan().unwrap();
            let request = plan.clone().request().build().unwrap();
            std::thread::scope(|threads| {
                let checking = threads.spawn(|| {
                    if review {
                        request.check()
                    } else {
                        plan.check()
                    }
                });
                sync.wait();
                let stopping = threads.spawn(|| session.shutdown());
                while !session.scope.lock().closing {
                    std::thread::yield_now();
                }
                let retained = !stopping.is_finished() && session.scope.lock().resources.is_some();
                sync.wait();
                assert!(retained);
                assert!(matches!(
                    checking.join().unwrap(),
                    Err(RunError::SessionClosed)
                ));
                stopping.join().unwrap().unwrap();
            });
            assert_eq!(kills.load(Ordering::SeqCst), 0);
            assert!(matches!(plan.check(), Err(RunError::SessionClosed)));
        }
    }

    #[test]
    fn shutdown_cancels_publication_during_the_backend_policy_check() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};
        let sync = Arc::new(Barrier::new(2));
        let (mut session, kills) = fixture(false, Some(sync.clone()));
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .build()
            .unwrap();
        let path = tempfile::tempdir().unwrap();
        let request = session
            .request()
            .path(path.path(), Access::Read)
            .build()
            .unwrap();
        let grant = GrantAuthority::new()
            .approve(&request, PermissionScope::Session)
            .unwrap();
        std::thread::scope(|threads| {
            let applying = threads.spawn(|| session.apply(grant));
            sync.wait();
            let stopping = threads.spawn(|| session.shutdown());
            while !session.scope.lock().closing {
                std::thread::yield_now();
            }
            // The candidate is still in the backend. Shutdown must keep the
            // original resources alive without publishing the candidate.
            let idle = session.is_idle();
            let retained = {
                let state = session.scope.lock();
                state.resources.is_some() && state.policy.is_none()
            };
            let finished = stopping.is_finished();
            sync.wait();
            assert!(!idle.unwrap());
            assert!(retained);
            assert!(!finished);
            assert!(matches!(
                applying.join().unwrap(),
                Err(RunError::SessionClosed)
            ));
            stopping.join().unwrap().unwrap();
        });
        assert!(session.is_idle().unwrap());
        assert!(session.scope.lock().resources.is_none());
        assert_eq!(kills.load(Ordering::SeqCst), 0);
        assert!(matches!(request.check(), Err(RunError::SessionClosed)));
        session.shutdown().unwrap();
    }

    #[test]
    fn preflight_memory_is_exact_and_clears_on_publication() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};
        let (mut session, _) = fixture(false, None);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::PreflightAndOnDemand)
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let extra = tempfile::tempdir().unwrap();
        let executable = root.path().join("reader");
        std::fs::write(&executable, b"test").unwrap();
        let host = GrantAuthority::new();
        let command = || session.command(&executable).arg("first");
        assert!(command().spawn().is_err());
        let request = command().request().build().unwrap();
        let grant = host.approve(&request, PermissionScope::Session).unwrap();
        drop(request.spawn(grant).unwrap());
        drop(command().spawn().unwrap());
        assert!(session.command(&executable).arg("second").spawn().is_err());
        let queued = command().plan().unwrap().into_authorized().unwrap();
        std::fs::write(&executable, b"updated").unwrap();
        assert!(queued.launch().is_err());
        std::fs::write(&executable, b"test").unwrap();
        let expanded = command()
            .request()
            .path(extra.path(), Access::Read)
            .build()
            .unwrap();
        assert!(matches!(
            host.approve(&expanded, PermissionScope::Session),
            Err(RunError::ScopeMismatch)
        ));
        let delayed = command().plan().unwrap();
        let pending = command().request();
        let frozen = command().request().build().unwrap();
        let all = session
            .request()
            .path(extra.path(), Access::Read)
            .build()
            .unwrap();
        session
            .apply(host.approve(&all, PermissionScope::Session).unwrap())
            .unwrap();
        assert!(matches!(
            delayed.into_authorized(),
            Err(RunError::StaleRequest)
        ));
        assert!(matches!(frozen.check(), Err(RunError::StaleRequest)));
        assert!(pending.build().unwrap().check().is_ok());
        assert!(matches!(
            command().spawn(),
            Err(RunError::Approval(
                crate::PreflightAccessError::GrantRequired
            ))
        ));
        let abandoned = command().plan().unwrap();
        drop(session);
        assert!(matches!(
            abandoned.into_authorized(),
            Err(RunError::SessionClosed)
        ));
    }

    #[test]
    fn close_stops_admission_without_killing_a_waiting_script() {
        let (session, kills) = fixture(false, None);
        assert!(session.is_idle().unwrap());
        assert!(session.wait_idle(Duration::ZERO).unwrap());
        let mut child = session.command("script").spawn().unwrap();
        assert!(!session.wait_idle(Duration::ZERO).unwrap());
        assert!(matches!(
            session.close(Duration::ZERO),
            Err(RunError::CloseTimeout)
        ));
        assert!(matches!(
            session.command("late").spawn(),
            Err(RunError::SessionClosed)
        ));
        assert_eq!(kills.load(Ordering::SeqCst), 0);
        child.kill().unwrap();
        assert_eq!(
            child.wait_timeout(Duration::ZERO).unwrap(),
            Some(ChildCompletion::Terminated)
        );
        session.close(Duration::ZERO).unwrap();
        assert_eq!(child.wait().unwrap(), ChildCompletion::Terminated);
        session.close(Duration::ZERO).unwrap();
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn transport_timeout_is_not_a_confirmed_process_timeout() {
        for session_first in [false, true] {
            let (session, kills) = fixture(false, None);
            let mut child = session.command("poll-error").spawn().unwrap();
            if session_first {
                assert!(session.is_idle().is_err());
            } else {
                assert!(matches!(
                    child.try_wait(),
                    Err(SandboxExecutionError::TryWait { .. })
                ));
            }
            assert!(!session.is_idle().unwrap());
            assert_eq!(kills.load(Ordering::SeqCst), 0);
            session.shutdown().unwrap();
            assert_eq!(kills.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn session_journals_follow_the_normal_admission_and_shutdown_paths() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};
        let (mut session, _) = fixture(false, None);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let report = root.path().join("report");
        let program = root.path().join("tool");
        let log = root.path().join("trace.jsonl");
        std::fs::write(&report, b"data").unwrap();
        std::fs::write(&program, b"tool").unwrap();
        let command = || session.command(&program);
        let journal = || TraceJournal::open(&log).unwrap();
        let request = command()
            .request()
            .path(&report, Access::Read)
            .build()
            .unwrap();
        let grant = GrantAuthority::new()
            .approve(&request, PermissionScope::Launch)
            .unwrap();
        let mut granted = request.spawn_with_journal(grant, journal()).unwrap();
        let mut ordinary = command().spawn_with_journal(journal()).unwrap();
        let plan = command().plan().unwrap().into_authorized().unwrap();
        let mut planned = plan.launch_with_journal(journal()).unwrap();
        assert!(!session.is_idle().unwrap());
        session.shutdown().unwrap();
        for child in [&mut ordinary, &mut planned, &mut granted] {
            assert_eq!(child.wait().unwrap(), ChildCompletion::Terminated);
        }
        let events = std::fs::read_to_string(&log).unwrap();
        let stopped: std::collections::HashSet<_> = events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["event"]["operation"] == "workload_terminated")
            .map(|event| event["run_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(stopped.len(), 3);
        assert!(matches!(
            command().spawn_with_journal(journal()),
            Err(RunError::SessionClosed)
        ));
        assert_eq!(std::fs::read_to_string(log).unwrap(), events);
    }

    #[test]
    fn failed_cleanup_after_child_drop_stays_active() {
        let (session, kills) = fixture(true, None);
        drop(session.command("script").spawn().unwrap());
        assert!(!session.is_idle().unwrap());
        session.shutdown().unwrap();
        assert!(session.is_idle().unwrap());
        assert_eq!(kills.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_queued_launch_reports_the_session_decision_before_spawning() {
        use crate::{Access, GrantAuthority, PermissionMode, PermissionScope};

        let (mut session, kills) = fixture(false, None);
        session.sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .build()
            .unwrap();
        let queue = || {
            session
                .command("tool")
                .plan()
                .unwrap()
                .into_authorized()
                .unwrap()
        };
        let stale = queue();
        let dir = tempfile::tempdir().unwrap();
        let change = session
            .request()
            .path(dir.path(), Access::Read)
            .build()
            .unwrap();
        let grant = GrantAuthority::new()
            .approve(&change, PermissionScope::Session)
            .unwrap();
        session.apply(grant).unwrap();

        let closed = queue();
        let stale_error = stale.launch().err().expect("superseded policy");
        assert!(
            matches!(stale_error, RunError::StaleRequest),
            "{stale_error:?}"
        );
        assert_eq!(
            stale_error.approval_diagnostic().unwrap().code,
            "approval_stale_request"
        );

        // Place shutdown after the caller's last check. Test admission itself
        // so an earlier check in launch() cannot mask a wrapped spawn error.
        let base = session.policy().unwrap();
        session.scope.check_version(&base).unwrap();
        session.shutdown().unwrap();
        let closed_error = session
            .scope
            .launch_bound(closed.request(), closed.context(), None, Some(&base), false)
            .err()
            .expect("closed session");
        assert!(
            matches!(closed_error, RunError::SessionClosed),
            "{closed_error:?}"
        );
        assert_eq!(
            closed_error.approval_diagnostic().unwrap().code,
            "session_closed"
        );
        assert_eq!(kills.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn shutdown_retries_failed_termination_without_reopening() {
        let (a, ka) = fixture(true, None);
        let (b, kb) = fixture(false, None);
        let _first = a.command("first").spawn().unwrap();
        let _second = b.command("second").spawn().unwrap();
        let staged = a.command("staged");
        let approved = a.command("next").plan().unwrap().into_authorized().unwrap();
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
    fn zero_deadline_close_does_not_wait_for_a_concurrent_kill() {
        let (session, kills) = fixture(false, None);
        let sync = Arc::new(Barrier::new(2));
        let control = Arc::new(SharedChild::new(Box::new(Running {
            stopped: false,
            poll_failure: false,
            kills: kills.clone(),
            fail_first: false,
            pause_kill: Some(sync.clone()),
        })));
        {
            let mut state = session.scope.lock();
            let environment = state.resources.clone().unwrap();
            state.children.push(Active {
                control: control.clone(),
                _environment: environment,
            });
        }
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let stopping = threads.spawn(|| session.shutdown());
            sync.wait();
            threads.spawn(|| {
                // The poll represents a snapshot taken just before shutdown.
                let poll = control.try_wait();
                send.send((poll, session.close(Duration::ZERO))).unwrap();
            });
            let observed = receive.recv_timeout(Duration::from_secs(5));
            sync.wait();
            let (poll, close) = observed.expect("poll and close must return before kill");
            assert_eq!(poll.unwrap(), None);
            assert!(matches!(close, Err(RunError::CloseTimeout)));
            stopping.join().unwrap().unwrap();
        });
        assert_eq!(kills.load(Ordering::SeqCst), 1);
        assert_eq!(
            control.try_wait().unwrap(),
            Some(ChildCompletion::Terminated)
        );
        session.close(Duration::ZERO).unwrap();
    }

    #[test]
    fn shutdown_waits_for_admission_and_concurrent_callers_share_termination() {
        let sync = Arc::new(Barrier::new(2));
        let (session, kills) = fixture(false, Some(sync.clone()));
        std::thread::scope(|threads| {
            let opening = threads.spawn(|| session.command("tool").spawn().unwrap());
            sync.wait();
            assert!(!session.is_idle().unwrap());
            assert!(matches!(
                session.close(Duration::ZERO),
                Err(RunError::CloseTimeout)
            ));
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
            assert_eq!(child.wait().unwrap(), ChildCompletion::Terminated);
            assert_eq!(child.try_wait().unwrap(), Some(ChildCompletion::Terminated));
            assert_eq!(kills.load(Ordering::SeqCst), 1);
        });
    }
}
