// SPDX-License-Identifier: Apache-2.0

use std::{
    error::Error,
    io::{Cursor, Read, Write},
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use cageforge_backend_api::{
    Backend, BackendCapabilities, BackendContractError, BackendIdentity, BackendRequest,
    ChildCompletion, ChildStreams, DiagnosticTraceRecorder, LaunchWarning, PreparedBackendRequest,
    PreparedExecution, ProcessAccessError, SandboxBackend, SandboxChild, SandboxExecutionError,
    TraceOperation, TraceOutcome,
};
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
use cageforge_policy::{PathResolutionContext, SandboxPolicy};
use cageforge_policy_compose::{CompositionRequest, EffectiveSandbox, PolicyCeiling, compose};

struct FixtureBackend {
    identity: BackendIdentity,
    capabilities: BackendCapabilities,
    state: Arc<State>,
}

struct Child {
    state: Arc<State>,
    id: u32,
    input: Cursor<Vec<u8>>,
    output: Cursor<Vec<u8>>,
    error: Cursor<Vec<u8>>,
    finished: Option<ChildCompletion>,
}

#[derive(Default)]
struct State {
    prepare_attempts: AtomicUsize,
    spawn_attempts: AtomicUsize,
    spawned: AtomicUsize,
    dropped: AtomicUsize,
    kill_attempts: AtomicUsize,
    pause_poll: Option<mpsc::Sender<mpsc::Sender<()>>>,
    fail_spawn: AtomicBool,
    fail_lifecycle: AtomicBool,
    publishing: AtomicBool,
}

#[derive(Debug, thiserror::Error)]
enum FixtureError {
    #[error(transparent)]
    Contract(#[from] BackendContractError),
    #[error("injected spawn failure")]
    Spawn,
    #[error("injected lifecycle failure")]
    Lifecycle,
}

impl SandboxBackend for FixtureBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.clone()
    }
}

impl PreparedExecution for FixtureBackend {
    type Child = Child;
    type Error = FixtureError;

    fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        self.state.prepare_attempts.fetch_add(1, Ordering::SeqCst);
        Ok(request
            .prepare_for(self, context)?
            .with_warning(LaunchWarning {
                code: "fixture_warning",
                message: "Prepared by the test backend.",
            }))
    }

    fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<Self::Child, Self::Error> {
        self.state.spawn_attempts.fetch_add(1, Ordering::SeqCst);
        let command = prepared.command_spec(self)?;
        if self.state.fail_spawn.load(Ordering::SeqCst) {
            return Err(FixtureError::Spawn);
        }
        let id = self.state.spawned.fetch_add(1, Ordering::SeqCst) as u32 + 1;
        Ok(Child {
            state: Arc::clone(&self.state),
            id,
            input: Cursor::new(Vec::new()),
            output: Cursor::new(command.program().to_string_lossy().as_bytes().to_vec()),
            error: Cursor::new(b"fixture stderr".to_vec()),
            finished: None,
        })
    }
}

impl SandboxChild for Child {
    type Error = FixtureError;

    fn id(&self) -> u32 {
        self.id
    }

    fn stdin(&mut self) -> Option<&mut dyn Write> {
        Some(&mut self.input)
    }

    fn stdout(&mut self) -> Option<&mut dyn Read> {
        Some(&mut self.output)
    }

    fn stderr(&mut self) -> Option<&mut dyn Read> {
        Some(&mut self.error)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        Some(Box::new(std::mem::replace(
            &mut self.input,
            Cursor::new(Vec::new()),
        )))
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(std::mem::replace(
            &mut self.output,
            Cursor::new(Vec::new()),
        )))
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(std::mem::replace(
            &mut self.error,
            Cursor::new(Vec::new()),
        )))
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        if self.state.publishing.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if self.finished.is_some() {
            return Ok(self.finished);
        }
        if let Some(entered) = &self.state.pause_poll {
            let (resume, paused) = mpsc::channel();
            entered.send(resume).unwrap();
            paused.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        if self.state.fail_lifecycle.load(Ordering::SeqCst) {
            return Err(FixtureError::Lifecycle);
        }
        Ok(None)
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        if self.state.fail_lifecycle.load(Ordering::SeqCst) {
            return Err(FixtureError::Lifecycle);
        }
        Ok(*self
            .finished
            .get_or_insert(ChildCompletion::Exited(ExitStatus::default())))
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        self.state.kill_attempts.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_lifecycle.load(Ordering::SeqCst) {
            return Err(FixtureError::Lifecycle);
        }
        self.finished.get_or_insert(ChildCompletion::Terminated);
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.state.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

fn inputs(program: &str) -> (CommandRequest, EffectiveSandbox, PathResolutionContext) {
    let environment = EnvironmentSpec::empty();
    let policy = SandboxPolicy::full_access();
    let ceiling = PolicyCeiling::new(policy.clone(), environment.clone());
    let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling))
        .expect("compose fixture policy");
    let command = CommandRequest::new(CommandSpec::new(program).expect("program"))
        .with_environment(environment);
    let root = if cfg!(target_os = "windows") {
        PathBuf::from(r"C:\workspace")
    } else {
        PathBuf::from("/workspace")
    };
    let context = PathResolutionContext::new()
        .with_current_directory(root)
        .expect("absolute cwd");
    (command, effective, context)
}

fn backend(request: BackendRequest<'_>) -> FixtureBackend {
    FixtureBackend {
        identity: BackendIdentity::new(),
        capabilities: request.required_capabilities(),
        state: Arc::new(State::default()),
    }
}

#[test]
fn warnings_are_observed_before_spawn_and_retained_on_the_child() {
    let (command, effective, context) = inputs("warned");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    let mut observed = Vec::new();
    let child = backend
        .launch_with_warnings(request, &context, None, &mut |warning| {
            assert_eq!(backend.state.spawn_attempts.load(Ordering::SeqCst), 0);
            observed.push(*warning);
        })
        .expect("launch");
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].code, "fixture_warning");
    assert_eq!(child.warnings(), observed);
}

#[test]
fn dynamic_launch_rejects_unsupported_capabilities_before_spawn() {
    let (command, effective, context) = inputs("rejected");
    let request = BackendRequest::new(&command, &effective);
    let mut backend = backend(request);
    backend.capabilities = BackendCapabilities::new();
    let dynamic: &dyn Backend = &backend;
    let error = dynamic
        .launch_with_warnings(request, &context, None, &mut |_| {
            panic!("rejected preparation emitted a warning")
        })
        .err()
        .expect("rejection");
    assert!(matches!(error, SandboxExecutionError::Prepare { .. }));
    assert!(matches!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<FixtureError>()),
        Some(FixtureError::Contract(
            BackendContractError::UnsupportedCapability { .. }
        ))
    ));
    assert_eq!(backend.state.spawned.load(Ordering::SeqCst), 0);
}

#[test]
fn dynamic_spawn_preserves_native_error_type() {
    let (command, effective, context) = inputs("failed");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    backend.state.fail_spawn.store(true, Ordering::SeqCst);
    let dynamic: Box<dyn Backend> = Box::new(backend);
    let error = dynamic
        .launch(request, &context)
        .err()
        .expect("spawn error");
    assert!(matches!(error, SandboxExecutionError::Spawn { .. }));
    assert!(matches!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<FixtureError>()),
        Some(FixtureError::Spawn)
    ));
}

#[test]
fn dynamic_launch_trace_observes_each_public_step_once() {
    use TraceOperation as Op;
    use TraceOutcome as Outcome;
    for (fail_prepare, fail_spawn) in [(false, false), (true, false), (false, true)] {
        let (command, effective, context) = inputs("fixture-program");
        let request = BackendRequest::new(&command, &effective);
        let mut backend = backend(request);
        if fail_prepare {
            backend.capabilities = BackendCapabilities::new();
        }
        backend.state.fail_spawn.store(fail_spawn, Ordering::SeqCst);
        let mut recorder = DiagnosticTraceRecorder::new(Default::default());
        let dynamic: &dyn Backend = &backend;
        let result = dynamic.launch_with_trace(request, &context, &mut recorder);
        let trace = recorder.finish();
        let mut expected = vec![
            (Op::Launch, Outcome::Started),
            (Op::PrepareBackend, Outcome::Started),
            (
                Op::PrepareBackend,
                if fail_prepare {
                    Outcome::Failed
                } else {
                    Outcome::Completed
                },
            ),
        ];
        if !fail_prepare {
            expected.push((Op::SpawnWorkload, Outcome::Started));
            expected.push((
                Op::SpawnWorkload,
                if fail_spawn {
                    Outcome::Failed
                } else {
                    Outcome::Completed
                },
            ));
        }
        expected.push((
            Op::Launch,
            if fail_prepare || fail_spawn {
                Outcome::Failed
            } else {
                Outcome::Completed
            },
        ));
        assert_eq!(
            trace
                .events
                .iter()
                .map(|event| (event.operation.clone(), event.outcome))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(backend.state.prepare_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            backend.state.spawn_attempts.load(Ordering::SeqCst),
            usize::from(!fail_prepare)
        );
        if fail_prepare {
            assert!(matches!(result, Err(SandboxExecutionError::Prepare { .. })));
        } else if fail_spawn {
            assert!(matches!(result, Err(SandboxExecutionError::Spawn { .. })));
        } else {
            drop(result.expect("fixture child"));
            assert_eq!(backend.state.dropped.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn detached_streams_close_independently_and_stay_closed() {
    let (command, effective, context) = inputs("selected-program");
    let request = BackendRequest::new(&command, &effective);
    let mut child = backend(request).launch(request, &context).expect("launch");
    let streams = ChildStreams::take(child.as_mut());
    assert!(streams.has_stdin().unwrap());
    assert_eq!(streams.write_stdin(b"in").unwrap(), 2);
    streams.write_all_stdin(b"put").unwrap();
    streams.close_stdin();
    assert!(!streams.has_stdin().unwrap());
    assert!(matches!(
        streams.write_stdin(b"x"),
        Err(ProcessAccessError::StreamUnavailable)
    ));
    let mut bytes = [0; 32];
    let count = streams.read_stdout(&mut bytes).unwrap();
    assert_eq!(&bytes[..count], b"selected-program");
    assert_eq!(streams.read_stdout(&mut bytes).unwrap(), 0);
    let count = streams.read_stderr(&mut bytes).unwrap();
    assert_eq!(&bytes[..count], b"fixture stderr");
    streams.close();
    streams.close();
    assert!(!streams.has_stdout().unwrap());
    assert!(!streams.has_stderr().unwrap());
    assert!(matches!(
        streams.read_stdout(&mut bytes),
        Err(ProcessAccessError::StreamUnavailable)
    ));
    assert!(matches!(
        streams.read_stderr(&mut bytes),
        Err(ProcessAccessError::StreamUnavailable)
    ));
}

#[test]
fn dynamic_child_preserves_detachable_streams_status_and_native_drop() {
    let (command, effective, context) = inputs("selected-program");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    let state = Arc::clone(&backend.state);
    let mut child = backend.launch(request, &context).expect("launch");
    drop(backend);
    assert_eq!(state.dropped.load(Ordering::SeqCst), 0);
    assert_eq!(child.id(), 1);
    assert_eq!(child.try_wait().expect("poll"), None);
    child
        .take_stdin()
        .expect("detachable stdin")
        .write_all(b"input")
        .expect("write");
    let mut output = String::new();
    child
        .take_stdout()
        .expect("detachable stdout")
        .read_to_string(&mut output)
        .expect("read");
    assert_eq!(output, "selected-program");
    output.clear();
    child
        .take_stderr()
        .expect("detachable stderr")
        .read_to_string(&mut output)
        .expect("read");
    assert_eq!(output, "fixture stderr");
    assert!(child.wait().expect("wait").success());
    assert!(
        child
            .try_wait()
            .expect("poll after wait")
            .expect("status")
            .success()
    );
    child.kill().expect("terminate completed child");
    assert_eq!(state.dropped.load(Ordering::SeqCst), 0);
    drop(child);
    assert_eq!(state.dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn shared_child_polls_do_not_queue_behind_a_busy_poll_and_kill_is_confirmed_once() {
    use cageforge_backend_api::SharedChild;
    let (command, effective, context) = inputs("shared");
    let request = BackendRequest::new(&command, &effective);
    let mut backend = backend(request);
    let (entered, paused) = mpsc::channel();
    Arc::get_mut(&mut backend.state).unwrap().pause_poll = Some(entered);
    let child = SharedChild::new(backend.launch(request, &context).unwrap());
    thread::scope(|scope| {
        let poll = scope.spawn(|| child.try_wait());
        let resume = paused.recv_timeout(Duration::from_secs(5)).unwrap();
        let kills = [(); 2].map(|_| scope.spawn(|| child.kill()));
        let concurrent = child.try_wait();
        resume.send(()).unwrap();
        assert_eq!(concurrent.unwrap(), None);
        assert!(!matches!(
            poll.join().unwrap().unwrap(),
            Some(ChildCompletion::Exited(_))
        ));
        for kill in kills {
            kill.join().unwrap().unwrap();
        }
    });
    assert_eq!(backend.state.kill_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(child.try_wait().unwrap(), Some(ChildCompletion::Terminated));
}

#[test]
fn shared_child_retries_failures_and_keeps_the_first_terminal_result() {
    use cageforge_backend_api::SharedChild;
    let (command, effective, context) = inputs("shared");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    let child = SharedChild::new(backend.launch(request, &context).unwrap());
    assert_eq!(child.id(), 1);
    assert!(child.streams().has_stdin().unwrap());
    backend.state.fail_lifecycle.store(true, Ordering::SeqCst);
    assert!(matches!(
        child.kill(),
        Err(SandboxExecutionError::Kill { .. })
    ));
    assert!(matches!(
        child.wait(),
        Err(SandboxExecutionError::TryWait { .. })
    ));
    backend.state.fail_lifecycle.store(false, Ordering::SeqCst);
    assert_eq!(child.try_wait().unwrap(), None);
    thread::scope(|scope| {
        let waiter = scope.spawn(|| child.wait().unwrap());
        child.kill().unwrap();
        assert_eq!(waiter.join().unwrap(), ChildCompletion::Terminated);
    });
    backend.state.fail_lifecycle.store(true, Ordering::SeqCst);
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().code(), None);
    assert_eq!(child.try_wait().unwrap(), Some(ChildCompletion::Terminated));
    drop(child);
    assert_eq!(backend.state.dropped.load(Ordering::SeqCst), 1);

    backend.state.fail_lifecycle.store(false, Ordering::SeqCst);
    let mut finished = backend.launch(request, &context).unwrap();
    finished.wait().unwrap();
    // The native handle can have been observed by the session first.
    // A kill through another wrapper must not overwrite that completion.
    let completed = SharedChild::new(finished);
    backend.state.publishing.store(true, Ordering::SeqCst);
    completed.kill().unwrap();
    assert_eq!(completed.try_wait().unwrap(), None);
    backend.state.publishing.store(false, Ordering::SeqCst);
    assert_eq!(completed.wait().unwrap().code(), Some(0));
    backend.state.fail_lifecycle.store(true, Ordering::SeqCst);
    completed.kill().unwrap();
    assert_eq!(completed.try_wait().unwrap().unwrap().code(), Some(0));
}

#[test]
fn bounded_wait_keeps_running_child_and_termination_distinct() {
    use cageforge_backend_api::SharedChild;

    let (command, effective, context) = inputs("bounded");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    let mut child = backend.launch(request, &context).unwrap();
    assert_eq!(child.wait_timeout(Duration::ZERO).unwrap(), None);
    let child = SharedChild::new(child);
    assert_eq!(child.wait_timeout(Duration::from_millis(1)).unwrap(), None);
    child.kill().unwrap();
    let stopped = ChildCompletion::Terminated;
    assert_eq!(child.wait_timeout(Duration::ZERO).unwrap(), Some(stopped));
    assert_eq!(child.wait().unwrap(), stopped);
    assert_eq!(child.try_wait().unwrap(), Some(stopped));
    assert_eq!(stopped.code(), None);
    assert_eq!(stopped.signal(), None);
    assert!(!stopped.success());
    assert_eq!(stopped.to_string(), "terminated");
}

#[cfg(unix)]
#[test]
fn a_native_signal_is_an_exit_even_without_a_numeric_code() {
    use std::os::unix::process::ExitStatusExt;
    let status = ExitStatus::from_raw(libc::SIGTERM);
    let completion = ChildCompletion::Exited(status);
    assert_eq!(completion.signal(), Some(libc::SIGTERM));
    assert_eq!(completion.code(), None);
    assert!(!completion.success());
    assert_eq!(completion.to_string(), status.to_string());
    assert_ne!(completion, ChildCompletion::Terminated);
}

#[test]
fn lifecycle_errors_retain_the_child_until_drop_or_retry() {
    let (command, effective, context) = inputs("lifecycle");
    let request = BackendRequest::new(&command, &effective);
    let backend = backend(request);
    let mut child = backend.launch(request, &context).expect("launch");
    backend.state.fail_lifecycle.store(true, Ordering::SeqCst);
    let poll = child.try_wait().expect_err("poll failure");
    let wait = child.wait().expect_err("wait failure");
    let kill = child.kill().expect_err("kill failure");
    assert!(matches!(poll, SandboxExecutionError::TryWait { .. }));
    assert!(matches!(wait, SandboxExecutionError::Wait { .. }));
    assert!(matches!(kill, SandboxExecutionError::Kill { .. }));
    for error in [poll, wait, kill] {
        assert!(matches!(
            error
                .source()
                .and_then(|source| source.downcast_ref::<FixtureError>()),
            Some(FixtureError::Lifecycle)
        ));
    }
    assert_eq!(backend.state.dropped.load(Ordering::SeqCst), 0);
    backend.state.fail_lifecycle.store(false, Ordering::SeqCst);
    child.kill().expect("retry termination");
    drop(child);
    assert_eq!(backend.state.dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn shared_dynamic_backend_keeps_concurrent_requests_and_child_ownership_separate() {
    let (command, effective, _) = inputs("template");
    let backend = backend(BackendRequest::new(&command, &effective));
    let state = Arc::clone(&backend.state);
    let shared: Arc<dyn Backend> = Arc::new(backend);
    let (sender, receiver) = mpsc::channel();
    thread::scope(|scope| {
        for index in 0..8 {
            let backend = Arc::clone(&shared);
            let sender = sender.clone();
            scope.spawn(move || {
                let name = format!("command-{index}");
                let (command, effective, context) = inputs(&name);
                let child = backend
                    .launch(BackendRequest::new(&command, &effective), &context)
                    .expect("concurrent launch");
                sender
                    .send((name, child))
                    .unwrap_or_else(|_| panic!("receiver dropped"));
            });
        }
    });
    drop(sender);
    drop(shared);
    assert_eq!(state.spawned.load(Ordering::SeqCst), 8);
    assert_eq!(state.dropped.load(Ordering::SeqCst), 0);
    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let (name, mut child) = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("child");
        assert!(ids.insert(child.id()));
        let mut output = String::new();
        child
            .stdout()
            .expect("stdout")
            .read_to_string(&mut output)
            .expect("read");
        assert_eq!(output, name);
        drop(child);
    }
    assert_eq!(state.dropped.load(Ordering::SeqCst), 8);
}
