// SPDX-License-Identifier: Apache-2.0

//! Exercise admission before native setup. The test backend counts attempts
//! and supplies one controlled pipe for the close-during-write race.

use cageforge::{
    Access, ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, Backend,
    BackendCapabilities, BackendIdentity, BackendRequest, Child, ChildCompletion,
    FilesystemOperation, GrantAuthority, PathResolutionContext, PermissionMode, PermissionScope,
    PermissionStore, PolicyCeiling, PreflightError, ProcessAccessError, RunError, Sandbox,
    SandboxBackend, SandboxChild, SandboxExecutionError, SharedChild, StdioMode, TimeoutPolicy,
};
use std::{
    fs, io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

struct Admissions {
    identity: BackendIdentity,
    calls: AtomicUsize,
    child: Mutex<Option<Child>>,
}

struct WaitingChild {
    input: Option<BlockedInput>,
    stop: Option<mpsc::Sender<()>>,
}

struct BlockedInput {
    started: mpsc::Sender<()>,
    stopped: mpsc::Receiver<()>,
}

impl Admissions {
    fn new() -> Self {
        Self {
            identity: BackendIdentity::new(),
            calls: AtomicUsize::new(0),
            child: Mutex::new(None),
        }
    }
}

impl SandboxBackend for Admissions {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::new()
    }
}

impl Backend for Admissions {
    fn launch(
        &self,
        _: BackendRequest<'_>,
        _: &PathResolutionContext,
    ) -> Result<Child, SandboxExecutionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(child) = self.child.lock().unwrap().take() {
            return Ok(child);
        }
        Err(SandboxExecutionError::Prepare {
            source: Box::new(io::Error::other("admission recorded")),
        })
    }
}

impl SandboxChild for WaitingChild {
    type Error = SandboxExecutionError;

    fn id(&self) -> u32 {
        42
    }

    fn stdin(&mut self) -> Option<&mut dyn io::Write> {
        self.input.as_mut().map(|stream| stream as _)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn io::Write + Send>> {
        self.input.take().map(|stream| Box::new(stream) as _)
    }

    fn stdout(&mut self) -> Option<&mut dyn io::Read> {
        None
    }

    fn stderr(&mut self) -> Option<&mut dyn io::Read> {
        None
    }

    fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Self::Error> {
        Ok(self.stop.is_none().then_some(ChildCompletion::Terminated))
    }

    fn wait(&mut self) -> Result<ChildCompletion, Self::Error> {
        unreachable!("a shared child must not wait under its control lock")
    }

    fn kill(&mut self) -> Result<(), Self::Error> {
        if let Some(stop) = self.stop.take() {
            stop.send(()).unwrap();
        }
        Ok(())
    }
}

impl io::Write for BlockedInput {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.started.send(()).unwrap();
        self.stopped.recv_timeout(Duration::from_secs(10)).unwrap();
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn preflight_approval_and_review_project_the_same_owner_limits() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("app");
    fs::create_dir(&app).unwrap();
    let owner = PolicyCeiling::builder()
        .path(&app, Access::Read)
        .build()
        .unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .path(&app, Access::ReadWrite)
        .ceiling(&owner)
        .build()
        .unwrap();
    let req = sandbox.command("reader").request().build().unwrap();
    let current = req.current_permissions().unwrap();
    let proposed = req.proposed_permissions().unwrap();
    assert_eq!(current, proposed);
    let effective = proposed
        .filesystem()
        .iter()
        .filter(|cap| cap.path() == app.to_str().unwrap())
        .map(|cap| cap.operation())
        .collect::<Vec<_>>();
    assert_eq!(effective, [FilesystemOperation::Read]);
    let signed = req.permissions().capabilities();
    assert_eq!(signed.filesystem(), proposed.filesystem());
    assert_eq!(signed.network(), proposed.network());
}

#[test]
fn persistent_preflight_binds_every_command_setting_and_never_stores_its_values() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let tool = dir.join("τ test");
    fs::write(&tool, "first executable").unwrap();
    let options = ApprovalConfig::new(
        PermissionMode::Preflight,
        10_000,
        ApprovalTimeoutAction::Deny,
        ApprovalPersistence::Persistent,
    )
    .unwrap();
    let sandbox = Sandbox::builder().approval_config(options).build().unwrap();
    let command = || {
        sandbox
            .command(&tool)
            .args(["one", "", "private argument"])
            .current_dir(dir)
            .env("APP_OPTION", "private value")
            .stdin(StdioMode::Null)
            .stdout(StdioMode::Pipe)
            .stderr(StdioMode::Pipe)
            .timeout(Duration::from_millis(143))
    };
    let request = command().request().build().unwrap();
    let host = GrantAuthority::new();
    let grant = host.approve(&request, PermissionScope::Persistent).unwrap();
    let store = PermissionStore::open(dir.join("decisions.json")).unwrap();
    store.put(&grant, &request).unwrap();
    let fresh = command().request().build().unwrap();
    assert!(store.get(&fresh).unwrap().is_some());
    let deadline = 4_102_444_800;
    let shortened = fresh.with_expiry(deadline).unwrap();
    assert_eq!(
        store.get(&shortened).unwrap().unwrap().expires_at(),
        Some(deadline)
    );
    assert_eq!(store.get(&fresh).unwrap().unwrap().expires_at(), None);
    let stored = fs::read_to_string(store.path()).unwrap();
    for text in [request.review_json().unwrap(), stored] {
        for secret in ["private argument", "private value"] {
            assert!(!text.contains(secret));
        }
    }
    assert!(matches!(
        fresh.authorize(grant),
        Err(RunError::ForeignGrant)
    ));
    for changed in [
        command().arg("different"),
        command().current_dir(dir.parent().unwrap()),
        command().env("APP_OPTION", ""),
        command().env_remove("APP_OPTION"),
        command().stdin(StdioMode::Pipe),
        command().stdout(StdioMode::Null),
        command().stderr(StdioMode::Inherit),
        command().timeout(Duration::from_millis(144)),
        command().timeout_policy(TimeoutPolicy::Disabled),
        command().timeout_policy(TimeoutPolicy::BackendDefault),
    ] {
        let different = changed.request().build().unwrap();
        assert!(store.get(&different).unwrap().is_none());
        let grant = store.get(&request).unwrap().unwrap();
        assert!(matches!(
            different.authorize(grant),
            Err(RunError::ForeignGrant)
        ));
    }

    let granted = store.get(&request).unwrap().unwrap();
    let approved = request.authorize(granted).unwrap();
    let immediate = store.get(&request).unwrap().unwrap();
    fs::write(&tool, "changed in place").unwrap();
    assert!(matches!(
        request.spawn(immediate),
        Err(RunError::TargetChanged)
    ));
    let backend = Admissions::new();
    let failure = approved
        .launch_observed(&backend, None, &mut |_| {})
        .err()
        .unwrap();
    assert!(
        matches!(failure, SandboxExecutionError::Prepare { source } if matches!(
            source.downcast_ref::<RunError>(), Some(RunError::TargetChanged)
        ))
    );
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    assert!(matches!(store.get(&request), Err(RunError::TargetChanged)));
    assert!(
        store
            .get(&command().request().build().unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn approval_expiry_may_only_shorten_and_survives_narrowing() {
    let root = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .build()
        .unwrap();
    let request = sandbox
        .command("reader")
        .request()
        .path(root.path(), Access::Read)
        .build()
        .unwrap();
    assert!(matches!(
        request.with_expiry(0),
        Err(RunError::Preflight(PreflightError::GrantExpired))
    ));
    let expiry = 4_102_444_800;
    let shorter = request
        .with_expiry(expiry + 1)
        .unwrap()
        .with_expiry(expiry)
        .unwrap();
    let narrowed = shorter.narrow(shorter.additional().clone()).unwrap();
    assert!(matches!(
        narrowed.with_expiry(expiry + 1),
        Err(RunError::ScopeMismatch)
    ));
    let host = GrantAuthority::new();
    let stale = host.approve(&shorter, PermissionScope::Launch).unwrap();
    assert!(matches!(
        narrowed.authorize(stale),
        Err(RunError::ForeignGrant)
    ));
    let grant = host.approve(&narrowed, PermissionScope::Launch).unwrap();
    assert_eq!(grant.expires_at(), Some(expiry));
    assert!(narrowed.authorize(grant).is_ok());
}

#[test]
fn approved_output_rejects_conflicting_streams_without_a_launch() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let capture = || {
        sandbox
            .command("reader")
            .stdin(StdioMode::Null)
            .stdout(StdioMode::Pipe)
            .stderr(StdioMode::Pipe)
    };
    for changed in [
        capture().stdin(StdioMode::Inherit),
        capture().stdin(StdioMode::Pipe),
        capture().stdout(StdioMode::Null),
        capture().stdout(StdioMode::Inherit),
        capture().stderr(StdioMode::Null),
        capture().stderr(StdioMode::Inherit),
    ] {
        let req = changed.request().build().unwrap();
        let grant = GrantAuthority::new()
            .approve(&req, PermissionScope::Launch)
            .unwrap();
        assert!(matches!(req.run(grant), Err(RunError::IncompatibleStreams)));
    }
}

#[test]
fn parallel_aliases_of_an_approved_one_shot_only_admit_one_backend_attempt() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let plan = sandbox.one_shot().command("reader").plan().unwrap();
    let request = plan.clone().request().build().unwrap();
    let other = plan.request().build().unwrap();
    let host = GrantAuthority::new();
    let launch = |req: &cageforge::LaunchRequest| {
        let grant = host.approve(req, PermissionScope::Launch).unwrap();
        req.authorize(grant).unwrap()
    };
    let backend = Admissions::new();
    let barrier = std::sync::Barrier::new(2);
    let run = |approved: cageforge::AuthorizedLaunch| {
        barrier.wait();
        let failure = approved
            .launch_observed(&backend, None, &mut |_| {})
            .err()
            .unwrap();
        let SandboxExecutionError::Prepare { source } = failure else {
            panic!("expected admission failure")
        };
        matches!(source.downcast_ref::<RunError>(), Some(RunError::GrantUsed))
    };
    let a = launch(&request);
    let b = launch(&other);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| run(a));
        let second = scope.spawn(|| run(b));
        assert_ne!(first.join().unwrap(), second.join().unwrap());
    });
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn closing_an_approved_pipe_during_a_write_keeps_lifecycle_control_available() {
    let (started, ready) = mpsc::channel();
    let (stop, stopped) = mpsc::channel();
    let backend = Admissions::new();
    *backend.child.lock().unwrap() = Some(Box::new(WaitingChild {
        input: Some(BlockedInput { started, stopped }),
        stop: Some(stop),
    }));
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let request = sandbox
        .one_shot()
        .command("reader")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Null)
        .stderr(StdioMode::Null)
        .request()
        .build()
        .unwrap();
    let decision = GrantAuthority::new()
        .approve(&request, PermissionScope::Launch)
        .unwrap();
    let approved = request.authorize(decision).unwrap();
    assert_eq!(
        approved.request().command().stdio(),
        request.command().stdio()
    );
    let mut child = approved
        .launch_observed(&backend, None, &mut |_| {})
        .unwrap();
    assert_eq!(child.wait_timeout(Duration::ZERO).unwrap(), None);
    let shared = SharedChild::new(child);
    assert!(shared.streams().has_stdin().unwrap());
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| shared.streams().write_stdin(b"pending"));
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
        shared.streams().close_stdin();
        assert!(matches!(
            shared.streams().write_stdin(b"retry"),
            Err(ProcessAccessError::StreamUnavailable)
        ));
        assert_eq!(shared.try_wait().unwrap(), None);
        shared.kill().unwrap();
        assert!(
            matches!(writer.join().unwrap(), Err(ProcessAccessError::WriteFailed { source })
            if source.kind() == io::ErrorKind::BrokenPipe)
        );
    });
    // The old writer must not restore a stream that was closed in flight.
    assert!(!shared.streams().has_stdin().unwrap());
    shared.streams().close();
    shared.kill().unwrap();
    assert_eq!(shared.wait().unwrap(), ChildCompletion::Terminated);
}

#[test]
fn observed_stop_flushes_a_single_terminal_event_before_the_next_wait() {
    let backend = Admissions::new();
    let (stop, stopped) = mpsc::channel();
    *backend.child.lock().unwrap() = Some(Box::new(WaitingChild {
        input: None,
        stop: Some(stop),
    }));
    let launch = Sandbox::builder()
        .build()
        .unwrap()
        .command("reader")
        .plan()
        .unwrap()
        .into_authorized()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.jsonl");
    let mut child = cageforge::launch_with_journal(
        &backend,
        launch.request(),
        launch.context(),
        Some(cageforge::TraceJournal::open(&path).unwrap()),
    )
    .unwrap();
    child.kill().unwrap();
    stopped.try_recv().unwrap();
    let journal = fs::read_to_string(&path).unwrap();
    let events: Vec<serde_json::Value> = journal
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let last = &events.last().unwrap()["event"];
    assert_eq!(last["operation"], "workload_terminated");
    assert!(last.get("exit_code").is_none());
    assert!(last.get("signal").is_none());
    child.kill().unwrap();
    assert_eq!(child.try_wait().unwrap(), Some(ChildCompletion::Terminated));
    drop(child);
    assert_eq!(fs::read_to_string(path).unwrap(), journal);
}
