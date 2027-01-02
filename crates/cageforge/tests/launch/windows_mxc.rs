// SPDX-License-Identifier: Apache-2.0

//! Native MXC contracts. Run this group on Windows 11 before ACL setup.

#[path = "windows_mxc_argv.rs"]
mod argv;

use super::{check_minimal_session, read_with_launch_grant};
use cageforge::{
    Config, LaunchPlan, PlatformId, ProfileInputs, RunError, RuntimeInputError, Sandbox, Session,
    WindowsBackend, WindowsBackendConfig, WindowsBackendError, WindowsBackendMode,
    WindowsMxcSupport,
};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

struct Project {
    dir: TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("job.log"), "first\n").unwrap();
        Self { dir, root }
    }

    fn sandbox(&self) -> Sandbox {
        Sandbox::builder()
            .current_dir(&self.root)
            .path(&self.root, cageforge::Access::Read)
            .windows_backend(WindowsBackendMode::Mxc)
            .windows_os_pipes()
            .build()
            .unwrap()
    }

    fn sibling(&self) -> PathBuf {
        let file = self.dir.path().join("sibling.txt");
        fs::write(&file, "only-outside\n").unwrap();
        file
    }

    fn reader(&self, file: &Path) -> Session {
        Sandbox::builder()
            .windows_backend(WindowsBackendMode::Auto)
            .current_dir(&self.root)
            .path(&self.root, cageforge::Access::Read)
            .windows_os_pipes()
            .path(file, cageforge::Access::Read)
            .build()
            .unwrap()
            .start()
            .unwrap()
    }

    fn on_demand(&self) -> Session {
        let profile = Config::from_toml(
            r#"
        default_profile = "review"
        [profiles.review]
        [profiles.review.approval]
        mode = "on-demand"
        [profiles.review.command]
        program = "cmd.exe"
        stdio.stdin = "pipe"
        [profiles.review.filesystem]
        mode = "restricted"
        paths = [
          { path = ".", access = "read" },
        ]
        [profiles.review.network]
        mode = "disabled"
        [profiles.review.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#,
        )
        .unwrap()
        .resolve_for_platform("review", PlatformId::Windows)
        .unwrap();
        Sandbox::from_profile(&profile, &self.root, None)
            .unwrap()
            .start()
            .unwrap()
    }

    fn waiting_descendant(&self, session: &Session) -> cageforge::Command {
        fs::write(
            self.root.join("wait.cmd"),
            b"@echo ready\r\n@set /p line=\r\n@echo done\r\n",
        )
        .unwrap();
        session
            .command(system_tool("cmd.exe"))
            .args(["/d", "/c", "cmd.exe", "/d", "/c", "wait.cmd"])
            .stdin(cageforge::StdioMode::Pipe)
    }
}

fn system_tool(name: &str) -> PathBuf {
    cageforge::windows_runtime_roots()[0].join(name)
}

// sort reads an exact file without requesting a directory listing.
fn read_file(session: &Session, path: &Path) -> cageforge::Command {
    session.command(system_tool("sort.exe")).arg(path)
}

fn assert_read(command: cageforge::Command, expected: &str) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
}

fn assert_denied(command: cageforge::Command) {
    let output = command.output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

fn assert_mxc_refusal(plan: LaunchPlan, message: &str) {
    let backend =
        WindowsBackend::new(WindowsBackendConfig::new().with_backend(plan.windows_backend()))
            .unwrap();
    assert_eq!(backend.mode(), WindowsBackendMode::Mxc);
    let launch = plan.into_authorized().unwrap();
    match backend.prepare(launch.request(), launch.context()) {
        Err(WindowsBackendError::MxcPolicy(actual)) => assert_eq!(actual, message),
        Err(other) => panic!("unexpected preparation error: {other:?}"),
        Ok(_) => panic!("expected MXC to reject the policy before launch"),
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn auto_and_explicit_mxc_start_without_acl_resources() {
    assert_eq!(
        WindowsBackend::probe_mxc_support().unwrap(),
        WindowsMxcSupport::Available
    );
    for mode in [WindowsBackendMode::Auto, WindowsBackendMode::Mxc] {
        let backend = WindowsBackend::new(WindowsBackendConfig::new().with_backend(mode)).unwrap();
        assert_eq!(backend.mode(), WindowsBackendMode::Mxc);
        assert!(backend.setup().is_none());
        assert!(backend.command_runner_path().is_none());
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn inherited_globs_do_not_switch_auto_to_acl() {
    let project = Project::new();
    let source = r#"
default_profile = "child"
[profiles.base]
[profiles.base.filesystem]
mode = "restricted"
paths = [
    { path = ".", access = "read" },
    { glob = "**/*.secret", access = "deny" },
]
[profiles.base.network]
mode = "disabled"
[profiles.child]
inherits = ["base"]
[profiles.child.platforms.windows]
"#;
    for engine in ["auto", "mxc", "acl"] {
        let config = Config::from_toml(&format!("{source}backend = '{engine}'")).unwrap();
        let profile = config
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap();
        let result = ProfileInputs::resolve(&profile, &project.root, None);
        if engine == "acl" {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(RuntimeInputError::Windows(error))
                if matches!(*error, WindowsBackendError::MxcGlobUnsupported)));
        }
    }
}

#[test]
#[ignore = "runs with the native Windows engine selection tests"]
fn static_profile_checks_use_every_resolved_layer_without_opening_a_backend() {
    use WindowsBackendMode::{Acl, Mxc};
    let project = Project::new();
    let config = Config::from_toml(
        r#"
        [profiles.exact]
        filesystem.paths = [{ path = ".", access = "read" }]
        [profiles.direct]
        filesystem.paths = [{ glob = "app/**/*.key", access = "deny" }]
        [profiles.inherited]
        inherits = ["direct"]
        [profiles.overlay]
        platforms.windows.filesystem.paths = [{ glob = "app/**/*.key", access = "deny" }]
        [profiles.owner]
        inherits = ["exact"]
        ceiling = "limit"
        [ceilings.limit.filesystem]
        system = "standard"
        paths = [
            { path = "app", access = "read" },
            { glob = "app/**/*.key", access = "deny" },
        ]
    "#,
    )
    .unwrap();
    for name in ["exact", "direct", "inherited", "overlay", "owner"] {
        let profile = config
            .resolve_for_platform(name, PlatformId::Windows)
            .unwrap();
        ProfileInputs::inspect_windows(&profile, &project.root, Acl).unwrap();
        let result = ProfileInputs::inspect_windows(&profile, &project.root, Mxc);
        if name == "exact" {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(RuntimeInputError::Windows(error))
                if matches!(*error, WindowsBackendError::MxcGlobUnsupported)),
                "{name}"
            );
        }
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn ceiling_globs_are_checked_at_profile_and_backend_boundaries() {
    use cageforge::WindowsBackendMode::{Acl, Auto, Mxc};
    use cageforge::{BackendCapability, SandboxBackend};
    let project = Project::new();
    let directory = project.root.join("app/nested");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("open.txt"), "public").unwrap();
    fs::write(directory.join("hidden.key"), "private").unwrap();
    let source = include_str!("windows_glob.toml");
    for source in [
        source.to_owned(),
        // Even with strict IPC the filesystem conflict has priority.
        source.replace("os_policy", "strict"),
    ] {
        let config = Config::from_toml(&source).unwrap();
        let resolve = |mode| {
            config
                .resolve_default_for_platform(PlatformId::Windows)
                .unwrap()
                .with_windows_backend(mode)
        };
        // Materialize the composed policy without opening the ACL backend.
        let sandbox = Sandbox::from_profile(&resolve(Acl), &project.root, None).unwrap();
        let plan = sandbox
            .command(system_tool("sort.exe"))
            .arg(directory.join("open.txt"))
            .plan()
            .unwrap()
            .into_authorized()
            .unwrap();
        assert!(plan.request().sandbox().filesystem().requirements().globs());
        for mode in [Auto, Mxc] {
            let backend =
                WindowsBackend::new(WindowsBackendConfig::new().with_backend(mode)).unwrap();
            assert_eq!(backend.mode(), Mxc);
            let capabilities = backend.capabilities();
            assert!(!capabilities.supports(BackendCapability::FilesystemGlobs));
            assert!(!capabilities.supports(BackendCapability::FilesystemGlobScanDepth));
            assert!(matches!(
                backend.prepare(plan.request(), plan.context()),
                Err(WindowsBackendError::MxcGlobUnsupported)
            ));
            assert!(matches!(
                ProfileInputs::resolve(&resolve(mode), &project.root, None),
                Err(RuntimeInputError::Windows(error)) if matches!(*error, WindowsBackendError::MxcGlobUnsupported)
            ));
        }
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn minimal_starts_without_exposing_the_project() {
    let project = Project::new();
    check_minimal_session(&project.root);
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn session_and_one_shot_see_current_contents_only_in_the_workspace() {
    let project = Project::new();
    let sandbox = project.sandbox();
    let session = sandbox.start().unwrap();
    let finder = system_tool("findstr.exe");
    let sibling = project.sibling();
    assert_read(
        session.command(&finder).args(["/n", "first", "job.log"]),
        "1:first",
    );
    assert_denied(session.command(&finder).arg("only-outside").arg(&sibling));
    fs::write(project.root.join("job.log"), "second\n").unwrap();
    assert_read(
        session.command(&finder).args(["/n", "second", "job.log"]),
        "1:second",
    );
    session.shutdown().unwrap();
    assert_read(
        sandbox
            .one_shot()
            .command(&finder)
            .args(["/n", "second", "job.log"]),
        "1:second",
    );
    assert_denied(
        sandbox
            .one_shot()
            .command(&finder)
            .arg("only-outside")
            .arg(&sibling),
    );
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn concurrent_sessions_keep_exact_file_grants_separate() {
    let project = Project::new();
    let file = project.sibling();
    let restricted = project.sandbox().start().unwrap();
    let approved = project.reader(&file);
    std::thread::scope(|workers| {
        let permitted = workers.spawn(|| assert_read(read_file(&approved, &file), "only-outside"));
        assert_denied(read_file(&restricted, &file));
        permitted.join().unwrap();
    });
    approved.shutdown().unwrap();
    assert_denied(read_file(&restricted, &file));
    restricted.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn exact_grant_covers_the_replacement_but_not_the_renamed_file() {
    let project = Project::new();
    let file = project.sibling();
    let old = project.dir.path().join("old.txt");
    let approved = project.reader(&file);
    let restricted = project.sandbox().start().unwrap();
    assert_read(read_file(&approved, &file), "only-outside");
    fs::rename(&file, &old).unwrap();
    fs::write(&file, "only-outside replacement\n").unwrap();
    assert_read(read_file(&approved, &file), "only-outside replacement");
    assert_denied(read_file(&approved, &old));
    assert_denied(read_file(&restricted, &file));
    approved.shutdown().unwrap();
    restricted.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn one_command_file_approval_leaves_the_session_unchanged() {
    let project = Project::new();
    let file = project.sibling();
    let session = project.on_demand();
    assert_denied(read_file(&session, &file));
    let result = read_with_launch_grant(read_file(&session, &file), &file);
    assert_eq!(result.trim(), "only-outside");
    assert_denied(read_file(&session, &file));
    session.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn one_command_directory_approval_does_not_extend_to_other_sessions() {
    let project = Project::new();
    let folder = project.dir.path().join("extra");
    fs::create_dir(&folder).unwrap();
    let input = folder.join("data.txt");
    fs::write(&input, "reviewed\n").unwrap();
    let session = project.on_demand();
    let other = project.on_demand();
    assert_denied(read_file(&session, &input));
    assert_denied(read_file(&other, &input));
    let result = read_with_launch_grant(read_file(&session, &input), &folder);
    assert_eq!(result.trim(), "reviewed");
    assert_denied(read_file(&session, &input));
    assert_denied(read_file(&other, &input));
    session.shutdown().unwrap();
    other.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn mixed_terminal_streams_are_rejected_before_launch() {
    let project = Project::new();
    let profile = Config::from_toml(
        r#"
        [profiles.read]
        [profiles.read.command]
        program = "cmd.exe"
        args = ["/d", "/c", "echo", "ready"]
        stdio.stdin = "null"
        [profiles.read.filesystem]
        mode = "restricted"
        paths = [
            { path = ".", access = "read" },
        ]
        [profiles.read.network]
        mode = "disabled"
        [profiles.read.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#,
    )
    .unwrap()
    .resolve_for_platform("read", PlatformId::Windows)
    .unwrap();
    let sandbox = Sandbox::from_profile(&profile, &project.root, None).unwrap();
    let plan = sandbox
        .one_shot()
        .template_command()
        .unwrap()
        .plan()
        .unwrap()
        .terminal();
    let RunError::Inputs(error) = plan.check_windows_compatibility(None).unwrap_err() else {
        panic!("expected a Windows policy error")
    };
    assert_eq!(error.diagnostic_report().code, "windows_mxc_policy");
    assert_mxc_refusal(
        plan,
        "MXC requires all three standard streams to inherit together.",
    );
    // The same closed input works with two piped outputs.
    assert_read(
        sandbox
            .one_shot()
            .command(system_tool("cmd.exe"))
            .args(["/d", "/c", "echo", "ready"]),
        "ready",
    );
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn missing_startup_variables_are_reported_before_launch() {
    let project = Project::new();
    for name in ["SystemRoot", "LOCALAPPDATA"] {
        let plan = Sandbox::builder()
            .current_dir(&project.root)
            .path(&project.root, cageforge::Access::Read)
            .windows_os_pipes()
            .env(name, "")
            .build()
            .unwrap()
            .one_shot()
            .command(system_tool("cmd.exe"))
            .args(["/d", "/c", "echo", "ready"])
            .plan()
            .unwrap();
        assert_mxc_refusal(
            plan,
            "The MXC environment requires SystemRoot and LOCALAPPDATA.",
        );
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn workspace_writes_require_explicit_socket_delegation() {
    let project = Project::new();
    let workspace = || {
        Sandbox::builder()
            .current_dir(&project.root)
            .path(&project.root, cageforge::Access::ReadWrite)
            .windows_os_pipes()
            .windows_backend(WindowsBackendMode::Mxc)
    };
    let cmd = system_tool("cmd.exe");
    let args = ["/d", "/c", "mkdir", "output"];
    let plan = workspace()
        .build()
        .unwrap()
        .one_shot()
        .command(&cmd)
        .args(args)
        .plan()
        .unwrap();
    assert_mxc_refusal(
        plan,
        "MXC cannot isolate Unix sockets in writable directories.",
    );
    let target = project.root.join("output");
    let reader = project.sandbox().start().unwrap();
    let writer = workspace()
        .windows_os_sockets()
        .build()
        .unwrap()
        .start()
        .unwrap();
    let denied = reader.command(&cmd).args(args).output().unwrap();
    assert!(!denied.status.success(), "{denied:?}");
    assert!(!target.exists());
    let allowed = writer.command(&cmd).args(args).output().unwrap();
    assert!(allowed.status.success(), "{allowed:?}");
    assert!(target.is_dir());
    writer.shutdown().unwrap();
    reader.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn private_temp_is_local_to_one_mxc_session() {
    check_private_temp(WindowsBackendMode::Mxc);
}

fn temp_builder(mode: WindowsBackendMode, temp: cageforge::Temp) -> cageforge::SandboxBuilder {
    let mut builder = Sandbox::builder()
        .temp(temp)
        .windows_os_pipes()
        .windows_backend(mode);
    if mode == WindowsBackendMode::Mxc && temp == cageforge::Temp::Private {
        builder = builder.windows_os_sockets();
    }
    builder
}

#[test]
#[ignore = "requires Windows 11 with MXC and the Windows test fixture"]
fn bare_cmd_preserves_parenthesized_paths() {
    check_cmd_paths(WindowsBackendMode::Mxc);
}

pub(super) fn check_cmd_paths(mode: WindowsBackendMode) {
    use cageforge::Temp;
    use std::ffi::OsString;

    let project = Project::new();
    let folder = project.root.join("Program Files (x86)");
    fs::create_dir(&folder).unwrap();
    let exe = folder.join("argv probe.exe");
    let input = folder.join("input file.txt");
    let source = std::env::var_os("CAGEFORGE_WINDOWS_TEST_FIXTURE").expect("Windows fixture");
    fs::copy(source, &exe).unwrap();
    for temp in [Temp::Disabled, Temp::Private] {
        let session = temp_builder(mode, temp)
            .current_dir(&project.root)
            .path(&project.root, cageforge::Access::Read)
            .env("CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE", "echo-argv")
            .build()
            .unwrap()
            .start()
            .unwrap();
        let output = session
            .command("cmd.exe")
            .args(["/d", "/c"])
            .arg(&exe)
            .arg(&input)
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode:?} {temp:?} {output:?}");
        let actual: Vec<OsString> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(actual, [exe.as_os_str(), input.as_os_str()]);
        session.shutdown().unwrap();
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn private_temp_requires_explicit_cmd_for_batch_files() {
    check_private_temp_batch_files(WindowsBackendMode::Mxc);
}

pub(super) fn check_private_temp_batch_files(mode: WindowsBackendMode) {
    let project = Project::new();
    let scripts = ["script.bat", "script.cmd"];
    for script in scripts {
        fs::write(project.root.join(script), b"@echo batch-ran\r\n").unwrap();
    }
    let spaced_script = project.root.join("two words (x86).cmd");
    fs::write(&spaced_script, b"@echo %~1\r\n").unwrap();
    let session = temp_builder(mode, cageforge::Temp::Private)
        .current_dir(&project.root)
        .path(&project.root, cageforge::Access::Read)
        .build()
        .unwrap()
        .start()
        .unwrap();
    for script in scripts {
        let direct = session.command(project.root.join(script)).output().unwrap();
        assert_eq!(direct.status.code(), Some(126), "{direct:?}");
        assert!(direct.stdout.is_empty(), "{direct:?}");
        assert_eq!(
            String::from_utf8(direct.stderr).unwrap().trim(),
            "To run a .bat or .cmd file, use cmd.exe /d /c script.bat"
        );
        assert_read(
            session
                .command(system_tool("cmd.exe"))
                .args(["/d", "/c", script]),
            "batch-ran",
        );
    }
    assert_read(
        session
            .command(system_tool("cmd.exe"))
            .args(["/d", "/c"])
            .arg(spaced_script)
            .arg("two words"),
        "two words",
    );
    assert_read(
        session
            .command(system_tool("cmd.exe"))
            .args(["/d", "/c"])
            .arg(system_tool("sort.exe"))
            .arg(project.root.join("job.log")),
        "first",
    );
    session.shutdown().unwrap();
}

pub(super) fn check_private_temp(mode: WindowsBackendMode) {
    let sandbox = temp_builder(mode, cageforge::Temp::Private)
        .build()
        .unwrap();
    let cmd = system_tool("cmd.exe");
    let directory = |command: cageforge::Command| {
        let output = command
            .args(["/d", "/c", "echo", "%TMPDIR%"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
        assert!(path.is_absolute(), "{path:?}");
        path
    };
    let a = sandbox.start().unwrap();
    let b = sandbox.start().unwrap();
    let first = directory(a.command(&cmd));
    let second = directory(b.command(&cmd));
    assert_ne!(first, second);
    let single = directory(sandbox.one_shot().command(&cmd));
    assert!(single != first && single != second);
    assert!(!single.exists());
    assert!(first.is_dir() && second.is_dir());
    // The real child must use the lease, including on a second launch.
    let status = a
        .command(&cmd)
        .args([
            "/d",
            "/c",
            "echo",
            "private",
            ">%TEMP%\\marker.txt",
            "&&",
            "exit",
            "/b",
            "37",
        ])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(37));
    let marker = first.join("marker.txt");
    assert!(marker.is_file());
    assert!(fs::write(first.join("cageforge-temp.exe"), b"busy").is_err());
    let lease = first.parent().unwrap().join("lease");
    assert!(lease.is_file());
    assert_denied(read_file(&a, &lease));
    assert_read(read_file(&a, &marker), "private");
    assert_denied(read_file(&b, &marker));
    a.shutdown().unwrap();
    assert!(!first.exists());
    assert_eq!(directory(b.command(&cmd)), second);
    assert!(second.is_dir());
    b.shutdown().unwrap();
    assert!(!second.exists());
}

// The second cmd.exe waits for stdin. Its output must close without
// printing "done" while the caller still holds the input pipe open.
fn watch_descendant(stdout: impl Read + Send + 'static) -> impl FnOnce() {
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            tx.send(line.unwrap()).unwrap();
        }
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "ready");
    move || {
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        reader.join().unwrap();
    }
}

// Called by windows_network after receiver setup. The SDK lives in
// a different process for Proxy, including when nobody polls its child.
pub(super) fn check_proxy_tree_completion() {
    let project = Project::new();
    let sandbox = Sandbox::builder()
        .current_dir(&project.root)
        .path(&project.root, cageforge::Access::Read)
        .windows_backend(WindowsBackendMode::Mxc)
        .windows_os_pipes()
        .windows_os_sockets()
        .net("example.org:443", cageforge::DomainAccess::Allow)
        .temp(cageforge::Temp::Private)
        .build()
        .unwrap();
    let session = sandbox.start().unwrap();
    let mut timed = project
        .waiting_descendant(&session)
        .timeout(Duration::from_secs(2))
        .spawn()
        .unwrap();
    let input = timed.take_stdin().unwrap();
    watch_descendant(timed.take_stdout().unwrap())();
    assert!(session.wait_idle(Duration::from_secs(5)).unwrap());
    for error in [timed.try_wait().unwrap_err(), timed.wait().unwrap_err()] {
        assert_eq!(
            cageforge::native_diagnostic_report(&error).code,
            "windows_process_timed_out"
        );
    }
    drop(input);

    let mut stopped = project.waiting_descendant(&session).spawn().unwrap();
    let input = stopped.take_stdin().unwrap();
    let eof = watch_descendant(stopped.take_stdout().unwrap());
    session.shutdown().unwrap();
    assert_eq!(
        stopped.wait().unwrap(),
        cageforge::ChildCompletion::Terminated
    );
    eof();
    drop(input);
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn deadline_stops_an_unpolled_tree_and_preserves_an_earlier_exit() {
    let project = Project::new();
    let session = project.on_demand();
    let deadline = Duration::from_secs(2);
    let quick = session
        .command(system_tool("cmd.exe"))
        .args(["/d", "/c", "exit", "/b", "37"])
        .timeout(deadline)
        .spawn()
        .unwrap();
    let mut held = project
        .waiting_descendant(&session)
        .timeout(deadline)
        .spawn()
        .unwrap();
    let input = held.take_stdin().unwrap();
    let assert_eof = watch_descendant(held.take_stdout().unwrap());
    // No wait, status poll or shutdown drives the deadline.
    assert_eof();
    // The session observes completion first. This must not consume the error.
    assert!(session.wait_idle(Duration::from_secs(5)).unwrap());
    let report = cageforge::native_diagnostic_report(&held.try_wait().unwrap_err());
    assert_eq!(
        cageforge::native_diagnostic_report(&held.wait().unwrap_err()).code,
        report.code
    );
    assert_eq!(report.category, cageforge::DiagnosticCategory::Timeout);
    assert_eq!(report.stage, cageforge::DiagnosticStage::Wait);
    assert_eq!(report.code, "windows_process_timed_out");
    drop(input);
    // Binding handles may wrap session children after wait_idle observed them.
    let held = cageforge::SharedChild::new(held);
    held.kill().unwrap();
    assert_eq!(
        cageforge::native_diagnostic_report(&held.wait().unwrap_err()).code,
        report.code
    );
    let quick = cageforge::SharedChild::new(quick);
    quick.kill().unwrap();
    assert_eq!(quick.wait().unwrap().code(), Some(37));
    assert!(session.is_idle().unwrap());
    assert_read(read_file(&session, &project.root.join("job.log")), "first");
    session.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC"]
fn shutdown_stops_descendants_and_saved_commands_but_not_other_sessions() {
    let project = Project::new();
    let limited = project.on_demand();
    let sandbox = project.sandbox();
    let session = sandbox.start().unwrap();
    let other = sandbox.start().unwrap();
    let finder = system_tool("findstr.exe");
    let mut held = project.waiting_descendant(&limited).spawn().unwrap();
    let input = held.take_stdin().unwrap();
    let assert_eof = watch_descendant(held.take_stdout().unwrap());
    let deferred = limited.command(&finder).arg("first").arg("job.log");
    let saved = limited
        .command(&finder)
        .arg("first")
        .arg("job.log")
        .plan()
        .unwrap()
        .into_authorized()
        .unwrap();
    assert_read(
        other.command(&finder).args(["/n", "first", "job.log"]),
        "1:first",
    );
    assert!(held.try_wait().unwrap().is_none());
    limited.shutdown().unwrap();
    assert_eq!(held.wait().unwrap(), cageforge::ChildCompletion::Terminated);
    assert_eof();
    drop(input);
    assert!(matches!(deferred.spawn(), Err(RunError::SessionClosed)));
    assert!(matches!(saved.launch(), Err(RunError::SessionClosed)));
    assert_read(
        session.command(&finder).args(["/n", "first", "job.log"]),
        "1:first",
    );
    session.shutdown().unwrap();
    fs::write(project.root.join("job.log"), "second\n").unwrap();
    assert_read(
        other.command(&finder).args(["/n", "second", "job.log"]),
        "1:second",
    );
    other.shutdown().unwrap();
}

// The hosted runner need not have an interactive desktop. Input is checked in WSB.
#[test]
#[ignore = "requires MXC and the native Windows fixture"]
fn window_paints_and_handles_its_own_message() {
    let project = Project::new();
    let source = std::env::var_os("CAGEFORGE_WINDOWS_TEST_FIXTURE").expect("Windows fixture");
    let executable = project.root.join("paint.exe");
    fs::copy(source, &executable).unwrap();
    assert_read(
        project
            .sandbox()
            .start()
            .unwrap()
            .command(executable)
            .arg("--gui-smoke")
            .timeout(Duration::from_secs(15)),
        "painted",
    );
}

#[test]
#[ignore = "requires MXC and the native Windows fixture"]
fn mxc_session_access() {
    super::windows_access::check(WindowsBackendMode::Mxc);
}
