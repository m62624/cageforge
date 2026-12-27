// SPDX-License-Identifier: Apache-2.0

//! Exercise session admission with live commands. The pipe handshake is the
//! synchronization point. Only the outer test driver has a hang timeout.

use std::{fs, time::Duration};

use cageforge::{
    Access, Config, GrantAuthority, PermissionMode, PermissionScope, PreflightAccessError,
    RunError, Sandbox,
};

// A exits before the host sees "ready". The shell remains alive and starts
// B only after the host has published the new policy and requested close.
// Check a positive control in each child as well as the rejected read.
const WAITING_PARENT: &str = r#"
set -eu
/bin/sh -c 'test "$(/bin/cat "$2")" = control && ! /bin/cat "$1"' A "$1" "$2"
printf 'ready\n'
IFS= read -r signal
test "$signal" = go
/bin/sh -c 'test "$(/bin/cat "$2")" = control && ! /bin/cat "$1" && printf "B\n"' B "$1" "$2"
"#;

pub(super) fn check() {
    review_pending_commands();
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    let project = base.join("project");
    let reports = base.join("additional");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&reports).unwrap();
    let control = project.join("control");
    let file = reports.join("report");
    fs::write(&control, b"control").unwrap();
    fs::write(&file, b"approved").unwrap();
    let profile = Config::from_toml(
        r#"
        default_profile = "app"
        [profiles.app.approval]
        mode = "on-demand"
        [profiles.app.filesystem]
        system = "standard"
        paths = [{path = ".", access = "read"}]
        [profiles.app.command]
        program = "/bin/sh"
        stdio.stdin = "pipe"
        "#,
    )
    .unwrap()
    .resolve_default()
    .unwrap();
    let sandbox = Sandbox::from_profile(&profile, &project, None).unwrap();
    let session = sandbox.start().unwrap();
    let sibling = sandbox.start().unwrap();
    let parent = |s: &cageforge::Session| {
        let mut child = s
            .command("/bin/sh")
            .args(["-c", WAITING_PARENT, "parent"])
            .arg(&file)
            .arg(&control)
            .spawn()
            .unwrap();
        let mut ready = [0; 6];
        child.stdout().unwrap().read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"ready\n");
        assert!(!s.is_idle().unwrap());
        assert!(!s.wait_idle(Duration::ZERO).unwrap());
        child
    };
    let read = || session.command("/bin/cat").arg(&file);
    let host = GrantAuthority::new();
    let mut waiting = parent(&session);
    let pending = read().plan().unwrap();
    let once = read()
        .stdin(cageforge::StdioMode::Null)
        .request()
        .path(&file, Access::Read)
        .build()
        .unwrap();
    let grant = host.approve(&once, PermissionScope::Launch).unwrap();
    assert_eq!(once.run(grant).unwrap().stdout, b"approved");
    assert!(!read().output().unwrap().status.success());

    let request = session
        .request()
        .path(&reports, Access::Read)
        .build()
        .unwrap();
    session
        .apply(host.approve(&request, PermissionScope::Session).unwrap())
        .unwrap();
    assert!(pending.request().path(&file, Access::Read).build().is_err());
    assert_eq!(read().output().unwrap().stdout, b"approved");
    #[cfg(target_os = "macos")]
    {
        // Reading a report does not make its directory an executable root.
        let plan = session.command(&file).plan().unwrap();
        assert!(plan.context().executable_roots().is_empty());
        let backend = cageforge::MacosBackend::new(cageforge::NativeSandboxConfig::new()).unwrap();
        let error = plan.check(&backend).unwrap_err();
        assert_eq!(
            cageforge::native_diagnostic_report(&error).code,
            "macos_program_requires_executable_root"
        );
    }
    let independent = || sibling.command("/bin/cat").arg(&file).output().unwrap();
    assert!(!independent().status.success());

    assert!(matches!(
        session.close(Duration::ZERO),
        Err(RunError::CloseTimeout)
    ));
    assert!(matches!(read().spawn(), Err(RunError::SessionClosed)));
    waiting.stdin().unwrap().write_all(b"go\n").unwrap();
    // No call to wait before close. The session must observe native completion.
    session.close(Duration::from_secs(30)).unwrap();
    let mut output = String::new();
    waiting
        .stdout()
        .unwrap()
        .read_to_string(&mut output)
        .unwrap();
    assert!(waiting.wait().unwrap().success());
    assert_eq!(output, "B\n");
    session.close(Duration::ZERO).unwrap();

    assert!(sibling.wait_idle(Duration::from_secs(30)).unwrap());
    assert!(!independent().status.success());
    let mut interrupted = parent(&sibling);
    sibling.shutdown().unwrap();
    assert!(interrupted.wait().is_err());
    assert!(sibling.is_idle().unwrap());

    // A detached descendant must lose its last pipe writer when the native
    // boundary finishes. A lingering sleep would retain the pipe.
    let last = sandbox.start().unwrap();
    let mut orphan = last
        .command("/bin/sh")
        .args(["-c", "/bin/sleep 120 & printf done"])
        .spawn()
        .unwrap();
    assert!(last.wait_idle(Duration::from_secs(30)).unwrap());
    let mut text = String::new();
    orphan.stdout().unwrap().read_to_string(&mut text).unwrap();
    assert!(orphan.wait().unwrap().success());
    assert_eq!(text, "done");
    last.shutdown().unwrap();
}

fn review_pending_commands() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let session = sandbox.start().unwrap();
    let host = GrantAuthority::new();
    let command = |arg: &str| session.command("/bin/echo").arg(arg);
    let pending = ["once", "again"].map(|arg| command(arg).request().build().unwrap());
    assert!(session.is_idle().unwrap());
    let [once, again] = pending;
    let grant = host.approve(&once, PermissionScope::Launch).unwrap();
    assert_eq!(once.run(grant).unwrap().stdout, b"once\n");
    let grant = host.approve(&again, PermissionScope::Session).unwrap();
    assert_eq!(again.run(grant).unwrap().stdout, b"again\n");
    assert_eq!(command("again").output().unwrap().stdout, b"again\n");
    for arg in ["once", "new"] {
        assert!(matches!(
            command(arg).spawn(),
            Err(RunError::Approval(PreflightAccessError::GrantRequired))
        ));
    }
    session.close(Duration::from_secs(30)).unwrap();
}
