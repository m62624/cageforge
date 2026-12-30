// SPDX-License-Identifier: Apache-2.0

//! Keep a parent alive while the host publishes a new filesystem policy.
//! Both the parent and its later children must retain the original rights.

use std::{fs, time::Duration};

use cageforge::{
    Access, Child, Config, GrantAuthority, PermissionScope, PlatformId, RunError, Sandbox, Session,
    WindowsBackendMode,
};

fn signal(child: &mut Child, value: u8) {
    child.stdin().unwrap().write_all(&[value]).unwrap();
    if value == 0 {
        return;
    }
    let mut ack = [0];
    if let Err(error) = child.stdout().unwrap().read_exact(&mut ack) {
        let mut reason = String::new();
        child.stderr().unwrap().read_to_string(&mut reason).unwrap();
        panic!("missing acknowledgement for {value}: {error} {reason}");
    }
    assert_eq!(ack[0], value);
}

pub(super) fn check(mode: WindowsBackendMode) {
    let builder = Sandbox::builder().windows_backend(mode).windows_os_pipes();
    super::file_access::check(if mode == WindowsBackendMode::Mxc {
        builder.windows_os_sockets()
    } else {
        builder
    });
    let root = tempfile::tempdir().unwrap();
    let dirs = ["project", "extra", "private"].map(|key| root.path().join(key));
    let files = dirs.each_ref().map(|path| path.join("report.txt"));
    for (i, dir) in dirs.iter().enumerate() {
        fs::create_dir(dir).unwrap();
        fs::write(&files[i], i.to_string()).unwrap();
    }
    let tool = dirs[0].join("reader.exe");
    fs::copy(
        std::env::var_os("CAGEFORGE_WINDOWS_TEST_FIXTURE").unwrap(),
        &tool,
    )
    .unwrap();
    let child_tool = dirs[1].join("child.exe");
    fs::copy(&tool, &child_tool).unwrap();
    let profile = Config::from_toml(&format!(
        r#"
        default_profile = "review"
        [profiles.review.approval]
        mode = "on-demand"
        [profiles.review.command]
        program = "reader.exe"
        stdio.stdin = "pipe"
        [profiles.review.filesystem]
        system = "minimal"
        paths = [{{path = ".", access = "read"}}]
        [profiles.review.platforms.windows]
        backend = "{}"
        [profiles.review.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#,
        match mode {
            WindowsBackendMode::Mxc => "mxc",
            WindowsBackendMode::Acl => "acl",
            _ => unreachable!(),
        }
    ))
    .unwrap()
    .resolve_for_platform("review", PlatformId::Windows)
    .unwrap();
    let sandbox = Sandbox::from_profile(&profile, &dirs[0], None).unwrap();
    let session = sandbox.start().unwrap();
    let sibling = sandbox.start().unwrap();
    let host = GrantAuthority::new();
    let probe = |scope: &Session, count: &str| {
        scope
            .command(&tool)
            .args(["--tree-child", count])
            .args(&files)
    };
    let verify = |scope: &Session, count: &str| {
        let output = probe(scope, count).output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    let reader = |scope: &Session, count: &str| {
        let command = scope
            .command(&tool)
            .args(["--tree-reader", count])
            .args(&files);
        let command = if mode == WindowsBackendMode::Acl {
            // Bound the pipe handshake even if the workload never acknowledges.
            command.timeout(Duration::from_secs(120))
        } else {
            command
        };
        command.spawn().unwrap()
    };
    let mut parent = reader(&session, "1");
    // Reopen the same file in this live process before and after publication.
    // Signal 2 separately checks a newly spawned descendant of that process.
    signal(&mut parent, 1);
    signal(&mut parent, 2);
    assert!(!session.is_idle().unwrap());
    let input = probe(&session, "2")
        .stdin(cageforge::StdioMode::Null)
        .plan()
        .unwrap()
        .command()
        .clone();
    let plan = session.plan(&input).unwrap();
    plan.check().unwrap();
    let single = plan
        .clone()
        .request()
        .path(&dirs[1], Access::Read)
        .build()
        .unwrap();
    single.check().unwrap();
    let grant = host.approve(&single, PermissionScope::Launch).unwrap();
    let output = single.run(grant).unwrap();
    assert!(output.status.success(), "{output:?}");
    signal(&mut parent, 1);
    verify(&session, "1");
    let request = session
        .request()
        .path(&dirs[1], Access::Read)
        .build()
        .unwrap();
    let stale = session
        .request()
        .path(&dirs[2], Access::Read)
        .build()
        .unwrap();
    let pending = host.approve(&stale, PermissionScope::Session).unwrap();
    let superseded = session.plan(&input).unwrap().into_authorized().unwrap();
    session
        .apply(host.approve(&request, PermissionScope::Session).unwrap())
        .unwrap();
    assert!(matches!(
        session.apply(pending),
        Err(RunError::StaleRequest)
    ));
    assert!(matches!(superseded.launch(), Err(RunError::StaleRequest)));
    assert!(matches!(plan.check(), Err(RunError::StaleRequest)));
    assert!(matches!(single.check(), Err(RunError::StaleRequest)));
    verify(&session, "2");
    verify(&sibling, "1");
    // Both sessions can start reader.exe. Only the grant on extra lets
    // that reader start child.exe, regardless of who supplied its path.
    let check_exec = |scope: &Session, expected: &str| {
        let output = scope
            .command(&tool)
            .arg("--tree-exec")
            .arg(&child_tool)
            .arg("2")
            .args(&files)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::str::from_utf8(&output.stdout).unwrap().trim(),
            expected
        );
    };
    check_exec(&session, "started");
    check_exec(&sibling, "denied");
    if mode == WindowsBackendMode::Acl {
        // Both offline sessions can read project and extra. Only the sibling
        // revokes extra. Its live reader and later descendants keep both roots.
        let change_extra = |access| {
            let request = sibling.request().path(&dirs[1], access).build().unwrap();
            let grant = host.approve(&request, PermissionScope::Session).unwrap();
            sibling.apply(grant).unwrap();
        };
        change_extra(Access::Read);
        let mut prior = reader(&sibling, "2");
        signal(&mut prior, 1);
        change_extra(Access::Deny);
        verify(&sibling, "1");
        verify(&session, "2");
        signal(&mut prior, 1);
        signal(&mut prior, 2);
        signal(&mut prior, 0);
        assert!(prior.wait().unwrap().success());
    }
    signal(&mut parent, 1);
    signal(&mut parent, 2);
    // Queue both launches before closing only the session with the waiting parent.
    let queued = session.plan(&input).unwrap().into_authorized().unwrap();
    let unaffected = probe(&sibling, "1")
        .plan()
        .unwrap()
        .into_authorized()
        .unwrap();
    assert!(matches!(
        session.close(Duration::ZERO),
        Err(RunError::CloseTimeout)
    ));
    assert!(matches!(queued.launch(), Err(RunError::SessionClosed)));
    assert!(matches!(
        probe(&session, "2").spawn(),
        Err(RunError::SessionClosed)
    ));
    signal(&mut parent, 2);
    signal(&mut parent, 0);
    session.close(Duration::from_secs(30)).unwrap();
    assert!(parent.wait().unwrap().success());
    session.shutdown().unwrap();
    assert!(unaffected.launch().unwrap().wait().unwrap().success());
    let idle = sibling.plan(&input).unwrap().into_authorized().unwrap();
    sibling.shutdown().unwrap();
    assert!(matches!(idle.launch(), Err(RunError::SessionClosed)));
}

#[test]
#[ignore = "requires ACL setup and the native Windows fixture"]
fn acl_session_access() {
    check(WindowsBackendMode::Acl);
}
