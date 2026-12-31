// SPDX-License-Identifier: Apache-2.0

//! Exercise session admission with live commands. The pipe handshake is the
//! synchronization point. Only the outer test driver has a hang timeout.

use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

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
    super::cidr::check();
    review_pending_commands();
    reuse_complete_command();
    system_command_access();
    super::file_access::check(Sandbox::builder());
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    let project = base.join("project");
    let reports = base.join("additional");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&reports).unwrap();
    let reader = reports.join("reader");
    fs::write(&reader, fs::read("/bin/cat").unwrap()).unwrap();
    fs::set_permissions(&reader, fs::Permissions::from_mode(0o755)).unwrap();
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
    let superseded = pending.clone().into_authorized().unwrap();
    let once = read()
        .stdin(cageforge::StdioMode::Null)
        .request()
        .path(&file, Access::Read)
        .build()
        .unwrap();
    let grant = host.approve(&once, PermissionScope::Launch).unwrap();
    assert_eq!(once.run(grant).unwrap().stdout, b"approved");
    assert!(!read().output().unwrap().status.success());

    // A launch grant on the executable permits that tool to read the control
    // file. Its sibling report is still outside the grant.
    let tool = session
        .command(&reader)
        .arg(&control)
        .arg(&file)
        .stdin(cageforge::StdioMode::Null)
        .request()
        .path(&reader, Access::Read)
        .build()
        .unwrap();
    let grant = host.approve(&tool, PermissionScope::Launch).unwrap();
    let result = tool.run(grant).unwrap();
    assert!(!result.status.success());
    assert_eq!(result.stdout, b"control");

    let request = session
        .request()
        .path(&reports, Access::Read)
        .build()
        .unwrap();
    session
        .apply(host.approve(&request, PermissionScope::Session).unwrap())
        .unwrap();
    assert!(matches!(superseded.launch(), Err(RunError::StaleRequest)));
    assert!(pending.request().path(&file, Access::Read).build().is_err());
    assert_eq!(read().output().unwrap().stdout, b"approved");
    // The same grant lets the session launch a native tool from the directory.
    let output = session.command(&reader).arg(&file).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"approved");
    // Both shells must reach exec. Only the granted session can start the
    // reader, even though both sessions can read its input.
    let via_shell = |scope: &cageforge::Session| {
        scope
            .command("/bin/sh")
            .args(["-c", r#"printf ready && exec "$1" "$2""#, "probe"])
            .arg(&reader)
            .arg(&control)
            .output()
            .unwrap()
    };
    let allowed = via_shell(&session);
    assert!(allowed.status.success(), "{allowed:?}");
    assert_eq!(allowed.stdout, b"readycontrol");
    let blocked = via_shell(&sibling);
    assert!(!blocked.status.success(), "{blocked:?}");
    assert_eq!(blocked.stdout, b"ready");
    let independent = || sibling.command("/bin/cat").arg(&file).output().unwrap();
    assert!(!independent().status.success());

    // Queue both launches before closing only the session with the waiting parent.
    let queued = read().plan().unwrap().into_authorized().unwrap();
    let unaffected = sibling
        .command("/bin/cat")
        .arg(&control)
        .arg(&file)
        .plan()
        .unwrap()
        .into_authorized()
        .unwrap();
    assert!(matches!(
        session.close(Duration::ZERO),
        Err(RunError::CloseTimeout)
    ));
    assert!(matches!(queued.launch(), Err(RunError::SessionClosed)));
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
    let mut reader = unaffected.launch().unwrap();
    let mut data = Vec::new();
    reader.stdout().unwrap().read_to_end(&mut data).unwrap();
    assert!(!reader.wait().unwrap().success());
    assert_eq!(data, b"control");
    let mut interrupted = parent(&sibling);
    sibling.shutdown().unwrap();
    assert_eq!(
        interrupted.wait().unwrap(),
        cageforge::ChildCompletion::Terminated
    );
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
    let idle = last
        .command("/bin/echo")
        .plan()
        .unwrap()
        .into_authorized()
        .unwrap();
    last.shutdown().unwrap();
    assert!(matches!(idle.launch(), Err(RunError::SessionClosed)));
}

fn system_command_access() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().canonicalize().unwrap();
    let builder = || {
        Sandbox::builder()
            .current_dir(&work)
            .path(&work, Access::Read)
            .system(cageforge::SystemPaths::Standard)
            .approval(PermissionMode::OnDemand)
    };
    // On merged-/usr Linux both names refer to the same command. macOS
    // has distinct directories, so do not infer a grant or denial there.
    let paths: &[&str] = if cfg!(target_os = "linux")
        && fs::canonicalize("/bin").unwrap() == std::path::Path::new("/usr/bin")
    {
        &["/bin/echo", "/usr/bin/echo"]
    } else {
        &["/bin/echo"]
    };
    let verify = |session: &cageforge::Session, allowed: bool| {
        let script = r#"
            /bin/cat /bin/cat >/dev/null || exit 70
            for path do
                if /bin/cat "$path" >/dev/null; then printf 'read\n'; fi
                if "$path" executed; then printf 'ok\n'; fi
            done
        "#;
        let result = session
            .command("/bin/sh")
            .args(["-c", script, "probe"])
            .args(paths)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let expected = if allowed { "read\nexecuted\nok\n" } else { "" };
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            expected.repeat(paths.len()),
            "{result:?}"
        );
    };
    let host = GrantAuthority::new();
    let sandbox = builder().build().unwrap();
    let sibling = sandbox.start().unwrap();
    for &command in paths {
        let session = sandbox.start().unwrap();
        verify(&session, true);
        for access in [Access::Deny, Access::Read] {
            let request = session.request().path(command, access).build().unwrap();
            session
                .apply(host.approve(&request, PermissionScope::Session).unwrap())
                .unwrap();
            verify(&session, access == Access::Read);
            if access == Access::Deny {
                verify(&sibling, true);
            }
        }
        session.shutdown().unwrap();

        let owner = cageforge::PolicyCeiling::builder()
            .path(&work, Access::Read)
            .path(command, Access::Deny)
            .build()
            .unwrap();
        let pattern = command.replace("echo", "ech?");
        let profile = Config::from_toml(&format!(
            r#"
            default_profile = "app"
            [profiles.app.approval]
            mode = "on-demand"
            [profiles.app.filesystem]
            system = "standard"
            paths = [{{path = ".", access = "read"}}, {{glob = "{pattern}", access = "deny"}}]
        "#
        ))
        .unwrap()
        .resolve_default()
        .unwrap();
        for (case, restricted) in [
            (
                "initial",
                builder().path(command, Access::Deny).build().unwrap(),
            ),
            (
                "glob",
                Sandbox::from_profile(&profile, &work, None).unwrap(),
            ),
            ("owner", builder().ceiling(&owner).build().unwrap()),
        ] {
            let session = restricted.start().unwrap();
            verify(&session, false);
            let request = session.request().path(command, Access::Read).build();
            match case {
                "owner" => assert!(matches!(
                    request,
                    Err(RunError::CeilingExceeded {
                        field: "filesystem.paths"
                    })
                )),
                _ => assert!(
                    matches!(request, Err(RunError::AccessConflict)),
                    "{case} {command}"
                ),
            }
            session.shutdown().unwrap();
        }
    }
    sibling.shutdown().unwrap();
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

fn reuse_complete_command() {
    use cageforge::{
        ChildCompletion, CommandRequest, GatewayConfig, NativeSandboxConfig, PolicyCeiling,
        StdioSpec,
    };
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().canonicalize().unwrap();
    let file = project.join("shared λ.txt");
    fs::write(&file, b"allowed").unwrap();
    let gateway = GatewayConfig::new()
        .with_handshake_timeout(Duration::from_secs(4))
        .unwrap()
        .with_dns_timeout(Duration::from_secs(7))
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3))
        .unwrap()
        .with_response_header_timeout(Duration::from_secs(11))
        .unwrap()
        .with_relay_idle_timeout(Duration::from_secs(18))
        .unwrap()
        .with_max_concurrent_connections(8.try_into().unwrap())
        .unwrap()
        .with_max_requests_per_connection(9.try_into().unwrap())
        .with_max_resolved_addresses(10.try_into().unwrap())
        .with_http_header_bytes(16384.try_into().unwrap())
        .unwrap()
        .without_relay_byte_limit();
    let (session, sibling) = {
        let limit = PolicyCeiling::builder()
            .path(&project, Access::Read)
            .build()
            .unwrap();
        let open = || {
            Sandbox::builder()
                .ceiling(&limit)
                .approval(PermissionMode::OnDemand)
                .build_with(NativeSandboxConfig::new().with_network_gateway(gateway.clone()))
                .unwrap()
                .start()
                .unwrap()
        };
        let sessions = (open(), open());
        assert_eq!(limit.layers().len(), 1);
        sessions
    };
    let command = CommandRequest::from_argv([std::ffi::OsStr::new("/bin/cat"), file.as_os_str()])
        .unwrap()
        .with_stdio(StdioSpec::captured())
        .with_timeout(Duration::from_secs(30));
    let host = GrantAuthority::new();
    let request = |s: &cageforge::Session| {
        let plan = s.plan(&command).unwrap();
        assert_eq!(s.gateway().unwrap(), &gateway);
        assert_eq!(plan.gateway(), &gateway);
        plan.check().unwrap();
        assert!(matches!(
            plan.clone()
                .request()
                .path(&file, Access::ReadWrite)
                .build(),
            Err(RunError::CeilingExceeded { .. })
        ));
        let review = plan.request().path(&file, Access::Read).build().unwrap();
        review.check().unwrap();
        review
    };
    let once = request(&session);
    let other = request(&sibling);
    let foreign = host.approve(&once, PermissionScope::Launch).unwrap();
    assert!(matches!(other.spawn(foreign), Err(RunError::ForeignGrant)));
    let output = once
        .run(host.approve(&once, PermissionScope::Launch).unwrap())
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"allowed", "{output:?}");
    let run = |s: &cageforge::Session| {
        let plan = s.plan(&command).unwrap();
        assert_eq!(s.gateway().unwrap(), &gateway);
        assert_eq!(plan.gateway(), &gateway);
        let mut child = plan.into_authorized().unwrap().launch().unwrap();
        let mut data = Vec::new();
        child.stdout().unwrap().read_to_end(&mut data).unwrap();
        let result: ChildCompletion = child.wait().unwrap();
        (result.success(), data)
    };
    assert_eq!(run(&session), (false, vec![]));
    let change = session.request().path(&file, Access::Read).build().unwrap();
    change.check().unwrap();
    session
        .apply(host.approve(&change, PermissionScope::Session).unwrap())
        .unwrap();
    assert!(matches!(once.check(), Err(RunError::StaleRequest)));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| run(&session));
        assert_eq!(run(&sibling), (false, vec![]));
        assert_eq!(first.join().unwrap(), (true, b"allowed".to_vec()));
    });
    session.shutdown().unwrap();
    assert!(matches!(session.gateway(), Err(RunError::SessionClosed)));
    assert_eq!(run(&sibling), (false, vec![]));
    sibling.shutdown().unwrap();
}
