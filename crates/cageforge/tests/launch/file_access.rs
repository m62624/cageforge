// SPDX-License-Identifier: Apache-2.0

//! Compare one file against a readable control and an unrequested sibling
//! through the same policy changes on Linux, macOS, Windows ACL and MXC.

use std::{fs, path::Path};

use cageforge::{
    Access, Command, GrantAuthority, PermissionMode, PermissionScope, PolicyCeiling,
    SandboxBuilder, Session, StdioMode, TraceJournal,
};

pub(super) fn check(builder: SandboxBuilder) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let work = root.join("work");
    let shared = root.join("shared");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&shared).unwrap();
    let control = work.join("control");
    let file = shared.join("shared λ.txt");
    let neighbor = shared.join("neighbor");
    let private = shared.join("private");
    let blocked = private.join("file");
    fs::create_dir(&private).unwrap();
    for (index, path) in [&control, &file, &neighbor, &blocked]
        .into_iter()
        .enumerate()
    {
        fs::write(path, index.to_string()).unwrap();
    }
    #[cfg(target_os = "windows")]
    fs::copy(
        std::env::var_os("CAGEFORGE_WINDOWS_TEST_FIXTURE").unwrap(),
        work.join("probe.exe"),
    )
    .unwrap();

    let limit = PolicyCeiling::builder()
        .path(&work, Access::Read)
        .path(&shared, Access::ReadWrite)
        .path(&private, Access::Deny)
        .build()
        .unwrap();
    let session = builder
        .current_dir(&work)
        .path(&work, Access::Read)
        .ceiling(&limit)
        .approval(PermissionMode::OnDemand)
        .build()
        .unwrap()
        .start()
        .unwrap();
    let host = GrantAuthority::new();
    let probe = |access, denied: &Path| {
        command(&session, &work, access)
            .arg(&control)
            .arg(&file)
            .arg(denied)
    };
    let once = probe(Access::Read, &neighbor)
        .stdout(StdioMode::Null)
        .stderr(StdioMode::Null)
        .request()
        .path(&file, Access::Read)
        .build()
        .unwrap();
    let log = root.join("launch.jsonl");
    let grant = host.approve(&once, PermissionScope::Launch).unwrap();
    let mut child = once
        .spawn_with_journal(grant, TraceJournal::open(&log).unwrap())
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "launch: {status:?}");
    assert!(fs::read_to_string(&log).unwrap().lines().any(|line| {
        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
        entry["event"]["operation"] == "workload_exit"
    }));
    let verify = |probe: Command, access| {
        let output = probe.output().unwrap();
        assert!(
            output.status.success(),
            "{access:?}: {:?} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let apply = |path: &Path, access| {
        let request = session.request().path(path, access).build().unwrap();
        session
            .apply(host.approve(&request, PermissionScope::Session).unwrap())
            .unwrap();
    };
    verify(probe(Access::Deny, &neighbor), Access::Deny);

    // A builder saved before apply must see both new grants and revocations.
    for access in [
        Access::Read,
        Access::ReadWrite,
        Access::Deny,
        Access::ReadWrite,
        Access::Read,
        Access::Deny,
    ] {
        let next = probe(access, &neighbor);
        apply(&file, access);
        verify(next, access);
    }

    // A broader grant keeps the explicit file denial. The owner denial on
    // the private directory remains mandatory across every subsequent change.
    let check = |access| verify(probe(access, &blocked), access);
    apply(&shared, Access::ReadWrite);
    check(Access::Deny);
    apply(&file, Access::Read);
    check(Access::Read);
    apply(&file, Access::ReadWrite);
    check(Access::ReadWrite);
    apply(&shared, Access::Read);
    check(Access::Read);
    assert!(matches!(
        session.request().path(&blocked, Access::Read).build(),
        Err(cageforge::RunError::CeilingExceeded {
            field: "filesystem.paths"
        })
    ));
    apply(&shared, Access::Deny);
    check(Access::Deny);
    session.shutdown().unwrap();
}

#[cfg(target_os = "windows")]
fn command(session: &Session, work: &Path, access: Access) -> Command {
    let expected = match access {
        Access::Deny => "1",
        Access::Read => "2",
        Access::ReadWrite => "2-write",
    };
    session
        .command(work.join("probe.exe"))
        .args(["--tree-child", expected])
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command(session: &Session, _work: &Path, access: Access) -> Command {
    let expected = match access {
        Access::Deny => "deny",
        Access::Read => "read",
        Access::ReadWrite => "write",
    };
    let script = r#"
        test "$(/bin/cat "$1")" = 0 || exit 10
        if ( : >> "$1" ); then exit 11; fi
        if /bin/cat "$3"; then exit 12; fi
        if ( : >> "$3" ); then exit 13; fi
        actual=deny
        if value=$(/bin/cat "$2"); then
            test "$value" = 1 || exit 14
            actual=read
        fi
        if ( : >> "$2" ); then
            test "$actual" = read || exit 15
            actual=write
        fi
        test "$actual" = "$0"
    "#;
    session.command("/bin/sh").args(["-c", script, expected])
}
