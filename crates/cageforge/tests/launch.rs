// SPDX-License-Identifier: Apache-2.0

//! Portable checks for policy and command selection before native preparation.

use cageforge::{
    Cageforge, EnvironmentBase, FilesystemDecision, LaunchPlan, NetworkDecision, RunError,
    WindowsNamedPipeMode,
};
use std::path::Path;

fn access(plan: &LaunchPlan, path: &Path) -> FilesystemDecision {
    plan.policy()
        .filesystem()
        .access_for_path(path, plan.context())
        .unwrap()
}

#[test]
fn one_shot_and_reused_policies_bind_paths_and_literal_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("work");
    let shared = temp.path().join("shared");
    let runtime = Cageforge::builder()
        .workspace(&root)
        .read(&shared)
        .write("./dist")
        .net("example.org")
        .offline()
        .env("MODE", "a=b")
        .build()
        .unwrap();
    for tool in ["first", "second"] {
        let plan = runtime
            .command(tool)
            .args(["--", "$(literal)"])
            .plan()
            .unwrap();
        assert_eq!(plan.command().command().program(), tool);
        assert_eq!(plan.command().command().args()[1], "$(literal)");
        assert_eq!(plan.command().environment().base(), EnvironmentBase::Core);
        assert_eq!(plan.command().environment().overrides().len(), 1);
        assert_eq!(plan.context().current_directory(), Some(root.as_path()));
        assert_eq!(access(&plan, &root.join("src")), FilesystemDecision::Read);
        assert_eq!(access(&plan, &shared), FilesystemDecision::Read);
        assert_eq!(
            access(&plan, &root.join("dist/app")),
            FilesystemDecision::Write
        );
        assert_eq!(
            access(&plan, &root.join("dist/.git/config")),
            FilesystemDecision::Read
        );
        assert_eq!(
            access(&plan, &temp.path().join("outside")),
            FilesystemDecision::Deny
        );
        let net = plan.policy().network();
        assert_eq!(
            net.decision_for_domain("example.org").unwrap(),
            NetworkDecision::Deny
        );
        assert_eq!(net.windows_named_pipe_mode(), WindowsNamedPipeMode::Strict);
    }
    assert!(matches!(
        runtime.command("tool").write(".").plan(),
        Err(RunError::LockedProfile)
    ));
    assert!(matches!(
        runtime.command("tool").env("APP", "1").plan(),
        Err(RunError::LockedProfile)
    ));
    let plan = Cageforge::command("curl")
        .arg("https://example.org")
        .net("example.org")
        .plan()
        .unwrap();
    let net = plan.policy().network();
    assert_eq!(
        net.decision_for_domain("example.org").unwrap(),
        NetworkDecision::Allow
    );
    assert_eq!(
        net.decision_for_domain("other.org").unwrap(),
        NetworkDecision::Deny
    );
    assert_eq!(
        access(&plan, &std::env::current_dir().unwrap()),
        FilesystemDecision::Read
    );
}

#[test]
fn explicit_workspace_write_retains_metadata_protection_and_explicit_read_rules() {
    let root = std::env::current_dir().unwrap();
    let writable = Cageforge::command("tool").write(".").plan().unwrap();
    assert_eq!(access(&writable, &root), FilesystemDecision::Write);
    assert_eq!(
        access(&writable, &root.join(".git/config")),
        FilesystemDecision::Read
    );
    let restricted = Cageforge::command("tool")
        .write(".")
        .read(".")
        .plan()
        .unwrap();
    assert_eq!(access(&restricted, &root), FilesystemDecision::Read);
}

#[test]
fn invalid_inputs_fail_during_planning() {
    use cageforge::{CommandError, CommandRequest};
    assert!(matches!(
        Cageforge::command("").plan(),
        Err(RunError::Command(CommandError::EmptyProgram))
    ));
    let expected = CommandRequest::from_argv(["tool", "a\0b"]).unwrap_err();
    assert_eq!(expected, CommandError::ArgumentContainsNul);
    assert!(
        matches!(Cageforge::command("tool").arg("a\0b").output(), Err(RunError::Command(e)) if e == expected)
    );
    let runtime = Cageforge::builder().build().unwrap();
    assert!(matches!(
        runtime.command("bad\0program").status(),
        Err(RunError::Command(CommandError::ProgramContainsNul))
    ));
    assert!(
        matches!(runtime.command("tool").arg("a\0b").spawn(), Err(RunError::Command(e)) if e == expected)
    );
    assert!(Cageforge::command("a").read("../other").plan().is_err());
    assert!(Cageforge::command("a").write("").plan().is_err());
    assert!(
        Cageforge::command("a")
            .net("https://host/path")
            .plan()
            .is_err()
    );
    assert!(
        Cageforge::command("a")
            .env("bad=key", "secret")
            .plan()
            .is_err()
    );
}

#[cfg(feature = "config")]
#[test]
fn builtins_only_grant_the_selected_paths() {
    use FilesystemDecision::{Deny, Read, Write};
    use cageforge::{NetworkMode, Preset};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (preset, workspace, dist, target) in [
        (Preset::Minimal, Deny, Deny, Deny),
        (Preset::ReadOnly, Read, Read, Read),
        (Preset::Workspace, Write, Write, Write),
        (Preset::Build, Read, Write, Read),
        (Preset::Python, Read, Read, Read),
        (Preset::Node, Read, Read, Read),
        (Preset::Rust, Read, Read, Write),
    ] {
        let runtime = Cageforge::builder()
            .workspace(root)
            .preset(preset)
            .build()
            .unwrap();
        let plan = runtime.command("tool").plan().unwrap();
        assert_eq!(access(&plan, root), workspace);
        let writable = Cageforge::builder()
            .workspace(root)
            .preset(preset)
            .write(".")
            .build()
            .unwrap()
            .command("tool")
            .plan()
            .unwrap();
        assert_eq!(access(&writable, root), Write);
        assert_eq!(access(&writable, &root.join(".git/config")), Read);
        assert_eq!(
            plan.command().environment(),
            writable.command().environment()
        );
        assert_eq!(access(&plan, &root.join("dist/file")), dist);
        assert_eq!(access(&plan, &root.join("target/file")), target);
        assert_ne!(access(&plan, &root.join(".git/config")), Write);
        assert_eq!(plan.policy().network().mode(), NetworkMode::Disabled);
        assert_ne!(
            access(&plan, plan.context().current_directory().unwrap()),
            Deny
        );
    }
}

#[cfg(feature = "config")]
#[test]
fn file_launch_rechecks_the_selected_program_and_never_skips_preflight() {
    use cageforge::{
        GrantAuthority, PlatformId, PreflightAccessError, PreflightIdentity, StdioMode,
    };
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sandbox.toml");
    std::fs::write(
        &path,
        r#"
        [profiles.tool]
        workspace_roots = { "." = true }
        [profiles.tool.command]
        program = "template"
        [profiles.tool.command.stdio]
        stdin = "null"
        [profiles.tool.approval]
        mode = "preflight"
    "#,
    )
    .unwrap();
    let file = Cageforge::from_file(&path).unwrap();
    std::fs::write(path, "invalid").unwrap();
    let runtime = file.profile("tool").unwrap();
    assert!(matches!(
        runtime.command("tool").net("example.org").plan(),
        Err(RunError::LockedProfile)
    ));
    assert!(matches!(
        runtime.command("tool").spawn(),
        Err(RunError::Approval(PreflightAccessError::GrantRequired))
    ));
    let identity = PreflightIdentity::new(
        "host",
        "1",
        "a".repeat(64),
        "b".repeat(64),
        PlatformId::current().unwrap(),
        std::env::consts::ARCH,
    );
    let selected = runtime.command("selected").plan().unwrap().terminal();
    assert_eq!(selected.command().stdio().stdin(), StdioMode::Null);
    let request = selected.preflight(identity.clone()).unwrap();
    assert_eq!(
        request.request().capabilities().child_processes()[0].program(),
        "selected"
    );
    let authority = GrantAuthority::new();
    let grant = authority.approve(request.request());
    assert!(
        runtime
            .plan(vec![])
            .unwrap()
            .into_authorized(Some((identity.clone(), grant)))
            .is_err()
    );
    let approved = selected
        .into_authorized(Some((identity, authority.approve(request.request()))))
        .unwrap();
    assert_eq!(
        approved.context().workspace_roots(),
        &[std::env::current_dir().unwrap()]
    );
}
