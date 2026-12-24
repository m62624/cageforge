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
        (Preset::Standard, Read, Read, Read),
        (Preset::Workspace, Write, Write, Write),
        (Preset::Build, Read, Write, Read),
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

#[test]
fn standard_runtime_and_custom_paths_respect_explicit_rules() {
    use cageforge::{Sandbox, SystemAccess};
    let temp = tempfile::tempdir().unwrap();
    let plan = |selection| {
        Sandbox::builder()
            .workspace(temp.path().join("project"))
            .system_access(selection)
            .read(temp.path().join("tools"))
            .build()
            .unwrap()
            .one_shot()
            .command("tool")
            .plan()
            .unwrap()
    };
    let minimal = plan(SystemAccess::Minimal);
    let standard = plan(SystemAccess::Standard);
    let custom = plan(SystemAccess::Custom);
    assert!(!minimal.context().minimal_paths().is_empty());
    assert!(custom.context().minimal_paths().is_empty());
    for path in minimal.context().minimal_paths() {
        assert_eq!(access(&standard, path), FilesystemDecision::Read);
        assert_eq!(access(&custom, path), FilesystemDecision::Deny);
    }
    for config in [minimal, standard, custom] {
        assert_eq!(
            access(&config, &temp.path().join("tools/tool")),
            FilesystemDecision::Read
        );
        assert_eq!(
            access(&config, &temp.path().join("unrelated")),
            FilesystemDecision::Deny
        );
    }
}

#[test]
#[cfg(feature = "config")]
fn runtime_selection_cannot_inherit_a_system_write_rule() {
    let config = cageforge::Config::from_toml(
        r#"
        [profiles.base.filesystem]
        mode = "restricted"
        rules = [{target="runtime",access="write"}]
        [profiles.child]
        inherits = ["base"]
        [profiles.child.runtime]
        system_access = "standard"
    "#,
    )
    .unwrap();
    assert!(config.resolve("child").is_err());
}

#[test]
#[cfg(feature = "config")]
fn profile_inherits_system_access_and_can_reset_it() {
    use cageforge::{Config, Sandbox, SystemAccess};
    let config = Config::from_toml(
        r#"
        [profiles.base.runtime]
        system_access = "standard"
        [profiles.base.filesystem]
        mode = "restricted"
        rules = [{target="runtime",access="read"}]
        [profiles.child]
        inherits = ["base"]
        [profiles.empty]
        inherits = ["base"]
        [profiles.empty.runtime]
        system_access = "custom"
    "#,
    )
    .unwrap();
    let child = config.resolve("child").unwrap();
    assert_eq!(child.system_access(), SystemAccess::Standard);
    let custom = config.resolve("empty").unwrap();
    assert_eq!(custom.system_access(), SystemAccess::Custom);
    let plan = Sandbox::from_profile(&custom, &std::env::current_dir().unwrap(), None)
        .unwrap()
        .one_shot()
        .command("tool")
        .plan()
        .unwrap();
    assert!(plan.context().minimal_paths().is_empty());
}

#[test]
fn explicit_system_paths_do_not_change_workspace_permissions() {
    use cageforge::{Sandbox, SystemAccess};
    let temp = tempfile::tempdir().unwrap();
    let tools = temp.path().join("tools");
    let project = temp.path().join("project");
    let plan = Sandbox::builder()
        .workspace(&project)
        .system_access(SystemAccess::Custom)
        .system_read(&tools)
        .system_read(&tools)
        .build()
        .unwrap()
        .one_shot()
        .command("tool")
        .plan()
        .unwrap();
    assert_eq!(plan.context().minimal_paths(), std::slice::from_ref(&tools));
    assert_eq!(access(&plan, &project), FilesystemDecision::Read);
    assert_eq!(access(&plan, &tools), FilesystemDecision::Read);
    assert_eq!(access(&plan, temp.path()), FilesystemDecision::Deny);
    assert!(
        Sandbox::builder()
            .system_read("../outside")
            .build()
            .is_err()
    );
}

#[test]
#[cfg(feature = "config")]
fn one_command_expansion_rechecks_the_program_and_leaves_the_base_unchanged() {
    use cageforge::{
        Config, FilesystemCapability, FilesystemOperation, GrantAuthority, PermissionScope,
        PermissionSet, PlatformId, PreflightIdentity, Sandbox,
    };
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let input = temp.path().join("extra");
    let config = Config::from_toml(
        r#"
        [profiles.tool]
        workspace_roots = { "." = true }
        [profiles.tool.approval]
        mode = "on-demand"
        [profiles.tool.filesystem]
        mode = "restricted"
        rules = [{target="workspace-root",access="read"}]
        [profiles.tool.network]
        mode = "disabled"
    "#,
    )
    .unwrap();
    let profile = config.resolve("tool").unwrap();
    let sandbox = Sandbox::from_profile(&profile, &project, None).unwrap();
    let identity = PreflightIdentity::new(
        "host",
        "1",
        "a".repeat(64),
        "b".repeat(64),
        PlatformId::current().unwrap(),
        std::env::consts::ARCH,
    );
    let command = sandbox.one_shot().command("reader").plan().unwrap();
    assert_eq!(access(&command, &input), FilesystemDecision::Deny);
    let plan = command.preflight(identity.clone()).unwrap();
    let extra = PermissionSet::new().with_filesystem(
        FilesystemCapability::new(FilesystemOperation::Read, input.to_str().unwrap()).unwrap(),
    );
    let request = plan
        .request_escalation(extra.clone(), "read one input")
        .unwrap();
    let grant = GrantAuthority::new()
        .approve_escalation(request.request(), extra, PermissionScope::Launch, None)
        .unwrap();
    let other = sandbox.one_shot().command("different").plan().unwrap();
    assert!(matches!(
        other.into_escalated(identity.clone(), &request, grant.clone()),
        Err(RunError::Preflight(
            cageforge::PreflightError::GrantMismatch
        ))
    ));
    let approved = command.into_escalated(identity, &request, grant).unwrap();
    let policy = approved.request().sandbox();
    let context = policy.path_context(approved.context()).unwrap();
    assert_eq!(
        policy
            .filesystem()
            .access_for_path(&input, &context)
            .unwrap(),
        FilesystemDecision::Read
    );
    let again = sandbox.one_shot().command("reader").plan().unwrap();
    assert_eq!(access(&again, &input), FilesystemDecision::Deny);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_standard_reads_system_tools_without_the_whole_configuration_tree() {
    use cageforge::{Sandbox, SystemAccess};

    let temporary = tempfile::tempdir().unwrap();
    let plan = |access| {
        Sandbox::builder()
            .workspace(temporary.path())
            .system_access(access)
            .build()
            .unwrap()
            .one_shot()
            .command("/bin/sh")
            .plan()
            .unwrap()
    };
    let standard = plan(SystemAccess::Standard);
    let minimal = plan(SystemAccess::Minimal);
    let custom = plan(SystemAccess::Custom);
    for path in [
        "/sbin",
        "/etc/ssl/certs",
        "/nix/store",
        "/run/current-system/sw",
    ]
    .map(Path::new)
    {
        if path.is_dir() {
            let target = path.canonicalize().unwrap();
            let expected = if target == path
                || target.starts_with("/nix/store")
                || (path == Path::new("/sbin") && target == Path::new("/usr/sbin"))
            {
                FilesystemDecision::Read
            } else {
                FilesystemDecision::Deny
            };
            assert_eq!(access(&standard, path), expected, "{path:?}");
        }
        assert_eq!(access(&minimal, path), FilesystemDecision::Deny);
        assert_eq!(access(&custom, path), FilesystemDecision::Deny);
    }
    for path in ["/etc/passwd", "/etc/ssl/private", "/home", "/tmp"] {
        assert_eq!(access(&standard, Path::new(path)), FilesystemDecision::Deny);
    }
}

#[cfg(all(target_os = "linux", feature = "config", feature = "embedded-helpers"))]
#[test]
#[ignore = "run in the native Linux QEMU suite"]
fn linux_session_lifetime() {
    use cageforge::{Config, Sandbox, SystemAccess};
    use std::fs;
    use std::io::{BufRead, BufReader};

    let temporary = tempfile::tempdir().unwrap();
    let project = temporary.path().join("work");
    fs::create_dir(&project).unwrap();
    check_minimal_session(&project);
    let input = temporary.path().join("shared");
    fs::write(&input, "first").unwrap();
    let config = Config::from_toml(include_str!(
        "../../cageforge-config/examples/permission-on-demand.toml"
    ))
    .unwrap();
    let base = Sandbox::from_profile(&config.resolve("tool").unwrap(), &project, None).unwrap();
    let reader = Sandbox::builder()
        .workspace(&project)
        .read(&input)
        .system_access(SystemAccess::Standard)
        .build()
        .unwrap();
    // This test runs alone in the VM. Track only the two sealed executables.
    let snapshots = || {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|path| {
                path.as_os_str()
                    .as_encoded_bytes()
                    .starts_with(b"/memfd:cageforge-executable ")
            })
            .count()
    };
    let before = snapshots();
    let (restricted, sibling) = std::thread::scope(|scope| {
        let first = scope.spawn(|| base.start().unwrap());
        let second = base.start().unwrap();
        (first.join().unwrap(), second)
    });
    assert_eq!(snapshots(), before + 2);
    sibling.shutdown().unwrap();
    assert_eq!(snapshots(), before + 2);
    let allowed = reader.start().unwrap();
    assert_eq!(snapshots(), before + 4);
    let read = || restricted.command("/usr/bin/cat").arg(&input);
    assert!(!read().output().unwrap().status.success());
    let allowed_read = || {
        allowed
            .command("/usr/bin/cat")
            .arg(&input)
            .output()
            .unwrap()
    };
    assert_eq!(allowed_read().stdout, b"first");
    fs::rename(&input, temporary.path().join("old")).unwrap();
    fs::write(&input, "second").unwrap();
    assert_eq!(allowed_read().stdout, b"second");
    assert!(!read().output().unwrap().status.success());
    let check = allowed
        .command("/bin/sh")
        .args([
            "-c",
            "test -d /etc/ssl/certs && test ! -e /etc/passwd && test ! -e /etc/ssl/private",
        ])
        .output()
        .unwrap();
    assert!(check.status.success());

    let result = read_with_launch_grant(read(), &input);
    assert_eq!(result, "second");
    assert!(!read().output().unwrap().status.success());

    // Hold the first namespace open. A second command in this same session must
    // have a separate mount namespace even when the policy is unchanged.
    let mut held = restricted
        .command("/bin/sh")
        .args(["-c", "/usr/bin/readlink /proc/self/ns/mnt && sleep 60"])
        .spawn()
        .unwrap();
    let mut pipe = BufReader::new(held.take_stdout().unwrap());
    let other = restricted
        .command("/usr/bin/readlink")
        .arg("/proc/self/ns/mnt")
        .output()
        .unwrap();
    assert!(other.status.success() && !other.stdout.is_empty());
    let mut id = Vec::new();
    pipe.read_until(b'\n', &mut id).unwrap();
    assert!(id.starts_with(b"mnt:["));
    assert_ne!(id, other.stdout);
    let deferred = read();
    let mut survivor = allowed.command("/bin/sleep").arg("60").spawn().unwrap();
    restricted.shutdown().unwrap();
    restricted.shutdown().unwrap();
    assert!(held.wait().is_err());
    assert!(matches!(deferred.spawn(), Err(RunError::SessionClosed)));
    assert!(survivor.try_wait().unwrap().is_none());
    assert_eq!(allowed_read().stdout, b"second");
    assert_eq!(
        reader
            .one_shot()
            .command("/usr/bin/cat")
            .arg(input)
            .output()
            .unwrap()
            .stdout,
        b"second"
    );
    allowed.shutdown().unwrap();
    assert!(survivor.wait().is_err());
    assert_eq!(snapshots(), before + 2);
    drop(allowed);
    drop(reader);
    assert_eq!(snapshots(), before);
}

#[cfg(all(
    feature = "config",
    any(
        target_os = "windows",
        target_os = "macos",
        all(target_os = "linux", feature = "embedded-helpers")
    )
))]
fn read_with_launch_grant(read: cageforge::Command, input: &Path) -> String {
    use cageforge::{
        FilesystemCapability, FilesystemOperation, GrantAuthority, PermissionScope, PermissionSet,
        PlatformId, PreflightIdentity,
    };
    use std::io::Read;

    let identity = PreflightIdentity::new(
        "host",
        "1",
        "a".repeat(64),
        "b".repeat(64),
        PlatformId::current().unwrap(),
        std::env::consts::ARCH,
    );
    let command = read.plan().unwrap();
    let plan = command.preflight(identity.clone()).unwrap();
    let extra = PermissionSet::new().with_filesystem(
        FilesystemCapability::new(FilesystemOperation::Read, input.to_str().unwrap()).unwrap(),
    );
    let request = plan
        .request_escalation(extra.clone(), "read one input")
        .unwrap();
    let grant = GrantAuthority::new()
        .approve_escalation(request.request(), extra, PermissionScope::Launch, None)
        .unwrap();
    let mut approved = command
        .into_escalated(identity, &request, grant)
        .unwrap()
        .launch()
        .unwrap();
    let mut result = String::new();
    approved
        .take_stdout()
        .unwrap()
        .read_to_string(&mut result)
        .unwrap();
    assert!(approved.wait().unwrap().success());
    result
}

#[cfg(target_os = "macos")]
#[test]
fn macos_runtime_reads_are_separate_from_executable_mapping() {
    use cageforge::{Sandbox, SystemAccess};

    let project = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::builder()
        .workspace(project.path().canonicalize().unwrap())
        .system_access(SystemAccess::Standard)
        .build()
        .unwrap();
    let launch = sandbox.one_shot().command("/bin/sh").plan().unwrap();
    for root in [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/libexec",
        "/usr/lib",
        "/usr/share",
        "/System/Library/Frameworks",
        "/System/Library/PrivateFrameworks",
    ] {
        assert_eq!(
            access(&launch, Path::new(root)),
            FilesystemDecision::Read,
            "{root}"
        );
    }
    assert!(launch.context().executable_roots().is_empty());
    for path in [
        "/private/etc/shells",
        "/private/tmp",
        "/Applications",
        "/Users",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/local/etc",
        "/usr/local/share",
    ] {
        assert_eq!(
            access(&launch, Path::new(path)),
            FilesystemDecision::Deny,
            "{path}"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "config"))]
#[test]
#[ignore = "run in the native macOS job after staging the launchd helper"]
fn macos_session_lifetime() {
    use cageforge::{Config, Sandbox, SystemAccess};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let project = root.join("project");
    let input = root.join("shared");
    fs::create_dir(&project).unwrap();
    check_minimal_session(&project);
    fs::write(&input, "approved").unwrap();
    let config = Config::from_toml(include_str!(
        "../../cageforge-config/examples/permission-on-demand.toml"
    ))
    .unwrap();
    let sandbox = Sandbox::from_profile(&config.resolve("tool").unwrap(), &project, None).unwrap();
    let base = sandbox.start().unwrap();
    let sibling = sandbox.start().unwrap();
    let reader = Sandbox::builder()
        .workspace(&project)
        .system_access(SystemAccess::Standard)
        .read(&input)
        .build()
        .unwrap()
        .start()
        .unwrap();

    let read = || base.command("/bin/cat").arg(&input);
    assert!(!read().output().unwrap().status.success());
    assert_eq!(read_with_launch_grant(read(), &input), "approved");
    assert!(!read().output().unwrap().status.success());
    assert_eq!(
        reader
            .command("/bin/cat")
            .arg(&input)
            .output()
            .unwrap()
            .stdout,
        b"approved"
    );
    let tls_config = "/private/etc/ssl/openssl.cnf";
    if Path::new(tls_config).try_exists().unwrap() {
        let expected = fs::read(tls_config).unwrap();
        let result = reader.command("/bin/cat").arg(tls_config).output().unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, expected);
    }
    let unlisted = "/private/etc/shells";
    assert!(!fs::read(unlisted).unwrap().is_empty());
    assert!(
        !reader
            .command("/bin/cat")
            .arg(unlisted)
            .output()
            .unwrap()
            .status
            .success()
    );

    let mut held = base
        .command("/bin/sh")
        .args(["-c", "/bin/sleep 60 & wait"])
        .spawn()
        .unwrap();
    let mut free = sibling.command("/bin/sleep").arg("60").spawn().unwrap();
    let deferred = read();
    base.shutdown().unwrap();
    base.shutdown().unwrap();
    assert!(held.wait().is_err());
    assert!(matches!(deferred.spawn(), Err(RunError::SessionClosed)));
    assert!(free.try_wait().unwrap().is_none());
    assert!(
        !sandbox
            .one_shot()
            .command("/bin/cat")
            .arg(&input)
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(&input, "new").unwrap();
    assert_eq!(
        reader
            .command("/bin/cat")
            .arg(&input)
            .output()
            .unwrap()
            .stdout,
        b"new"
    );
    sibling.shutdown().unwrap();
    assert!(free.wait().is_err());
    reader.shutdown().unwrap();
}

// Exercise the exported form used by Python and JVM in each native suite.
// A denied project must not prevent startup or become readable as a workaround.
#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn check_minimal_session(project: &Path) {
    use cageforge::{Config, PlatformId, Preset, Sandbox, WindowsBackendMode};
    let source = Preset::Minimal.for_windows(WindowsBackendMode::Auto, true, false);
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve_default_for_platform(PlatformId::current().unwrap())
        .unwrap();
    let sandbox = Sandbox::from_profile(&profile, project, None).unwrap();
    let input = project.join("minimal-private.txt");
    std::fs::write(&input, "private\n").unwrap();
    let session = sandbox.start().unwrap();
    #[cfg(target_os = "windows")]
    let (ready, read) = {
        let system = &cageforge::windows_runtime_roots()[0];
        (
            session
                .command(system.join("cmd.exe"))
                .args(["/d", "/c", "cd"]),
            session.command(system.join("findstr.exe")).arg("private"),
        )
    };
    #[cfg(not(target_os = "windows"))]
    let (ready, read) = (
        session.command("/usr/bin/true"),
        session.command("/usr/bin/wc").arg("-c"),
    );
    assert!(ready.output().unwrap().status.success());
    let output = read.arg(&input).output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    session.shutdown().unwrap();
}

#[cfg(feature = "config")]
#[test]
fn exported_profiles_keep_the_builder_start_directory_and_workspace_access() {
    use cageforge::{Preset, Sandbox};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for preset in Preset::ALL {
        let inline = Sandbox::builder()
            .workspace(root)
            .preset(preset)
            .build()
            .unwrap();
        let exported = Sandbox::from_profile(&preset.resolve().unwrap(), root, None).unwrap();
        let a = inline.command("tool").plan().unwrap();
        let b = exported.command("tool").plan().unwrap();
        assert_eq!(
            a.context().current_directory(),
            b.context().current_directory()
        );
        assert_eq!(access(&a, root), access(&b, root));
        if preset == Preset::Minimal {
            assert_ne!(b.context().current_directory().unwrap(), root);
            assert_eq!(access(&b, &root.join("job.log")), FilesystemDecision::Deny);
            assert_eq!(
                access(&b, b.context().current_directory().unwrap()),
                FilesystemDecision::Read
            );
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn runtime_only_profile_uses_runtime_for_a_command_without_a_directory() {
    use cageforge::{Config, PlatformId, Preset, Sandbox};
    let dir = tempfile::tempdir().unwrap();
    let source = format!(
        "{}\n[profiles.minimal.command]\nprogram = 'tool'\n",
        Preset::Minimal.toml()
    );
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve_default_for_platform(PlatformId::current().unwrap())
        .unwrap();
    let runtime = Sandbox::from_profile(&profile, dir.path(), None).unwrap();
    let plan = runtime.plan(Vec::new()).unwrap();
    let cwd = plan.context().current_directory().unwrap();
    assert_ne!(cwd, dir.path());
    assert_eq!(access(&plan, cwd), FilesystemDecision::Read);
    assert_eq!(access(&plan, dir.path()), FilesystemDecision::Deny);
}

#[cfg(feature = "config")]
#[test]
fn runtime_only_profile_preserves_explicit_command_directories() {
    use cageforge::{Config, PlatformId, Preset, Sandbox};
    let root = tempfile::tempdir().unwrap();
    let source = format!(
        "{}\n[profiles.minimal.command]\nprogram = 'tool'\nworking_directory = '.'\n",
        Preset::Minimal.toml()
    );
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve_default_for_platform(PlatformId::current().unwrap())
        .unwrap();
    let sandbox = Sandbox::from_profile(&profile, root.path(), None).unwrap();
    let plan = sandbox.plan(Vec::new()).unwrap();
    assert_eq!(plan.context().current_directory(), Some(root.path()));
    assert_eq!(plan.command().working_directory(), Some(Path::new(".")));
    assert_eq!(access(&plan, root.path()), FilesystemDecision::Deny);
}

#[cfg(feature = "config")]
#[test]
fn exported_system_paths_are_data_and_preserve_the_selected_preset() {
    use cageforge::{Config, PlatformId, Preset, SystemAccess, WindowsBackendMode};
    let platform = PlatformId::current().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tools [2] # '用'");
    let paths = [path.to_str().unwrap().to_owned()];
    for preset in Preset::ALL {
        let base = preset.resolve().unwrap();
        for mode in [
            None,
            Some(SystemAccess::Standard),
            Some(SystemAccess::Minimal),
            Some(SystemAccess::Custom),
        ] {
            let source = preset
                .configured_toml(WindowsBackendMode::Mxc, false, false, mode, &paths)
                .unwrap();
            let profile = Config::from_toml(&source)
                .unwrap()
                .resolve_default_for_platform(platform)
                .unwrap();
            assert_eq!(
                profile.system_access(),
                mode.unwrap_or(base.system_access())
            );
            assert_eq!(profile.system_paths(), std::slice::from_ref(&path));
            assert_eq!(profile.policy(), base.policy());
            if platform == PlatformId::Windows {
                assert_eq!(profile.windows_backend(), WindowsBackendMode::Mxc);
            }
        }
    }
    for paths in [
        vec!["relative".to_owned()],
        vec![format!("{}/../outside", paths[0])],
        vec![paths[0].clone(); 2],
        vec![format!("{}\0foo", paths[0])],
    ] {
        assert!(
            Preset::Standard
                .configured_toml(WindowsBackendMode::Auto, false, false, None, &paths)
                .is_err()
        );
    }
}

#[cfg(feature = "config")]
#[test]
fn exported_profiles_preserve_engine_network_and_git_boundaries() {
    use cageforge::{
        Config, LocalNetworkAccess, NetworkMode, PlatformId, Preset, SystemAccess,
        WindowsBackendMode,
    };
    for preset in Preset::ALL {
        let online = matches!(preset, Preset::StandardOnline | Preset::WorkspaceOnline);
        let expected_access = if preset == Preset::Minimal {
            SystemAccess::Minimal
        } else {
            SystemAccess::Standard
        };
        for mode in [
            WindowsBackendMode::Auto,
            WindowsBackendMode::Acl,
            WindowsBackendMode::Mxc,
        ] {
            let config = Config::from_toml(&preset.for_windows(mode, true, true)).unwrap();
            for platform in [PlatformId::Windows, PlatformId::Linux, PlatformId::Macos] {
                let resolved = config.resolve_default_for_platform(platform).unwrap();
                assert_eq!(
                    resolved.windows_backend(),
                    if platform == PlatformId::Windows {
                        mode
                    } else {
                        WindowsBackendMode::Auto
                    }
                );
                assert_eq!(resolved.system_access(), expected_access);
                let net = resolved.policy().network();
                if platform == PlatformId::Windows {
                    assert_eq!(net.unix_socket_mode(), cageforge::UnixSocketMode::Enabled);
                }
                assert_eq!(net.mode() == NetworkMode::Enabled, online);
                if online {
                    assert_eq!(net.local_network_access(), LocalNetworkAccess::Allow);
                }
            }
        }
        let project = tempfile::tempdir().unwrap();
        let plan = Cageforge::builder()
            .preset(preset)
            .workspace(project.path())
            .build()
            .unwrap()
            .command("test")
            .plan()
            .unwrap();
        assert_ne!(
            access(&plan, &project.path().join(".git/config")),
            FilesystemDecision::Write
        );
        assert_eq!(plan.system_access(), expected_access);
        assert_eq!(
            plan.policy().network().mode() == NetworkMode::Enabled,
            online
        );
    }
}

#[cfg(all(feature = "config", target_os = "windows"))]
fn check_windows_inherited_glob(root: &Path) {
    use cageforge::{Config, PlatformId, ProfileInputs, RuntimeInputError, WindowsBackendError};
    let source = r#"
default_profile = "child"
[profiles.base]
workspace_roots = { "." = true }
[profiles.base.filesystem]
mode = "restricted"
rules = [
    { target = "runtime", access = "read" },
    { target = "workspace-root", access = "read" },
    { target = "workspace-glob", pattern = "**/*.secret", access = "deny" },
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
        let result = ProfileInputs::resolve(&profile, root, None);
        if engine == "acl" {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(RuntimeInputError::Windows(error))
                if matches!(*error, WindowsBackendError::MxcGlobUnsupported)));
        }
    }
}

#[cfg(all(feature = "config", target_os = "windows"))]
#[test]
#[ignore = "run in Windows Sandbox with MXC"]
fn windows_mxc_session_and_oneshot() {
    use cageforge::{Sandbox, WindowsBackend, WindowsBackendMode, WindowsMxcSupport};
    assert_eq!(
        WindowsBackend::probe_mxc_support().unwrap(),
        WindowsMxcSupport::Available
    );
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    check_windows_inherited_glob(&root);
    check_minimal_session(&root);
    let file = root.join("job.log");
    std::fs::write(&file, "first\n").unwrap();
    let sandbox = Sandbox::builder()
        .workspace(&root)
        .windows_backend(WindowsBackendMode::Mxc)
        .windows_os_pipes()
        .build()
        .unwrap();
    let session = sandbox.start().unwrap();
    let other = sandbox.start().unwrap();
    let finder = cageforge::windows_runtime_roots()[0].join("findstr.exe");
    let read = || session.command(&finder).args(["/n", "first", "job.log"]);
    assert!(read().output().unwrap().status.success());
    // A readable project must not expose a sibling on the same volume.
    let sibling = dir.path().join("sibling.txt");
    std::fs::write(&sibling, "only-outside\n").unwrap();
    let denied = session
        .command(&finder)
        .arg("only-outside")
        .arg(&sibling)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let approved = Sandbox::builder()
        .windows_backend(WindowsBackendMode::Auto)
        .workspace(&root)
        .windows_os_pipes()
        .read(&sibling)
        .build()
        .unwrap()
        .start()
        .unwrap();
    // Unlike findstr, sort reads the file without listing its parent.
    let sorter = finder.with_file_name("sort.exe");
    let external = |scope: &cageforge::Session| scope.command(&sorter).arg(&sibling);
    std::thread::scope(|workers| {
        let permitted = workers.spawn(|| external(&approved).output().unwrap());
        assert!(!external(&session).output().unwrap().status.success());
        let output = permitted.join().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            "only-outside"
        );
    });
    // A replacement at the original path must be checked again. The
    // renamed file must no longer be covered by the original grant.
    let old = dir.path().join("old.txt");
    std::fs::rename(&sibling, &old).unwrap();
    std::fs::write(&sibling, "only-outside replacement\n").unwrap();
    let output = external(&approved).output().unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "only-outside replacement"
    );
    let renamed = approved.command(&sorter).arg(&old).output().unwrap();
    assert!(!renamed.status.success());
    assert!(renamed.stdout.is_empty());
    assert!(!external(&session).output().unwrap().status.success());
    approved.shutdown().unwrap();

    let profile = cageforge::Config::from_toml(
        r#"
        default_profile = "review"
        [profiles.review]
        workspace_roots = { "." = true }
        [profiles.review.approval]
        mode = "on-demand"
        [profiles.review.command]
        program = "cmd.exe"
        stdio.stdin = "pipe"
        [profiles.review.filesystem]
        mode = "restricted"
        rules = [
          { target = "runtime", access = "read" },
          { target = "workspace-root", access = "read" },
        ]
        [profiles.review.network]
        mode = "disabled"
        [profiles.review.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#,
    )
    .unwrap()
    .resolve_for_platform("review", cageforge::PlatformId::Windows)
    .unwrap();
    let limited = Sandbox::from_profile(&profile, &root, None)
        .unwrap()
        .start()
        .unwrap();
    assert!(!external(&limited).output().unwrap().status.success());
    let result = read_with_launch_grant(external(&limited), &sibling);
    assert_eq!(result.trim(), "only-outside replacement");
    assert!(!external(&limited).output().unwrap().status.success());

    // The second cmd.exe waits for stdin. Its output pipe must close on
    // shutdown while the caller still holds the input pipe open.
    use std::io::{BufRead, BufReader};
    use std::time::Duration;
    std::fs::write(
        root.join("wait.cmd"),
        b"@echo ready\r\n@set /p line=\r\n@echo done\r\n",
    )
    .unwrap();
    let mut held = limited
        .command(finder.with_file_name("cmd.exe"))
        .args(["/d", "/c", "cmd.exe", "/d", "/c", "wait.cmd"])
        .spawn()
        .unwrap();
    let input = held.take_stdin().unwrap();
    let stdout = held.take_stdout().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            tx.send(line.unwrap()).unwrap();
        }
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "ready");
    let deferred = external(&limited);
    assert!(
        other
            .command(&finder)
            .args(["/n", "first", "job.log"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(held.try_wait().unwrap().is_none());
    limited.shutdown().unwrap();
    assert!(held.wait().is_err());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    );
    reader.join().unwrap();
    drop(input);
    assert!(matches!(deferred.spawn(), Err(RunError::SessionClosed)));
    assert!(read().output().unwrap().status.success());
    session.shutdown().unwrap();
    std::fs::write(&file, "second\n").unwrap();
    assert!(
        other
            .command(&finder)
            .args(["/n", "second", "job.log"])
            .output()
            .unwrap()
            .status
            .success()
    );
    other.shutdown().unwrap();
    assert!(
        sandbox
            .one_shot()
            .command(finder)
            .args(["/n", "second", "job.log"])
            .output()
            .unwrap()
            .status
            .success()
    );
}
