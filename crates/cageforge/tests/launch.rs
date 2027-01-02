// SPDX-License-Identifier: Apache-2.0

//! Portable checks for policy and command selection before native preparation.

#[path = "launch/approval_contract.rs"]
mod approval_contract;
#[path = "launch/approvals.rs"]
mod approvals;
#[cfg(all(
    feature = "config",
    any(
        target_os = "windows",
        target_os = "macos",
        all(feature = "embedded-helpers", target_os = "linux")
    )
))]
#[path = "launch/cidr.rs"]
mod cidr;
#[path = "launch/dynamic_network.rs"]
mod dynamic_network;
#[cfg(all(
    feature = "config",
    any(
        target_os = "windows",
        target_os = "macos",
        all(feature = "embedded-helpers", target_os = "linux")
    )
))]
#[path = "launch/file_access.rs"]
mod file_access;
#[cfg(target_os = "linux")]
#[path = "launch/linux_gui.rs"]
mod linux_gui;
#[path = "launch/runtime.rs"]
mod runtime;
#[cfg(all(
    feature = "config",
    any(
        target_os = "macos",
        all(feature = "embedded-helpers", target_os = "linux")
    )
))]
#[path = "launch/session_access.rs"]
mod session_access;
#[cfg(all(feature = "config", target_os = "windows"))]
#[path = "launch/windows_access.rs"]
mod windows_access;
#[cfg(all(feature = "config", target_os = "windows"))]
#[path = "launch/windows_mxc.rs"]
mod windows_mxc;
#[cfg(all(feature = "config", target_os = "windows"))]
#[path = "launch/windows_network.rs"]
mod windows_network;

use cageforge::{
    Access, Cageforge, EnvironmentBase, FilesystemDecision, LaunchPlan, NetworkDecision, RunError,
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
        .current_dir(&root)
        .paths([&root, &shared], Access::Read)
        .path(root.join("dist"), Access::ReadWrite)
        .net("example.org", cageforge::DomainAccess::Allow)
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
        runtime.command("tool").path(".", Access::ReadWrite).plan(),
        Err(RunError::LockedProfile)
    ));
    let command = runtime.command("tool").env("APP", "1").plan().unwrap();
    assert_eq!(command.command().environment().overrides().len(), 2);
    assert_eq!(
        runtime
            .command("tool")
            .plan()
            .unwrap()
            .command()
            .environment()
            .overrides()
            .len(),
        1
    );
    let plan = Cageforge::command("curl")
        .arg("https://example.org")
        .net("example.org", cageforge::DomainAccess::Allow)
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
        FilesystemDecision::Deny
    );
}

#[test]
fn explicit_workspace_write_retains_metadata_protection_and_explicit_read_rules() {
    let root = std::env::current_dir().unwrap();
    let writable = Cageforge::command("tool")
        .path(".", Access::ReadWrite)
        .plan()
        .unwrap();
    assert_eq!(access(&writable, &root), FilesystemDecision::Write);
    assert_eq!(
        access(&writable, &root.join(".git/config")),
        FilesystemDecision::Read
    );
    let restricted = Cageforge::command("tool")
        .path(".", Access::ReadWrite)
        .path(".", Access::Read)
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
    assert!(
        Cageforge::command("a")
            .path("../other", Access::Read)
            .plan()
            .is_err()
    );
    assert!(
        Cageforge::command("a")
            .path("", Access::ReadWrite)
            .plan()
            .is_err()
    );
    assert!(
        Cageforge::command("a")
            .net("https://host/path", cageforge::DomainAccess::Allow)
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
fn explicit_grants_only_share_the_selected_paths() {
    use FilesystemDecision::{Deny, Read, Write};
    use cageforge::NetworkMode;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (builder, workspace, dist, target) in [
        (Cageforge::builder(), Deny, Deny, Deny),
        (
            Cageforge::builder().path(root, Access::Read),
            Read,
            Read,
            Read,
        ),
        (
            Cageforge::builder().path(root, Access::ReadWrite),
            Write,
            Write,
            Write,
        ),
        (
            Cageforge::builder()
                .path(root, Access::Read)
                .path(root.join("dist"), Access::ReadWrite),
            Read,
            Write,
            Read,
        ),
    ] {
        let runtime = builder.build().unwrap();
        let plan = runtime.command("tool").plan().unwrap();
        assert_eq!(access(&plan, root), workspace);
        let writable = Cageforge::builder()
            .path(root, Access::ReadWrite)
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
    use cageforge::{PreflightAccessError, StdioMode};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sandbox.toml");
    std::fs::write(
        &path,
        r#"
        [profiles.tool]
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
        runtime
            .command("tool")
            .net("example.org", cageforge::DomainAccess::Allow)
            .plan(),
        Err(RunError::LockedProfile)
    ));
    assert!(matches!(
        runtime.command("tool").spawn(),
        Err(RunError::Approval(PreflightAccessError::GrantRequired))
    ));
    let selected = runtime.command("selected").plan().unwrap().terminal();
    assert_eq!(selected.command().stdio().stdin(), StdioMode::Null);
    let request = selected.request().build().unwrap();
    assert_eq!(
        request.permissions().capabilities().child_processes()[0].program(),
        "selected"
    );
    let authority = cageforge::GrantAuthority::new();
    let grant = authority
        .approve(&request, cageforge::PermissionScope::Launch)
        .unwrap();
    let other = runtime
        .template_command()
        .unwrap()
        .plan()
        .unwrap()
        .request()
        .build()
        .unwrap();
    assert!(matches!(
        other.authorize(grant),
        Err(RunError::ForeignGrant)
    ));
    let approved = request
        .authorize(
            authority
                .approve(&request, cageforge::PermissionScope::Launch)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        approved.context().workspace_roots(),
        &[temp.path().to_owned()]
    );
}

#[test]
fn invalid_directories_and_permission_paths_identify_different_fields() {
    use cageforge::{PermissionMode, Sandbox};

    for (directory, code) in [
        ("", "command_empty_working_directory"),
        ("a\0b", "command_working_directory_contains_nul"),
        ("../private", "command_working_directory_parent_traversal"),
    ] {
        let Err(RunError::Command(error)) = Sandbox::builder().current_dir(directory).build()
        else {
            panic!("expected a working directory error");
        };
        let diagnostic = error.diagnostic_metadata();
        assert_eq!(diagnostic.field, Some("command.working_directory"));
        assert_eq!(diagnostic.code, code);
    }

    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .build()
        .unwrap();
    let result = sandbox
        .one_shot()
        .command("reader")
        .request()
        .path("../private", Access::Read)
        .build();
    let Err(RunError::Inputs(error)) = result else {
        panic!("expected an invalid permission path");
    };
    let report = error.diagnostic_report();
    assert_eq!(report.field.as_deref(), Some("filesystem.paths"));
    assert_eq!(report.code, "path_declaration_parent_traversal");
}

#[test]
fn standard_runtime_and_custom_paths_respect_explicit_rules() {
    use cageforge::{Sandbox, SystemPaths};
    let temp = tempfile::tempdir().unwrap();
    let plan = |selection| {
        Sandbox::builder()
            .current_dir(temp.path().join("project"))
            .system(selection)
            .path(temp.path().join("tools"), Access::Read)
            .build()
            .unwrap()
            .one_shot()
            .command("tool")
            .plan()
            .unwrap()
    };
    let minimal = plan(SystemPaths::Minimal);
    let standard = plan(SystemPaths::Standard);
    let custom = plan(SystemPaths::Custom(Vec::new()));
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
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for path in [
        root.to_owned(),
        root.join("conf"),
        root.parent().unwrap().to_owned(),
    ] {
        let config = cageforge::Config::from_toml(&format!(
            r#"
            [profiles.base.filesystem]
            paths = [{{path = '{}', access = "read-write"}}]
            [profiles.child]
            inherits = ["base"]
            [profiles.child.filesystem]
            system = ['{}']
        "#,
            path.display(),
            root.display()
        ))
        .unwrap();
        let profile = config.resolve("child").unwrap();
        assert!(matches!(
            cageforge::Sandbox::from_profile(&profile, root, None),
            Err(RunError::Inputs(cageforge::RuntimeInputError::SystemWrite))
        ));
    }
}

#[test]
#[cfg(feature = "config")]
fn profile_inherits_system_access_and_can_reset_it() {
    use cageforge::{Config, Sandbox, SystemPaths};
    let config = Config::from_toml(
        r#"
        [profiles.base.filesystem]
        system = "standard"
        [profiles.child]
        inherits = ["base"]
        [profiles.empty]
        inherits = ["base"]
        [profiles.empty.filesystem]
        system = []
    "#,
    )
    .unwrap();
    let child = config.resolve("child").unwrap();
    assert_eq!(child.system(), &SystemPaths::Standard);
    let custom = config.resolve("empty").unwrap();
    assert_eq!(custom.system(), &SystemPaths::Custom(vec![]));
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
    use cageforge::{Sandbox, SystemPaths};
    let temp = tempfile::tempdir().unwrap();
    let tools = temp.path().join("tools");
    let project = temp.path().join("project");
    let plan = Sandbox::builder()
        .current_dir(&project)
        .path(&project, Access::Read)
        .system(SystemPaths::custom([&tools, &tools]))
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
            .system(SystemPaths::custom(["../outside"]))
            .build()
            .is_err()
    );
}

#[test]
#[cfg(feature = "config")]
fn one_command_expansion_rechecks_the_program_and_leaves_the_base_unchanged() {
    use cageforge::{Config, GrantAuthority, PermissionScope, Sandbox};
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let input = temp.path().join("extra");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(&input, "test").unwrap();
    let config = Config::from_toml(
        r#"
        [profiles.tool]
        [profiles.tool.approval]
        mode = "on-demand"
        [profiles.tool.filesystem]
        mode = "restricted"
        paths = [{path=".",access="read"}]
        [profiles.tool.network]
        mode = "disabled"
    "#,
    )
    .unwrap();
    let profile = config.resolve("tool").unwrap();
    let sandbox = Sandbox::from_profile(&profile, &project, None).unwrap();
    let command = sandbox.one_shot().command("reader").plan().unwrap();
    assert_eq!(access(&command, &input), FilesystemDecision::Deny);
    let request = command
        .request()
        .path(&input, Access::Read)
        .reason("read one input")
        .build()
        .unwrap();
    let host = GrantAuthority::new();
    let grant = host.approve(&request, PermissionScope::Launch).unwrap();
    let other = sandbox
        .one_shot()
        .command("different")
        .request()
        .path(&input, Access::Read)
        .build()
        .unwrap();
    assert!(matches!(
        other.authorize(grant),
        Err(RunError::ForeignGrant)
    ));
    let approved = request
        .authorize(host.approve(&request, PermissionScope::Launch).unwrap())
        .unwrap();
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
    use cageforge::{Sandbox, SystemPaths};

    let temporary = tempfile::tempdir().unwrap();
    let plan = |access| {
        Sandbox::builder()
            .current_dir(temporary.path())
            .system(access)
            .build()
            .unwrap()
            .one_shot()
            .command("/bin/sh")
            .plan()
            .unwrap()
    };
    let standard = plan(SystemPaths::Standard);
    let minimal = plan(SystemPaths::Minimal);
    let custom = plan(SystemPaths::Custom(Vec::new()));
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
    use cageforge::{Config, Sandbox, SystemPaths};
    use std::fs;
    use std::io::{BufRead, BufReader};

    session_access::check();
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
        .current_dir(&project)
        .path(&project, Access::Read)
        .path(&input, Access::Read)
        .system(SystemPaths::Standard)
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
    assert_eq!(held.wait().unwrap(), cageforge::ChildCompletion::Terminated);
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
    assert_eq!(
        survivor.wait().unwrap(),
        cageforge::ChildCompletion::Terminated
    );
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
    use std::io::Read;
    let request = read
        .request()
        .path(input, Access::Read)
        .reason("read one input")
        .build()
        .unwrap();
    let grant = cageforge::GrantAuthority::new()
        .approve(&request, cageforge::PermissionScope::Launch)
        .unwrap();
    let mut approved = request.spawn(grant).unwrap();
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
fn macos_standard_runtime_reads_exclude_user_installations() {
    use cageforge::{Sandbox, SystemPaths};

    let project = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::builder()
        .path(project.path().canonicalize().unwrap(), Access::Read)
        .system(SystemPaths::Standard)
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
    use cageforge::{Config, Sandbox, SystemPaths};
    use std::fs;

    session_access::check();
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
        .current_dir(&project)
        .path(&project, Access::Read)
        .system(SystemPaths::Standard)
        .path(&input, Access::Read)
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
    assert_eq!(held.wait().unwrap(), cageforge::ChildCompletion::Terminated);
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
    assert_eq!(free.wait().unwrap(), cageforge::ChildCompletion::Terminated);
    reader.shutdown().unwrap();
}

// Exercise the exported form used by Python and JVM in each native suite.
// A denied project must not prevent startup or become readable as a workaround.
#[cfg(all(
    feature = "config",
    any(
        all(target_os = "linux", feature = "embedded-helpers"),
        target_os = "macos",
        target_os = "windows"
    )
))]
fn check_minimal_session(project: &Path) {
    let source = r#"default_profile = "minimal"
        [profiles.minimal.filesystem]
        system = "minimal"
        [profiles.minimal.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#;
    let document = Cageforge::from_toml(source)
        .unwrap()
        .with_base(project)
        .unwrap();
    #[cfg(feature = "embedded-helpers")]
    let (_storage, manager, document) = {
        let mut storage = tempfile::Builder::new();
        storage.prefix("helpers-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            storage.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let storage = storage.tempdir().unwrap();
        let dir = storage.path().canonicalize().unwrap().join("selected");
        let manager = Cageforge::helpers().directory(dir);
        let set = manager.embedded().unwrap();
        (storage, manager, document.with_helpers(&set))
    };
    let sandbox = document.default_profile().unwrap();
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
    #[cfg(feature = "embedded-helpers")]
    {
        drop(session);
        drop(sandbox);
        manager.remove().unwrap();
        // Neither selection path may fall back to the embedded or global set.
        assert!(matches!(
            document.profile("minimal"),
            Err(RunError::Helpers(_))
        ));
        assert!(matches!(
            document.default_profile(),
            Err(RunError::Helpers(_))
        ));
    }
}

#[test]
fn explicit_path_rules_cannot_grant_a_filesystem_root() {
    let current = std::env::current_dir().unwrap();
    let root = current.ancestors().last().unwrap();
    for mode in [Access::Read, Access::ReadWrite] {
        assert!(matches!(
            Cageforge::builder().path(root, mode).build(),
            Err(RunError::Inputs(
                cageforge::RuntimeInputError::FilesystemRoot
            ))
        ));
    }
    assert!(matches!(
        Cageforge::builder()
            .system(cageforge::SystemPaths::custom([root]))
            .build(),
        Err(RunError::Inputs(
            cageforge::RuntimeInputError::FilesystemRoot
        ))
    ));
}

#[test]
fn collections_are_literal_paths_and_deny_wins_in_both_orders() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    let secret = base.join("private");
    let literal = base.join("one;two");
    let text = literal.to_str().unwrap().to_owned();
    let names = [text.as_str()];
    for mode in [Access::ReadWrite, Access::Read] {
        let plan = Cageforge::builder()
            .path(&secret, Access::Deny)
            .path(base, mode)
            .path(secret.join("nested"), Access::ReadWrite)
            .path(base.join("hidden"), Access::Deny)
            .paths(&names[..], Access::Read)
            .path(text.clone(), Access::Read)
            .path(&text, Access::Read)
            .paths(vec![literal.clone()], Access::Read)
            .build()
            .unwrap()
            .command("tool")
            .plan()
            .unwrap();
        assert_eq!(
            access(&plan, &secret.join("nested/file")),
            FilesystemDecision::Deny
        );
        assert_eq!(
            access(&plan, &base.join("hidden/nested/file")),
            FilesystemDecision::Deny
        );
        assert_eq!(access(&plan, &literal), FilesystemDecision::Read);
        assert_eq!(access(&plan, &base.join("one")), mode.into());
    }
}

#[cfg(feature = "config")]
#[test]
fn config_has_no_implicit_launch_directory_or_argument_grants() {
    use cageforge::{Config, Sandbox};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().ancestors().last().unwrap();
    for start in [dir.path(), root] {
        let profile = Config::from_toml(
            r#"
            [profiles.test.filesystem]
            paths = [{ path = "project", access = "read" }]
        "#,
        )
        .unwrap()
        .resolve("test")
        .unwrap();
        let file = start.join("private");
        let plan = Sandbox::from_profile(&profile, start, None)
            .unwrap()
            .command("tool")
            .arg(&file)
            .plan()
            .unwrap();
        assert_eq!(access(&plan, &file), FilesystemDecision::Deny);
        assert_eq!(
            access(&plan, &start.join("project/input")),
            FilesystemDecision::Read
        );
    }
    let profile = Config::from_toml(
        r#"
        [profiles.test.filesystem]
        paths = [{path="project",access="read"},{path=".",access="read-write"}]
    "#,
    )
    .unwrap()
    .resolve("test")
    .unwrap();
    assert!(matches!(
        Sandbox::from_profile(&profile, root, None),
        Err(RunError::Inputs(
            cageforge::RuntimeInputError::FilesystemRoot
        ))
    ));
}

#[cfg(feature = "config")]
#[test]
fn runtime_only_profile_uses_runtime_for_a_command_without_a_directory() {
    use cageforge::{Config, PlatformId, Sandbox};
    let dir = tempfile::tempdir().unwrap();
    let source = format!(
        "{}\n[profiles.minimal.command]\nprogram = 'tool'\n",
        "default_profile = 'minimal'\n[profiles.minimal.filesystem]\nsystem = 'minimal'"
    );
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve_default_for_platform(PlatformId::current().unwrap())
        .unwrap();
    let runtime = Sandbox::from_profile(&profile, dir.path(), None).unwrap();
    let plan = runtime.template_command().unwrap().plan().unwrap();
    let cwd = plan.context().current_directory().unwrap();
    assert_ne!(cwd, dir.path());
    assert_eq!(access(&plan, cwd), FilesystemDecision::Read);
    assert_eq!(access(&plan, dir.path()), FilesystemDecision::Deny);
}

#[cfg(feature = "config")]
#[test]
fn runtime_only_profile_preserves_explicit_command_directories() {
    use cageforge::{Config, PlatformId, Sandbox};
    let root = tempfile::tempdir().unwrap();
    let source = format!(
        "{}\n[profiles.minimal.command]\nprogram = 'tool'\nworking_directory = '.'\n",
        "default_profile = 'minimal'\n[profiles.minimal.filesystem]\nsystem = 'minimal'"
    );
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve_default_for_platform(PlatformId::current().unwrap())
        .unwrap();
    let sandbox = Sandbox::from_profile(&profile, root.path(), None).unwrap();
    let plan = sandbox.template_command().unwrap().plan().unwrap();
    assert_eq!(plan.context().current_directory(), Some(root.path()));
    assert_eq!(plan.command().working_directory(), Some(root.path()));
    assert_eq!(access(&plan, root.path()), FilesystemDecision::Deny);
}

#[cfg(feature = "config")]
#[test]
fn custom_system_paths_preserve_native_names_and_windows_overlays() {
    use cageforge::{Config, PlatformId, SystemPaths, WindowsBackendMode};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("tools [2] # '用'");
    for (engine, expected) in [
        ("auto", WindowsBackendMode::Auto),
        ("mxc", WindowsBackendMode::Mxc),
        ("acl", WindowsBackendMode::Acl),
    ] {
        let source = format!(
            r#"
            [profiles.tool.filesystem]
            system = [{}]
            [profiles.tool.platforms.windows]
            backend = "{engine}"
        "#,
            toml::Value::String(path.to_string_lossy().into_owned())
        );
        let profile = Config::from_toml(&source)
            .unwrap()
            .resolve_for_platform("tool", PlatformId::Windows)
            .unwrap();
        assert_eq!(profile.system(), &SystemPaths::custom([&path]));
        assert_eq!(profile.windows_backend(), expected);
        assert_eq!(
            profile.policy().network().mode(),
            cageforge::NetworkMode::Disabled
        );
    }
}

#[cfg(feature = "config")]
#[test]
fn catalog_exports_resolve_to_the_same_profile_as_saved_files() {
    use cageforge::FilesystemDecision::{Deny, Read, Write};
    use cageforge::{CONFIG_TEMPLATES, Config, PathResolutionContext, PlatformId, SystemPaths};

    let dir = tempfile::tempdir().unwrap();
    let paths = PathResolutionContext::new()
        .with_workspace_root(dir.path())
        .unwrap();
    for &(name, source) in CONFIG_TEMPLATES {
        let path = dir.path().join(format!("{name}.toml"));
        std::fs::write(&path, source).unwrap();
        let file = Config::from_file(&path).unwrap();
        let config = Config::from_toml(source).unwrap();
        assert_eq!(config.default_profile_name(), Some(name));
        for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
            let profile = config.resolve_default_for_platform(platform).unwrap();
            assert_eq!(file.resolve_for_platform(name, platform).unwrap(), profile);
            assert_eq!(profile.system(), &SystemPaths::Standard);
            let net = matches!(name, "network" | "network-cidr" | "gateway");
            let mode = if net {
                cageforge::NetworkMode::Enabled
            } else {
                cageforge::NetworkMode::Disabled
            };
            assert_eq!(profile.policy().network().mode(), mode, "{name}");
            let files = profile.policy().filesystem();
            let decisions = ["src/input", "out/result"].map(|path| {
                files
                    .access_for_path(&dir.path().join(path), &paths)
                    .unwrap()
            });
            let expected = match name {
                "read-only" | "preflight" => [Read, Read],
                "read-write" => [Read, Write],
                "network" | "network-cidr" | "gateway" => [Deny, Deny],
                "on-demand" | "ceiling" => [Read, Deny],
                _ => panic!("missing coverage for {name}"),
            };
            assert_eq!(decisions, expected, "{name}");
        }
    }
}

#[test]
fn private_temp_is_symbolic_until_admission_and_shared_temp_is_opt_in() {
    use cageforge::{FilesystemTarget, PathSelector, Temp};
    let root = tempfile::tempdir().unwrap();
    let temp = root.path().join("shared");
    let plan = Cageforge::command("tool").arg(&temp).plan().unwrap();
    assert_eq!(plan.temp(), Temp::Disabled);
    assert_eq!(access(&plan, &temp), FilesystemDecision::Deny);
    let private = Cageforge::command("tool")
        .temp(Temp::Private)
        .plan()
        .unwrap();
    assert_eq!(private.context().temp(), Temp::Private);
    assert!(private.context().tmpdir().is_none());
    assert_eq!(access(&private, &temp), FilesystemDecision::Deny);
    assert!(
        private
            .policy()
            .filesystem()
            .entries()
            .iter()
            .any(
                |r| r.target() == &FilesystemTarget::Scope(PathSelector::tmpdir())
                    && r.access() == Access::ReadWrite
            )
    );
    let shared = Cageforge::command("tool")
        .path(&temp, Access::ReadWrite)
        .plan()
        .unwrap();
    assert_eq!(
        access(&shared, &temp.join("task")),
        FilesystemDecision::Write
    );
    assert_eq!(access(&shared, root.path()), FilesystemDecision::Deny);
}
