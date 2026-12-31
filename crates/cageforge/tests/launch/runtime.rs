// SPDX-License-Identifier: Apache-2.0

//! Public command and permission contracts that do not require native launch.

use cageforge::{
    Access, CompositionRequest, DomainAccess, EnvironmentSpec, FilesystemDecision,
    FilesystemOperation, FilesystemPolicy, FilesystemRule, GrantAuthority, NetworkDecision,
    NetworkPolicy, NetworkRoute, PathResolutionContext, PathSelector, PermissionMode,
    PermissionScope, PermissionSet, PolicyCeiling, RunError, Sandbox, SandboxPolicy, StdioMode,
    TimeoutPolicy,
};
use std::{fs, time::Duration};

#[test]
fn terminal_inherits_implicit_input_but_keeps_explicit_null() {
    let sandbox = Sandbox::builder().build().unwrap();
    let inherited = sandbox.command("tool").plan().unwrap().terminal();
    assert_eq!(inherited.command().stdio().stdin(), StdioMode::Inherit);
    let closed = sandbox
        .one_shot()
        .command("tool")
        .stdin(StdioMode::Null)
        .plan()
        .unwrap()
        .terminal();
    let streams = closed.command().stdio();
    assert_eq!(streams.stdin(), StdioMode::Null);
    assert_eq!(streams.stdout(), StdioMode::Inherit);
    assert_eq!(streams.stderr(), StdioMode::Inherit);
    let explicit = sandbox
        .command("tool")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Null)
        .stderr(StdioMode::Pipe)
        .plan()
        .unwrap()
        .terminal();
    assert_eq!(
        explicit.command().stdio(),
        cageforge::StdioSpec::new(StdioMode::Pipe, StdioMode::Null, StdioMode::Pipe)
    );
}

#[cfg(feature = "config")]
#[test]
fn inherited_ceilings_resolve_globs_against_the_policy_base() {
    use cageforge::{Config, PlatformId, WindowsBackendMode};

    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("app/nested");
    fs::create_dir_all(&directory).unwrap();
    let config = Config::from_toml(include_str!("windows_glob.toml")).unwrap();
    for (name, protected) in [("exact", false), ("restricted", true)] {
        let profile = config
            .resolve_for_platform(name, PlatformId::Windows)
            .unwrap()
            .with_windows_backend(WindowsBackendMode::Acl);
        let sandbox = Sandbox::from_profile(&profile, root.path(), None).unwrap();
        let plan = sandbox.template_command().unwrap().plan().unwrap();
        let effective = plan.effective_policy().unwrap();
        let context = effective.path_context(plan.context()).unwrap();
        let fs = effective.filesystem();
        assert_eq!(fs.requirements().globs(), protected);
        for file in ["open.txt", "hidden.key"] {
            let expected = if protected && file == "hidden.key" {
                FilesystemDecision::Deny
            } else {
                FilesystemDecision::Read
            };
            assert_eq!(
                fs.access_for_path(&directory.join(file), &context).unwrap(),
                expected,
                "{name}/{file}"
            );
        }
    }
}

#[cfg(feature = "config")]
#[test]
fn template_command_selects_the_profile_and_overrides_only_this_invocation() {
    let root = tempfile::tempdir().unwrap();
    let profile = cageforge::Config::from_toml(
        r#"
[profiles.tool.command]
program = "runner"
args = ["first", "", "two words"]
working_directory = "."
stdio.stdin = "null"
timeout = { mode = "limit", milliseconds = 1 }
"#,
    )
    .unwrap()
    .resolve("tool")
    .unwrap();
    let sandbox = Sandbox::from_profile(&profile, root.path(), None).unwrap();
    let original = sandbox
        .template_command()
        .unwrap()
        .plan()
        .unwrap()
        .terminal();
    assert_eq!(original.command().stdio().stdin(), StdioMode::Null);
    assert_eq!(
        original.command().timeout_policy(),
        TimeoutPolicy::Limit(Duration::from_millis(1))
    );
    let changed = sandbox
        .one_shot()
        .template_command()
        .unwrap()
        .arg("tail")
        .stdin(StdioMode::Inherit)
        .timeout_policy(TimeoutPolicy::Disabled)
        .plan()
        .unwrap()
        .terminal();
    let command = changed.command();
    assert_eq!(command.command().program(), "runner");
    assert_eq!(command.command().args(), ["first", "", "two words", "tail"]);
    assert_eq!(command.working_directory(), Some(root.path()));
    assert_eq!(command.stdio().stdin(), StdioMode::Inherit);
    assert_eq!(command.timeout_policy(), TimeoutPolicy::Disabled);
    let again = sandbox
        .one_shot()
        .template_command()
        .unwrap()
        .plan()
        .unwrap()
        .terminal();
    assert_eq!(again.command(), original.command());
}

#[cfg(feature = "config")]
#[test]
fn commands_with_profile_defaults_keep_the_base_and_canonical_grant_identity() {
    use cageforge::EnvironmentOverride;
    use std::ffi::OsStr;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("profile.toml");
    let work = root.path().join("work");
    fs::create_dir(&work).unwrap();
    let source = "[profiles.tool]\napproval.mode = 'preflight'\n[profiles.tool.command]\nworking_directory = 'work'\nenvironment.set.KEY = 'one'\n";
    let build = |input: &str| {
        fs::write(&path, input).unwrap();
        let profile = cageforge::Config::from_file(&path)
            .unwrap()
            .resolve("tool")
            .unwrap();
        Sandbox::from_profile(&profile, root.path(), None).unwrap()
    };
    let first = build(source);
    assert!(first.template_command().is_err());
    let grant = |sandbox: &Sandbox| {
        sandbox
            .command("tool")
            .request()
            .build()
            .unwrap()
            .permissions()
            .grant_id()
    };
    for eol in ["\r\n", "\r"] {
        assert_eq!(grant(&first), grant(&build(&source.replace('\n', eol))));
    }
    assert_ne!(grant(&first), grant(&build(&source.replace("one", "two"))));
    let custom = first
        .command("tool")
        .current_dir(root.path())
        .env("KEY", "two")
        .plan()
        .unwrap();
    let defaults = first.one_shot().command("tool").plan().unwrap();
    for (plan, dir, value) in [
        (&custom, root.path(), "two"),
        (&defaults, work.as_path(), "one"),
    ] {
        assert_eq!(plan.command().working_directory(), Some(dir));
        assert_eq!(
            plan.command()
                .environment()
                .overrides()
                .get(OsStr::new("KEY")),
            Some(&EnvironmentOverride::Set(value.into()))
        );
    }
}

#[test]
fn invocation_options_do_not_move_the_permissions_base_or_change_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let inside = dir.path().join("project");
    let sandbox = Sandbox::builder()
        .path(&inside, Access::Read)
        .env("BEFORE", "value")
        .build()
        .unwrap();
    let outside = dir.path().join("private");
    let plan = sandbox
        .one_shot()
        .command("tool")
        .args(["", "a b", "λ"])
        .current_dir(&outside)
        .env_remove("BEFORE")
        .env("AFTER", "secret-value")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Null)
        .stderr(StdioMode::Inherit)
        .timeout(Duration::from_millis(173))
        .plan()
        .unwrap();
    let command = plan.command();
    assert_eq!(command.working_directory(), Some(outside.as_path()));
    assert_eq!(command.command().args(), ["", "a b", "λ"]);
    assert_eq!(command.stdio().stdin(), StdioMode::Pipe);
    assert_eq!(command.stdio().stdout(), StdioMode::Null);
    assert_eq!(command.stdio().stderr(), StdioMode::Inherit);
    assert_eq!(
        command.timeout_policy(),
        TimeoutPolicy::Limit(Duration::from_millis(173))
    );
    assert_eq!(super::access(&plan, &outside), FilesystemDecision::Deny);
    assert!(!plan.explain().unwrap().contains("secret-value"));
    let next = sandbox.command("tool").plan().unwrap();
    assert_eq!(
        next.context().workspace_roots(),
        plan.context().workspace_roots()
    );
    assert_eq!(next.command().environment().overrides().len(), 1);
    assert_ne!(
        next.command().working_directory(),
        command.working_directory()
    );
    assert_ne!(next.command().timeout_policy(), command.timeout_policy());
    for invalid in [Duration::ZERO, Duration::from_nanos(1), Duration::MAX] {
        assert!(matches!(
            sandbox.command("tool").timeout(invalid).plan(),
            Err(RunError::InvalidTimeout)
        ));
    }
    assert!(matches!(
        sandbox.command("tool").stdout(StdioMode::Null).output(),
        Err(RunError::IncompatibleStreams)
    ));
    assert!(matches!(
        sandbox.command("tool").stderr(StdioMode::Pipe).status(),
        Err(RunError::IncompatibleStreams)
    ));
}

#[test]
fn nested_file_and_network_limits_intersect_independently() {
    use cageforge::{DomainMode, compose};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let nested = root.join("nested");
    let paths = [root.join("neighbor"), nested.join("file")];
    let modes = [
        None,
        Some(Access::Deny),
        Some(Access::Read),
        Some(Access::ReadWrite),
    ];
    let networks = [
        (NetworkPolicy::disabled(), [false, false]),
        (NetworkPolicy::unrestricted(), [true, true]),
        (
            NetworkPolicy::enabled()
                .with_domain_mode(DomainMode::Restricted)
                .with_domain("*.example.org:443", DomainAccess::Allow)
                .unwrap()
                .with_domain("private.example.org", DomainAccess::Deny)
                .unwrap(),
            [true, false],
        ),
    ];
    let mut layers = Vec::new();
    for outer in modes {
        for inner in modes {
            let rules = [(root, outer), (nested.as_path(), inner)]
                .into_iter()
                .filter_map(|(path, mode)| {
                    mode.map(|access| {
                        FilesystemRule::new(PathSelector::absolute(path).unwrap(), access)
                    })
                });
            let parent = outer.unwrap_or(Access::Deny);
            let child = if outer == Some(Access::Deny) {
                Access::Deny
            } else {
                inner.unwrap_or(parent)
            };
            for (network, domains) in &networks {
                let policy = SandboxPolicy::new(
                    FilesystemPolicy::restricted(rules.clone()),
                    network.clone(),
                );
                layers.push((policy, [parent, child], *domains));
            }
        }
    }
    let env = EnvironmentSpec::inherit_core();
    let context = PathResolutionContext::new();
    for (owner, limits, hosts) in &layers {
        let ceiling = PolicyCeiling::new(owner.clone(), env.clone());
        for (request, rights, destinations) in &layers {
            let effective = compose(CompositionRequest::new(request, &env, &ceiling)).unwrap();
            let paths_context = effective.path_context(&context).unwrap();
            for (index, path) in paths.iter().enumerate() {
                let access = effective
                    .filesystem()
                    .access_for_path(path, &paths_context)
                    .unwrap();
                assert_eq!(
                    access.as_access_mode(),
                    Some(rights[index].most_restrictive(limits[index])),
                    "{path:?} request={rights:?}, owner={limits:?}"
                );
            }
            for (index, host) in ["api.example.org:443", "private.example.org:443"]
                .iter()
                .enumerate()
            {
                let expected = if hosts[index] && destinations[index] {
                    NetworkDecision::Allow
                } else {
                    NetworkDecision::Deny
                };
                assert_eq!(
                    effective.network().decision_for_domain(host).unwrap(),
                    expected,
                    "{host} request={destinations:?}, owner={hosts:?}"
                );
            }
        }
    }
}

#[test]
fn only_effective_port_intersections_can_be_revoked_by_host() {
    use cageforge::PermissionChange;

    let owner = PolicyCeiling::builder()
        .net("*.example.org:440-445", DomainAccess::Allow)
        .net("*.example.org:440-443", DomainAccess::Deny)
        .net("[::1]:65535", DomainAccess::Allow)
        .build()
        .unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .ceiling(&owner)
        .net("overlap.example.org:442-444", DomainAccess::Allow)
        .net("masked.example.org:440-443", DomainAccess::Allow)
        .net("disjoint.example.org:446-450", DomainAccess::Allow)
        .net("[::1]:65534-65535", DomainAccess::Allow)
        .build()
        .unwrap();
    let deny = |host: &str| {
        sandbox
            .command("client")
            .request()
            .net(host, DomainAccess::Deny)
            .build()
    };
    for (name, endpoint) in [
        ("overlap.example.org", "overlap.example.org:444"),
        ("::1", "[::1]:65535"),
    ] {
        let request = deny(name).unwrap();
        assert!(matches!(
            request.changes(),
            [PermissionChange::Domain {
                before: DomainAccess::Allow,
                after: DomainAccess::Deny,
                ..
            }]
        ));
        assert!(request.additional().network().is_empty());
        assert_eq!(request.revoked().network()[0].endpoint(), endpoint);
        assert_eq!(
            request
                .proposed_policy()
                .network()
                .decision_for_domain(endpoint)
                .unwrap(),
            NetworkDecision::Deny
        );
    }
    for name in [
        "masked.example.org",
        "disjoint.example.org",
        "overlap.example.org:443",
        "[::1]:65534",
    ] {
        assert!(
            matches!(deny(name), Err(RunError::AccessConflict)),
            "{name}"
        );
    }
}

#[test]
fn adding_read_access_to_a_parent_keeps_the_writable_child() {
    let root = tempfile::tempdir().unwrap();
    let child = root.path().join("build");
    fs::create_dir(&child).unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .path(&child, Access::ReadWrite)
        .build()
        .unwrap();
    let plan = sandbox.command("tool").plan().unwrap();
    let request = sandbox
        .command("tool")
        .request()
        .path(root.path(), Access::Read)
        .build()
        .unwrap();
    assert!(request.revoked().filesystem().is_empty());
    assert_eq!(
        request
            .proposed_policy()
            .filesystem()
            .access_for_path(&child, plan.context())
            .unwrap(),
        FilesystemDecision::Write
    );
}

#[test]
fn mixed_change_preserves_restrictions_when_the_host_removes_an_addition() {
    let dir = tempfile::tempdir().unwrap();
    let [project, extra] = ["app", "reports"].map(|p| dir.path().join(p));
    for folder in [&project, &extra] {
        fs::create_dir(folder).unwrap();
    }
    let forbidden = project.join("private");
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .path(&project, Access::ReadWrite)
        .path(&forbidden, Access::Deny)
        .net("example.org", DomainAccess::Allow)
        .net("other.test", DomainAccess::Allow)
        .build()
        .unwrap();
    let request = sandbox
        .command("reader")
        .request()
        .path(&extra, Access::Read)
        .path(&project, Access::Read)
        .net("example.org:443", DomainAccess::Deny)
        .build()
        .unwrap();
    assert_eq!(request.additional().filesystem().len(), 1);
    assert_eq!(
        request.revoked().filesystem()[0].operation(),
        FilesystemOperation::Write
    );
    assert_eq!(request.revoked().network()[0].endpoint(), "example.org:443");
    let narrowed = request.narrow(PermissionSet::new()).unwrap();
    assert!(narrowed.additional().filesystem().is_empty());
    assert_eq!(request.revoked(), narrowed.revoked());
    let net = narrowed.proposed_policy().network();
    for (host, decision) in [
        ("example.org:443", NetworkDecision::Deny),
        ("example.org:80", NetworkDecision::Allow),
        ("other.test:443", NetworkDecision::Allow),
        ("private.test:443", NetworkDecision::Deny),
    ] {
        assert_eq!(net.decision_for_domain(host).unwrap(), decision);
    }
    let plan = sandbox.command("reader").plan().unwrap();
    for (path, decision) in [
        (&project, FilesystemDecision::Read),
        (&extra, FilesystemDecision::Deny),
        (&forbidden, FilesystemDecision::Deny),
    ] {
        assert_eq!(
            narrowed
                .proposed_policy()
                .filesystem()
                .access_for_path(path, plan.context())
                .unwrap(),
            decision
        );
    }
    assert_eq!(super::access(&plan, &project), FilesystemDecision::Write);
    let grant = GrantAuthority::new()
        .approve(&narrowed, PermissionScope::Launch)
        .unwrap();
    fs::rename(&project, dir.path().join("old")).unwrap();
    fs::create_dir(&project).unwrap();
    assert!(matches!(
        narrowed.authorize(grant),
        Err(RunError::TargetChanged)
    ));
}

#[test]
fn owner_limits_bind_every_proposal_and_preserve_default_denial() {
    let dir = tempfile::tempdir().unwrap();
    let [app, extra, private] = ["app", "reports", "private"].map(|p| dir.path().join(p));
    for folder in [&app, &extra, &private] {
        fs::create_dir(folder).unwrap();
    }
    let user = PolicyCeiling::builder()
        .path(&app, Access::ReadWrite)
        .path(&extra, Access::Read)
        .net("example.org:443", DomainAccess::Allow)
        .build()
        .unwrap();
    let owner = PolicyCeiling::builder()
        .path(&app, Access::Read)
        .path(&extra, Access::Read)
        .build()
        .unwrap();
    for (first, second) in [(&owner, &user), (&user, &owner)] {
        let sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .path(&app, Access::Read)
            .ceiling(first)
            .ceiling(second)
            .build()
            .unwrap();
        let plan = sandbox.command("tool").plan().unwrap();
        assert_eq!(plan.ceiling_sources().count(), 2);
        assert_eq!(plan.network_route(), NetworkRoute::Offline);
        let propose = || sandbox.command("tool").request().path(&extra, Access::Read);
        for invalid in [
            propose().path(&app, Access::ReadWrite),
            propose().path(&private, Access::Read),
            propose().net("example.org:80", DomainAccess::Allow),
        ] {
            assert!(matches!(
                invalid.build(),
                Err(RunError::CeilingExceeded { .. })
            ));
        }
        let ok = propose()
            .net("example.org:443", DomainAccess::Allow)
            .build()
            .unwrap();
        assert_eq!(ok.current_route(), NetworkRoute::Offline);
        assert_eq!(ok.proposed_route(), NetworkRoute::Proxy);
        assert!(
            ok.current_permissions()
                .unwrap()
                .filesystem()
                .iter()
                .all(|cap| cap.path() != extra.to_str().unwrap()
                    || cap.operation() == FilesystemOperation::Deny)
        );
        assert_eq!(ok.additional().filesystem().len(), 1);
        assert_eq!(ok.proposed_permissions().unwrap().network().len(), 1);
        assert_eq!(sandbox.network_route(), NetworkRoute::Offline);
    }
}

#[test]
fn route_preview_accounts_for_owner_socket_limits_on_macos() {
    use cageforge::UnixSocketMode;

    let cwd = std::env::current_dir().unwrap();
    let socket = cwd.join("service.sock");
    let context = PathResolutionContext::new()
        .with_current_directory(cwd)
        .unwrap();
    let requested = SandboxPolicy::full_access();
    let environment = EnvironmentSpec::empty();
    let route = |network| {
        let owner = PolicyCeiling::from_limits(None, Some(network), None, None, None).unwrap();
        let input = CompositionRequest::new(&requested, &environment, &owner);
        let sandbox = Sandbox::builder()
            .composition(input, &context)
            .build()
            .unwrap();
        sandbox.command("client").plan().unwrap().network_route()
    };
    assert_eq!(route(NetworkPolicy::disabled()), NetworkRoute::Offline);
    assert_eq!(route(NetworkPolicy::unrestricted()), NetworkRoute::Direct);
    let expected = if cfg!(target_os = "macos") {
        NetworkRoute::Proxy
    } else {
        NetworkRoute::Direct
    };
    for limit in [
        NetworkPolicy::unrestricted().with_unix_socket_mode(UnixSocketMode::Disabled),
        NetworkPolicy::unrestricted()
            .with_unix_socket_mode(UnixSocketMode::Restricted)
            .with_unix_socket(&socket, DomainAccess::Allow)
            .unwrap(),
        NetworkPolicy::unrestricted()
            .with_unix_socket(&socket, DomainAccess::Deny)
            .unwrap(),
    ] {
        assert_eq!(route(limit.clone()), expected);
        let budget = cageforge::NetworkLimits {
            bytes: std::num::NonZeroU64::new(1),
            connections: None,
        };
        let owner = PolicyCeiling::from_limits(
            None,
            Some(limit.with_network_limits(budget)),
            None,
            None,
            None,
        )
        .unwrap();
        let input = CompositionRequest::new(&requested, &environment, &owner);
        let result = Sandbox::builder().composition(input, &context).build();
        if expected == NetworkRoute::Proxy {
            assert_eq!(result.unwrap().network_limits(), budget);
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn every_plan_checks_the_final_environment_against_the_owner() {
    let owner = PolicyCeiling::new(
        SandboxPolicy::full_access(),
        EnvironmentSpec::inherit_all().without_var("BLOCK").unwrap(),
    );
    let sandbox = Sandbox::builder()
        .env("BLOCK", "private")
        .ceiling(&owner)
        .build()
        .unwrap();
    let allowed = cageforge::CommandRequest::from_argv(["tool"]).unwrap();
    let blocked = allowed.clone().with_environment(
        EnvironmentSpec::empty()
            .with_var("BLOCK", "private")
            .unwrap(),
    );
    let denied = |plan: Result<cageforge::LaunchPlan, RunError>| {
        let Err(RunError::Inputs(error)) = plan else {
            panic!("an explicit assignment must be rejected");
        };
        assert_eq!(
            error.diagnostic_report().code,
            "composition_environment_override_denied"
        );
    };
    denied(sandbox.command("tool").plan());
    denied(sandbox.one_shot().plan(&blocked));
    sandbox.command("tool").env_remove("BLOCK").plan().unwrap();
    sandbox.plan(&allowed).unwrap();

    #[cfg(feature = "config")]
    {
        let dir = tempfile::tempdir().unwrap();
        let profile = cageforge::Config::from_toml(
            r#"
[profiles.app.command]
program = "tool"
environment.set = { BLOCK = "private" }
"#,
        )
        .unwrap()
        .resolve("app")
        .unwrap();
        let profile =
            Sandbox::from_profile_with_ceiling(&profile, dir.path(), None, Some(&owner)).unwrap();
        denied(profile.template_command().unwrap().plan());
        denied(profile.command("another").plan());
        profile
            .template_command()
            .unwrap()
            .env_remove("BLOCK")
            .plan()
            .unwrap();
        profile.plan(&allowed).unwrap();
    }
}

#[test]
fn prepared_composition_preserves_owner_context_and_command_environment() {
    let dir = tempfile::tempdir().unwrap();
    let context = PathResolutionContext::new()
        .with_current_directory(dir.path())
        .unwrap()
        .with_workspace_root(dir.path())
        .unwrap();
    let initial = SandboxPolicy::new(
        FilesystemPolicy::restricted([FilesystemRule::new(
            PathSelector::workspace(".").unwrap(),
            Access::Read,
        )]),
        NetworkPolicy::disabled(),
    );
    let environment = EnvironmentSpec::empty().with_var("APP", "only").unwrap();
    let maximum = PolicyCeiling::new(
        SandboxPolicy::full_access(),
        EnvironmentSpec::inherit_all().without_var("BLOCK").unwrap(),
    );
    let input = || {
        CompositionRequest::new(&initial, &environment, &maximum)
            .with_workspace_roots([dir.path()])
            .unwrap()
    };
    let builder = || {
        Sandbox::builder()
            .composition(input(), &context)
            .approval(PermissionMode::OnDemand)
    };
    assert!(matches!(
        builder().path(dir.path(), Access::ReadWrite).build(),
        Err(RunError::LockedProfile)
    ));
    let other = tempfile::tempdir().unwrap();
    let foreign = PathResolutionContext::new()
        .with_workspace_root(other.path())
        .unwrap();
    assert!(
        Sandbox::builder()
            .composition(input(), &foreign)
            .build()
            .is_err()
    );
    let sandbox = builder().build().unwrap();
    assert!(
        sandbox
            .command("tool")
            .env("BLOCK", "secret")
            .plan()
            .is_err()
    );
    let request = sandbox
        .command("tool")
        .env("EXTRA", "visible")
        .request()
        .path(other.path(), Access::Read)
        .build()
        .unwrap();
    let host = GrantAuthority::new();
    let launch = request
        .authorize(host.approve(&request, PermissionScope::Launch).unwrap())
        .unwrap();
    assert_eq!(
        launch.context().workspace_roots(),
        &[dir.path().to_path_buf()]
    );
    let expected = environment.with_var("EXTRA", "visible").unwrap();
    assert!(
        launch
            .request()
            .sandbox()
            .environment()
            .requested_matches(&expected)
    );
}

#[cfg(feature = "config")]
#[test]
fn relative_profiles_require_a_stable_source_base() {
    use cageforge::Cageforge;
    let source = include_str!("../../../cageforge-config/examples/permission-ceiling.toml");
    let file = Cageforge::from_toml(source).unwrap();
    assert!(matches!(file.default_profile(), Err(RunError::MissingBase)));
    let tmp = tempfile::tempdir().unwrap();
    let invalid = |path: &std::path::Path| {
        assert!(
            Cageforge::from_toml(source)
                .unwrap()
                .with_base(path)
                .is_err(),
            "{path:?}"
        );
    };
    invalid("".as_ref());
    invalid("app".as_ref());
    invalid(&tmp.path().join("app\0name"));
    invalid(&tmp.path().join("../outside"));
    #[cfg(windows)]
    for path in [r"C:relative", r"\drive-relative", "/no-drive"] {
        invalid(path.as_ref());
    }
    let file = tmp.path().join("sandbox.toml");
    fs::write(&file, source).unwrap();
    let host = Cageforge::from_file(file)
        .unwrap()
        .default_profile()
        .unwrap();
    let memory = Cageforge::from_toml(source)
        .unwrap()
        .with_base(tmp.path())
        .unwrap()
        .default_profile()
        .unwrap();
    for runtime in [host, memory] {
        let plan = runtime.template_command().unwrap().plan().unwrap();
        assert_eq!(
            plan.command().working_directory(),
            Some(tmp.path().join("app").as_path())
        );
        assert_eq!(plan.context().workspace_roots(), &[tmp.path().to_owned()]);
        assert_eq!(
            super::access(&plan, &tmp.path().join("app/job.log")),
            FilesystemDecision::Read
        );
        assert_eq!(
            super::access(&plan, &tmp.path().join("reports/job.log")),
            FilesystemDecision::Deny
        );
        assert_eq!(plan.ceiling_sources().next().unwrap().name(), Some("owner"));
    }
}

#[test]
fn complete_command_owns_its_fields_and_obeys_host_limits() {
    use cageforge::{CommandRequest, EnvironmentFilterAction, StdioSpec};
    let dir = tempfile::tempdir().unwrap();
    let owner = PolicyCeiling::from_limits(
        None,
        None,
        Some(
            EnvironmentSpec::inherit_all()
                .without_var("SECRET")
                .unwrap(),
        ),
        None,
        None,
    )
    .unwrap();
    let sandbox = Sandbox::builder()
        .current_dir(dir.path())
        .env("DEFAULT", "value")
        .ceiling(&owner)
        .build()
        .unwrap();
    let environment = EnvironmentSpec::empty()
        .with_filter("LANG*", EnvironmentFilterAction::Exclude)
        .unwrap()
        .with_var("EXPLICIT", "x")
        .unwrap();
    let command = CommandRequest::from_argv(["program", "", "λ space"])
        .unwrap()
        .with_working_directory("subdir")
        .unwrap()
        .with_environment(environment.clone())
        .with_stdio(StdioSpec::new(
            StdioMode::Pipe,
            StdioMode::Inherit,
            StdioMode::Null,
        ))
        .with_timeout(Duration::from_millis(274));
    let plan = sandbox.plan(&command).unwrap();
    let second = sandbox.one_shot().plan(&command).unwrap();
    assert_eq!(plan.command(), second.command());
    assert_eq!(
        command.working_directory(),
        Some(std::path::Path::new("subdir"))
    );
    assert_eq!(
        plan.command().working_directory(),
        Some(
            sandbox.context().workspace_roots()[0]
                .join("subdir")
                .as_path()
        )
    );
    assert_eq!(plan.command().stdio(), command.stdio());
    assert_eq!(second.terminal().command().stdio(), command.stdio());
    assert_eq!(plan.command().timeout_policy(), command.timeout_policy());
    assert!(std::ptr::eq(command.command(), plan.command().command()));
    assert!(
        sandbox
            .plan(&command.clone().with_timeout(Duration::ZERO))
            .is_err()
    );
    assert!(
        sandbox
            .plan(
                &command
                    .clone()
                    .with_environment(environment.clone().with_var("SECRET", "bad").unwrap())
            )
            .is_err()
    );
    drop((command, owner, sandbox));
    assert_eq!(plan.command().environment(), &environment);
    assert_eq!(plan.command().command().args(), ["", "λ space"]);
}

#[cfg(any(unix, windows))]
#[test]
fn native_program_and_arguments_round_trip_until_a_unicode_approval_is_required() {
    use cageforge::{CommandRequest, PreflightError};
    use std::ffi::OsString;
    #[cfg(unix)]
    let native = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![b'a', 0xff])
    };
    #[cfg(windows)]
    let native = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[97, 0xd800])
    };
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::PreflightAndOnDemand)
        .build()
        .unwrap();
    let command = CommandRequest::from_argv([native.clone(), native.clone()]).unwrap();
    let plan = sandbox.plan(&command).unwrap();
    assert_eq!(plan.command(), &command);
    let error = plan.request().build().err().unwrap();
    assert_eq!(
        error.approval_diagnostic().unwrap().code,
        "approval_path_encoding"
    );
    assert!(matches!(
        error,
        RunError::Preflight(PreflightError::PathEncoding)
    ));
    let arg = |value: OsString| {
        sandbox
            .command("tool")
            .arg(value)
            .request()
            .build()
            .unwrap()
    };
    assert_ne!(
        arg(native.clone()).permissions().grant_id(),
        arg(native.to_string_lossy().into_owned().into())
            .permissions()
            .grant_id()
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(native);
    assert!(matches!(
        sandbox
            .command("tool")
            .request()
            .path(path, Access::Read)
            .build(),
        Err(RunError::Preflight(PreflightError::PathEncoding))
    ));
}

#[cfg(feature = "config")]
#[test]
fn resolved_gateway_settings_reach_command_plans() {
    let cfg = cageforge::Config::from_toml(include_str!(
        "../../../cageforge-config/examples/network-gateway.toml"
    ))
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    for name in ["gateway-base", "restricted-network"] {
        let profile = cfg.resolve(name).unwrap();
        let sandbox = Sandbox::from_profile(&profile, root.path(), None).unwrap();
        let plan = sandbox.command("client").plan().unwrap();
        assert_eq!(profile.network_gateway(), sandbox.gateway());
        assert_eq!(plan.gateway(), sandbox.gateway());
        let review: serde_json::Value = serde_json::from_str(&sandbox.explain().unwrap()).unwrap();
        let settings = &review["gateway"];
        assert_eq!(settings["max_resolved_addresses"], 8);
        assert_eq!(settings["http_header_bytes"], 16384);
        assert_eq!(
            settings["dns_timeout_ms"],
            plan.gateway().dns_timeout().as_millis() as u64
        );
        if name == "gateway-base" {
            assert_eq!(settings["relay_byte_limit"], 1048576);
        } else {
            assert_eq!(
                settings.get("relay_byte_limit"),
                Some(&serde_json::Value::Null)
            );
        }
    }
}
