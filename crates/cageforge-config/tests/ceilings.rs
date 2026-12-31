// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "parser")]

use std::ffi::{OsStr, OsString};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use cageforge_command::{CoreEnvironment, EnvironmentBase, EnvironmentInput};
use cageforge_config::{
    CompositionError, CompositionRequest, Config, EnvironmentSpec, FilesystemMode,
    LoadPolicyCeiling, NetworkLimits, PlatformId, PolicyCeiling, SandboxPolicy, SystemPaths, Temp,
    UnixSocketMode, compose, config_schema_json,
};
use cageforge_policy::{
    FilesystemDecision, NetworkDecision, NetworkMode, PathResolutionContext, WindowsNamedPipeMode,
};
use cageforge_policy_compose::EffectiveSandbox;

fn base() -> PathBuf {
    std::env::temp_dir().join("cageforge-owner-test")
}

fn decision(sandbox: &EffectiveSandbox, base: &Path, path: &str) -> FilesystemDecision {
    let paths = PathResolutionContext::new()
        .with_workspace_root(base)
        .unwrap();
    let context = sandbox.path_context(&paths).unwrap();
    sandbox
        .filesystem()
        .access_for_path(&base.join(path), &context)
        .unwrap()
}

fn maximum(owner: &PolicyCeiling) -> EffectiveSandbox {
    compose(CompositionRequest::new(
        &SandboxPolicy::full_access(),
        &EnvironmentSpec::inherit_all(),
        owner,
    ))
    .unwrap()
}

#[test]
fn shared_ancestor_applies_once_and_parent_order_cannot_relax_a_limit() {
    let source = r#"
        [ceilings.primary.filesystem]
        paths = [{ path = "app", access = "read-write" }, { path = "app/private", access = "deny" }]
        [ceilings.review.filesystem]
        paths = [{ path = "app", access = "read" }]
        [ceilings.block.network]
        mode = "disabled"
        [ceilings.unused.filesystem]
        paths = []
        [profiles.base]
        ceiling = "primary"
        [profiles.left]
        inherits = ["base"]
        ceiling = "review"
        [profiles.right]
        inherits = ["base"]
        ceiling = "block"
        [profiles.combined]
        inherits = ["left", "right"]
        ceiling = "primary"
        [profiles.reverse]
        inherits = ["right", "left"]
    "#;
    let config = Config::from_toml(source).unwrap();
    assert_eq!(config.ceiling_names().count(), 4);
    for name in ["combined", "reverse"] {
        let profile = config.resolve(name).unwrap();
        assert!(profile.requires_base());
        assert_eq!(profile.ceiling_names().count(), 3);
        let sandbox = maximum(&profile.ceiling(&base()).unwrap().unwrap());
        assert_eq!(sandbox.filesystem().lowering().layers().len(), 4);
        assert_eq!(
            sandbox.network().requirements().mode(),
            NetworkMode::Disabled
        );
        assert_eq!(
            decision(&sandbox, &base(), "app/job.log"),
            FilesystemDecision::Read
        );
        assert_eq!(
            decision(&sandbox, &base(), "app/private/file"),
            FilesystemDecision::Deny
        );
        assert_eq!(
            decision(&sandbox, &base(), "other"),
            FilesystemDecision::Deny
        );
    }
}

#[test]
fn examples_apply_only_selected_sources_and_keep_profile_permissions_separate() {
    let config =
        Config::from_toml(include_str!("../examples/permission-ceiling-shared.toml")).unwrap();
    for (name, expected) in [
        ("reader", FilesystemDecision::Read),
        ("writer", FilesystemDecision::Write),
        ("review", FilesystemDecision::Read),
    ] {
        let profile = config
            .resolve_for_platform(name, PlatformId::Windows)
            .unwrap();
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        let sandbox = compose(CompositionRequest::new(
            profile.policy(),
            &EnvironmentSpec::default(),
            &owner,
        ))
        .unwrap();
        assert_eq!(decision(&sandbox, &base(), "app/job.log"), expected);
        assert_eq!(
            decision(&sandbox, &base(), "app/private/other"),
            FilesystemDecision::Deny
        );
        assert_eq!(
            sandbox.network().windows_named_pipe_mode(),
            WindowsNamedPipeMode::OsPolicy
        );
    }

    let config = Config::from_toml(include_str!("../examples/permission-ceiling.toml")).unwrap();
    let profile = config.resolve_default().unwrap();
    let ceiling = profile.ceiling(&base()).unwrap().unwrap();
    let initial = compose(CompositionRequest::new(
        profile.policy(),
        &EnvironmentSpec::default(),
        &ceiling,
    ))
    .unwrap();
    assert_eq!(
        decision(&initial, &base(), "reports/job.log"),
        FilesystemDecision::Deny
    );
    assert_eq!(
        initial
            .network()
            .decision_for_domain("github.com:443")
            .unwrap(),
        NetworkDecision::Deny
    );
    let allowed = maximum(&ceiling);
    assert_eq!(
        decision(&allowed, &base(), "reports/job.log"),
        FilesystemDecision::Read
    );
    assert_eq!(
        decision(&allowed, &base(), "private/job.log"),
        FilesystemDecision::Deny
    );
    assert_eq!(
        allowed
            .network()
            .decision_for_domain("github.com:443")
            .unwrap(),
        NetworkDecision::Allow
    );
    assert_eq!(
        allowed
            .network()
            .decision_for_domain("github.com:80")
            .unwrap(),
        NetworkDecision::Deny
    );
}

#[test]
fn independent_sources_bind_equal_names_to_different_directories() {
    let source = r#"
        [ceilings.owner.filesystem]
        paths = [{path = "app", access = "read-write"}, {path = "app/public", access = "read"}]
    "#;
    let config = Config::from_toml(source).unwrap();
    assert!(config.resolve_default().is_err());
    assert!(config.resolve_ceiling("owner", None).is_err());
    assert!(
        config
            .resolve_ceiling("owner", Some(Path::new("relative")))
            .is_err()
    );
    let host = PolicyCeiling::from_toml(source, "owner", &base()).unwrap();
    let delegated = base().join("app");
    let nested = PolicyCeiling::from_toml(
        r#"
        [ceilings.owner.filesystem]
        paths = [{path = "public", access = "read-write"}]
    "#,
        "owner",
        &delegated,
    )
    .unwrap();
    let shared = maximum(&host.intersect(&nested));
    assert_eq!(
        decision(&shared, &base(), "app/public/item"),
        FilesystemDecision::Read
    );
    assert_eq!(
        decision(&shared, &base(), "public/item"),
        FilesystemDecision::Deny
    );
    assert_eq!(
        decision(&shared, &base(), "app/private"),
        FilesystemDecision::Deny
    );
    assert_eq!(
        decision(&maximum(&host), &base(), "app/private"),
        FilesystemDecision::Write
    );
    let absolute = format!(
        "[ceilings.owner.filesystem]\npaths = [{{path = '{}', access='read'}}]",
        base().display()
    );
    assert!(
        Config::from_toml(&absolute)
            .unwrap()
            .resolve_ceiling("owner", None)
            .is_ok()
    );
}

#[test]
fn file_sources_capture_their_directory_and_contents_once() {
    let root = std::env::temp_dir().join(format!("cageforge-owner-file-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("host.toml");
    std::fs::write(
        &path,
        "[ceilings.host.filesystem]\npaths = [{ path='app', access='read' }]",
    )
    .unwrap();
    let config = Config::from_file(&path).unwrap();
    let frozen = PolicyCeiling::from_file(&path, "host").unwrap();
    std::fs::write(&path, "[ceilings.host.filesystem]\npaths = []").unwrap();
    assert_eq!(config.base_directory(), Some(root.as_path()));
    let previous = config.resolve_ceiling("host", None).unwrap();
    let current = PolicyCeiling::from_file(&path, "host").unwrap();
    assert_eq!(previous, frozen);
    assert_eq!(
        decision(&maximum(&previous), &root, "app"),
        FilesystemDecision::Read
    );
    assert_eq!(
        decision(&maximum(&current), &root, "app"),
        FilesystemDecision::Deny
    );
    let explicit = config.resolve_ceiling("host", Some(&base())).unwrap();
    assert_eq!(
        decision(&maximum(&explicit), &base(), "app"),
        FilesystemDecision::Read
    );
    assert_eq!(
        decision(&maximum(&explicit), &root, "app"),
        FilesystemDecision::Deny
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn omitted_area_is_neutral_and_closed_empty_list_denies_access() {
    let source = r#"
        [ceilings.offline.network]
        mode = "disabled"
        [ceilings.empty.filesystem]
        paths = []
        [ceilings.none.network]
        domains = []
        [profiles.control]
    "#;
    let config = Config::from_toml(source).unwrap();
    let profile = config.resolve("control").unwrap();
    assert!(!profile.requires_base());
    assert!(profile.ceiling(&base()).unwrap().is_none());
    let offline = config.resolve_ceiling("offline", None).unwrap();
    let source = offline.sources().next().unwrap();
    assert_eq!(source.name(), Some("offline"));
    assert!(source.network());
    assert!(!source.filesystem() && !source.local_ipc() && !source.environment());
    assert_eq!(source.base_directory(), None);
    assert_eq!(
        decision(&maximum(&offline), &base(), "file"),
        FilesystemDecision::Write
    );
    assert_eq!(
        maximum(&offline).network().requirements().mode(),
        NetworkMode::Disabled
    );
    let empty = config.resolve_ceiling("empty", None).unwrap();
    assert_eq!(
        decision(&maximum(&empty), &base(), "file"),
        FilesystemDecision::Deny
    );
    assert_eq!(
        maximum(&empty)
            .network()
            .decision_for_domain("example.com")
            .unwrap(),
        NetworkDecision::Allow
    );
    let none = config.resolve_ceiling("none", None).unwrap();
    assert_eq!(
        maximum(&none)
            .network()
            .decision_for_domain("example.com")
            .unwrap(),
        NetworkDecision::Deny
    );
}

#[test]
fn session_network_limits_keep_requested_and_owner_values_separate() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/network-limits.toml");
    let agent = Config::from_file(&path).unwrap();
    let inline = Config::from_toml(include_str!("../examples/network-limits.toml")).unwrap();
    let tools = Config::from_toml(include_str!("../examples/network-gateway.toml")).unwrap();
    let initial = NetworkLimits {
        bytes: NonZeroU64::new(100 * 1024 * 1024),
        connections: NonZeroU32::new(4),
    };
    let maximum = NetworkLimits {
        bytes: NonZeroU64::new(1024 * 1024 * 1024),
        connections: NonZeroU32::new(8),
    };
    for system in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        for config in [&agent, &inline] {
            let profile = config.resolve_default_for_platform(system).unwrap();
            let owner = profile.ceiling(&base()).unwrap().unwrap();
            assert_eq!(owner.network_limits(), maximum);
            let layer = owner.layers().next().unwrap();
            assert!(layer.source().network() && !layer.source().local_ipc());
            assert_eq!(
                layer.policy().network().unix_socket_mode(),
                UnixSocketMode::Enabled
            );
            assert_eq!(profile.policy().network().network_limits(), initial);
            let effective = compose(CompositionRequest::new(
                profile.policy(),
                &EnvironmentSpec::default(),
                &owner,
            ))
            .unwrap();
            let network = effective.network();
            assert_eq!(network.network_limits(), initial);
            assert_eq!(
                network.decision_for_domain("127.0.0.1:8080").unwrap(),
                NetworkDecision::Allow
            );
            assert_eq!(
                network.decision_for_domain("127.0.0.1:8081").unwrap(),
                NetworkDecision::Deny
            );
            if system == PlatformId::Windows {
                assert_eq!(
                    network.windows_named_pipe_mode(),
                    WindowsNamedPipeMode::OsPolicy
                );
            }
        }
        let profile = tools.resolve_for_platform("local-tools", system).unwrap();
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        let windows = system == PlatformId::Windows;
        assert_eq!(
            owner.network_limits().connections,
            NonZeroU32::new(if windows { 4 } else { 8 })
        );
        assert_eq!(
            profile.policy().network().network_limits().connections,
            windows.then_some(NonZeroU32::new(2).unwrap())
        );
    }
}

#[test]
fn cidr_profiles_keep_canonical_rules_and_intersect_inherited_ceilings() {
    let source = r#"
        default_profile = "client"
        [ceilings.subnet.network]
        domains = [
            {pattern="192.168.0.0/24:443", access="allow"},
            {pattern="[fd12:3456::/48]:8000-8099", access="allow"},
        ]
        [ceilings.service.network]
        domains = [
            {pattern="192.168.0.16/28:440-445", access="allow"},
            {pattern="192.168.0.18/32", access="deny"},
            {pattern="[fd12:3456::/48]:8080", access="allow"},
        ]
        [profiles.base]
        ceiling = "subnet"
        [profiles.base.network]
        mode = "enabled"
        domain_mode = "restricted"
        domains = [
            {pattern="192.168.0.0/16", access="allow"},
            {pattern="[FD12:3456:0:0:0:0:0:0/48]:8000-8099", access="deny"},
        ]
        [profiles.client]
        inherits = ["base"]
        ceiling = "service"
        network.domains = [{pattern="[fd12:3456::/48]:8000-8099", access="allow"}]
    "#;
    let config = Config::from_toml(source).unwrap();
    for os in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let profile = config.resolve_default_for_platform(os).unwrap();
        let rules = profile.policy().network().domains();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].pattern(), "[fd12:3456::/48]:8000-8099");
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        assert_eq!(owner.layers().count(), 2);
        let effective = compose(CompositionRequest::new(
            profile.policy(),
            &EnvironmentSpec::default(),
            &owner,
        ))
        .unwrap();
        use NetworkDecision::{Allow, Deny};
        for (destination, expected) in [
            ("192.168.0.16:443", Allow),
            ("192.168.0.18:443", Deny),
            ("192.168.0.31:443", Allow),
            ("192.168.0.32:443", Deny),
            ("192.168.0.16:444", Deny),
            ("[fd12:3456::1]:8080", Allow),
            ("[fd12:3456::1]:8081", Deny),
        ] {
            assert_eq!(
                effective
                    .network()
                    .decision_for_domain(destination)
                    .unwrap(),
                expected,
                "{os:?} {destination}"
            );
        }
    }
}

#[test]
fn cidr_configuration_reports_the_field_and_never_rounds_or_echoes_host_bits() {
    for section in ["profiles.app", "ceilings.owner"] {
        let source = format!(
            r#"[{section}.network]
domains = [{{pattern="10.42.3.9/16", access="allow"}}]"#
        );
        let error = Config::from_toml_reported(&source).unwrap_err();
        let report = error.report();
        assert_eq!(report.code, "policy_cidr_host_bits");
        assert_eq!(report.field.as_deref(), Some("network.domains"));
        assert_eq!(report.location.unwrap().line, 2);
        assert!(!report.to_json().unwrap().contains("10.42.3.9"));
    }
    let duplicate = r#"
        [profiles.app.network]
        domains = [
            {pattern="[fd12::/64]:443", access="allow"},
            {pattern="[FD12:0::/64]:443-443", access="deny"},
        ]
    "#;
    let error = Config::from_toml_reported(duplicate).unwrap_err();
    assert_eq!(error.report().field.as_deref(), Some("network.domains"));
}

#[test]
fn network_limits_merge_per_field_and_preserve_the_network_mode() {
    let config = Config::from_toml(
        r#"
        [ceilings.first.network_limits]
        bytes = 500
        connections = 6
        [ceilings.second.network_limits]
        bytes = 800
        connections = 4
        [profiles.base]
        ceiling = "first"
        network_limits = { bytes = 10, connections = 3 }
        [profiles.agent]
        inherits = ["base"]
        ceiling = "second"
        network_limits.bytes = 700
        platforms.windows.network_limits.connections = 5
    "#,
    )
    .unwrap();
    for system in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let profile = config.resolve_for_platform("agent", system).unwrap();
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        let requested = profile.policy().network().network_limits();
        assert_eq!(requested.bytes, NonZeroU64::new(700));
        let windows = system == PlatformId::Windows;
        assert_eq!(
            requested.connections,
            NonZeroU32::new(if windows { 5 } else { 3 })
        );
        assert_eq!(
            owner.network_limits(),
            NetworkLimits {
                bytes: NonZeroU64::new(500),
                connections: NonZeroU32::new(4),
            }
        );
        let effective = compose(CompositionRequest::new(
            profile.policy(),
            &EnvironmentSpec::default(),
            &owner,
        ))
        .unwrap();
        assert_eq!(
            effective.network().requirements().mode(),
            NetworkMode::Disabled
        );
        assert_eq!(
            effective.network().network_limits(),
            NetworkLimits {
                bytes: NonZeroU64::new(500),
                connections: NonZeroU32::new(if windows { 4 } else { 3 }),
            }
        );
    }
}

#[test]
fn network_limits_reject_empty_unknown_and_out_of_range_values() {
    let schema = serde_json::from_str(&config_schema_json().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for section in [
        "profiles.agent",
        "ceilings.owner",
        "profiles.agent.platforms.linux",
        "ceilings.owner.platforms.macos",
    ] {
        let upper = format!(
            "[{section}.network_limits]\nbytes = {}\nconnections = {}",
            u64::MAX,
            u32::MAX
        );
        assert!(Config::from_toml(&upper).is_ok(), "{upper}");
        let overflow = format!("[{section}.network_limits]\nbytes = 18446744073709551616");
        assert!(Config::from_toml(&overflow).is_err(), "{overflow}");
        for bad in [
            "",
            "bytes = -1",
            "bytes = 0",
            "bytes = 'unlimited'",
            "connections = 0",
            "connections = 4294967296",
            "bandwidth = 4",
        ] {
            let source = format!("[{section}.network_limits]\n{bad}");
            assert!(Config::from_toml(&source).is_err(), "{source}");
            let raw: toml::Value = toml::from_str(&source).unwrap();
            assert!(
                !validator.is_valid(&serde_json::to_value(raw).unwrap()),
                "{source}"
            );
        }
    }
}

#[test]
fn unrestricted_and_external_routes_cannot_ignore_a_network_limit() {
    let config = Config::from_toml(
        r#"
        [profiles.external]
        network.mode = "external"
        network_limits.bytes = 50
        [profiles.direct]
        network.mode = "enabled"
        network.local_network_access = "allow"
        network.unix_socket_mode = "enabled"
        network_limits.connections = 4
    "#,
    )
    .unwrap();
    assert!(config.resolve("external").is_err());
    let direct = config.resolve("direct").unwrap();
    let owner = PolicyCeiling::new(SandboxPolicy::full_access(), EnvironmentSpec::inherit_all());
    assert!(matches!(
        compose(CompositionRequest::new(
            direct.policy(),
            &EnvironmentSpec::default(),
            &owner
        )),
        Err(CompositionError::NetworkLimitsRequireProxy)
    ));
}

#[test]
fn environment_removals_survive_recomposition_without_expanding_the_inherited_base() {
    let config = Config::from_toml(include_str!("../examples/environment-limits.toml")).unwrap();
    let profile = config.resolve_default().unwrap();
    let host = PolicyCeiling::from_toml(
        "[ceilings.host.environment]\ninherit = 'all'\nfilters = { 'SECRET*' = 'exclude' }",
        "host",
        &base(),
    )
    .unwrap();
    let owner = host.intersect(&profile.ceiling(&base()).unwrap().unwrap());
    let env = profile.command().unwrap().environment();
    for policy in [profile.policy(), &SandboxPolicy::full_access()] {
        let sandbox = compose(CompositionRequest::new(policy, env, &owner)).unwrap();
        assert_eq!(sandbox.environment().base(), EnvironmentBase::Core);
        let input = EnvironmentInput::core(
            CoreEnvironment::from_selected(
                ["DEMO_PRIVATE", "DEMO_OLD", "SECRET_TOKEN", "SAFE"]
                    .into_iter()
                    .map(|key| (OsString::from(key), OsString::from("dummy"))),
            )
            .unwrap(),
        );
        let output = sandbox.environment().apply_to(input).unwrap();
        assert_eq!(output.len(), 2);
        assert_eq!(output[OsStr::new("LANG")], "C");
        assert_eq!(output[OsStr::new("SAFE")], "dummy");
        let changes = env.clone().with_var("demo_private", "dummy").unwrap();
        assert_eq!(
            owner.check_environment(&changes),
            Err(CompositionError::EnvironmentOverrideDenied)
        );
        let changed = sandbox.with_environment(&changes);
        assert!(
            !changed
                .environment()
                .apply_to(EnvironmentInput::empty())
                .unwrap()
                .contains_key(OsStr::new("demo_private"))
        );
        assert!(
            owner
                .check_environment(
                    &EnvironmentSpec::empty()
                        .with_var("RUST_LOG", "debug")
                        .unwrap()
                )
                .is_ok()
        );
    }
}

#[test]
fn owner_paths_anchor_globs_protected_names_and_nested_read_only_rules() {
    let owner = PolicyCeiling::from_toml(
        r#"
        [ceilings.host.filesystem]
        additional_protected_paths = ["state"]
        glob_scan_max_depth = 4
        temp = "disabled"
        paths = [
            { path = "app", access = "read-write", read_only_subpaths = ["app/review"] },
            { glob = "app/**/*.key", access = "deny" },
        ]
    "#,
        "host",
        &base(),
    )
    .unwrap();
    let sandbox = maximum(&owner);
    assert_eq!(
        owner.check_temp(Temp::Private),
        Err(CompositionError::PrivateTempDenied)
    );
    assert!(
        sandbox
            .path_context(&PathResolutionContext::new().with_temp(Temp::Private))
            .is_err()
    );
    assert_eq!(sandbox.filesystem().glob_scan_max_depth().unwrap().get(), 4);
    for (file, decision_expected) in [
        ("app/open", FilesystemDecision::Write),
        ("app/review/notes", FilesystemDecision::Read),
        ("app/.git/config", FilesystemDecision::Read),
        ("app/state/index", FilesystemDecision::Read),
        ("app/child/file.key", FilesystemDecision::Deny),
    ] {
        assert_eq!(
            decision(&sandbox, &base(), file),
            decision_expected,
            "{file}"
        );
    }
}

#[test]
fn ceiling_errors_are_local_and_location_aware() {
    for reference in ["", "owner", "other"] {
        let source = format!("[profiles.agent]\nceiling = '{reference}'");
        let error = Config::from_toml_reported(&source).unwrap_err();
        assert_eq!(error.report().code, "unknown_ceiling");
        assert_eq!(error.report().field.as_deref(), Some("ceiling"));
        assert_eq!(error.report().location.unwrap().line, 2);
    }
    for bad in [
        "[ceilings.owner]",
        "[ceilings.owner.filesystem]",
        "[ceilings.owner.network]",
        "[ceilings.owner.environment]",
        "[ceilings.owner.local_ipc]",
        "[ceilings.owner.platforms.windows]",
        "[ceilings.owner.filesystem]\nmode='external'",
        "[ceilings.owner.network]\nmode='disabled'\ndomains=[]",
        "[ceilings.owner.network]\ndomains=[{pattern='foo',access='allow'}, {pattern='FOO.',access='deny'}]",
        "[ceilings.owner.filesystem]\npaths=[{path='app'}, {path='./app'}]",
    ] {
        let error = Config::from_toml_reported(bad).unwrap_err();
        assert_eq!(error.report().code, "invalid_ceiling", "{bad}");
        assert!(error.report().location.is_some(), "{bad}");
    }
    assert!(
        Config::from_toml(
            "[ceilings.a.network]\nmode='disabled'\n[ceilings.a.network]\nmode='enabled'"
        )
        .is_err()
    );
    let config =
        Config::from_toml("[profiles.a]\ninherits=['b']\n[profiles.b]\ninherits=['a']").unwrap();
    assert_eq!(
        config
            .resolve("a")
            .unwrap_err()
            .diagnostic()
            .location()
            .unwrap()
            .line,
        2
    );
}

#[test]
fn schema_and_parser_reject_runtime_controls_on_owner_definitions() {
    let schema = serde_json::from_str(&config_schema_json().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for bad in [
        "",
        "filesystem = {}",
        "filesystem.mode='external'",
        "network.mode='external'",
        "network = {}",
        "local_ipc = {}",
        "environment = {}",
        "platforms.windows = {}",
        "command.program='tool'",
        "argv=['tool']",
        "backend='auto'",
        "approval.mode='disabled'",
        "description='owner'",
        "ceiling='owner'",
        "inherits=['other']",
        "environment.set={ KEY='value' }",
        "network.gateway.dns_timeout_ms=10",
        "local_ipc.named_pipes=[]",
        "platforms.windows.backend='acl'",
        "platforms.linux.environment.set={ KEY='value' }",
    ] {
        let source = format!("[ceilings.owner]\n{bad}");
        assert!(Config::from_toml(&source).is_err(), "{bad}");
        let raw: toml::Value = toml::from_str(&source).unwrap();
        assert!(
            !validator.is_valid(&serde_json::to_value(raw).unwrap()),
            "{bad}"
        );
    }
    for source in [
        include_str!("../examples/permission-ceiling.toml"),
        include_str!("../examples/permission-ceiling-shared.toml"),
        include_str!("../examples/environment-limits.toml"),
        include_str!("../examples/network-deny.toml"),
        include_str!("../examples/command-options.toml"),
    ] {
        let value: toml::Value = toml::from_str(source).unwrap();
        validator
            .validate(&serde_json::to_value(value).unwrap())
            .unwrap();
    }
}

#[test]
fn windows_socket_consent_fills_an_omission_but_cannot_override_a_deny() {
    for (setting, expected) in [
        ("", NetworkDecision::Allow),
        ("unix_socket_mode = 'disabled'", NetworkDecision::Deny),
    ] {
        let config = Config::from_toml(&format!(
            r#"
            [ceilings.host.network]
            mode = "enabled"
            {setting}
            [ceilings.host.platforms.windows.network]
            unix_socket_mode = "enabled"
            [profiles.tool]
            ceiling = "host"
        "#
        ))
        .unwrap();
        let profile = config
            .resolve_for_platform("tool", PlatformId::Windows)
            .unwrap();
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        let sources = owner.sources().collect::<Vec<_>>();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].name(), Some("host"));
        assert_eq!(sources[1].name(), Some("host.platforms.windows"));
        assert_eq!(sources[0].base_directory(), Some(base().as_path()));
        assert!(sources[1].local_ipc() && !sources[1].network());
        assert_eq!(
            maximum(&owner)
                .network()
                .decision_for_unix_socket(&base().join("service.sock"))
                .unwrap(),
            expected
        );
    }
}

#[test]
fn platform_limits_preserve_the_portable_ceiling_and_narrow_linux() {
    let document = Config::from_toml(include_str!("../examples/ceiling-platforms.toml")).unwrap();
    let env = EnvironmentSpec::empty()
        .with_var("DEMO_SECRET_KEY", "sample")
        .unwrap();
    for system in [PlatformId::Linux, PlatformId::Windows, PlatformId::Macos] {
        let profile = document.resolve_default_for_platform(system).unwrap();
        let owner = profile.ceiling(&base()).unwrap().unwrap();
        let linux = system == PlatformId::Linux;
        assert_eq!(owner.sources().len(), if linux { 2 } else { 1 });
        assert_eq!(profile.description().is_some(), linux);
        assert_eq!(owner.check_environment(&env).is_err(), linux);
        assert!(
            owner
                .check_environment(
                    &EnvironmentSpec::empty()
                        .with_var("PUBLIC_TEST", "ok")
                        .unwrap()
                )
                .is_ok()
        );
        let sandbox = maximum(&owner);
        let layers = sandbox.filesystem().lowering();
        let configured = layers.layers().last().unwrap();
        assert_eq!(configured.mode(), FilesystemMode::Restricted);
        assert_eq!(
            configured.glob_scan_max_depth().map(|n| n.get()),
            linux.then_some(3)
        );
        assert_eq!(
            configured
                .protected_relative_paths()
                .contains(&PathBuf::from(".cache")),
            linux
        );
        assert!(
            configured
                .protected_relative_paths()
                .contains(&PathBuf::from(".git"))
        );
        assert_eq!(
            decision(&sandbox, &base(), "app/job.log"),
            FilesystemDecision::Read
        );
        assert_eq!(
            decision(&sandbox, &base(), "private/job.log"),
            FilesystemDecision::Deny
        );
        let before = base().join("runtime");
        assert_eq!(
            decision(&sandbox, &base(), "runtime"),
            FilesystemDecision::Deny
        );
        let resolved = owner
            .resolve_system(|selection| {
                assert_eq!(selection, &SystemPaths::Standard);
                Ok(vec![before.clone()])
            })
            .unwrap();
        assert_eq!(
            decision(&maximum(&resolved), &base(), "runtime"),
            FilesystemDecision::Read
        );
        let constrained = sandbox
            .network()
            .lowering()
            .layers()
            .filter(|row| {
                row.unix_socket_mode() == UnixSocketMode::Restricted
                    && row.unix_sockets().is_empty()
            })
            .count();
        assert_eq!(constrained, if linux { 2 } else { 1 });
    }
}
