// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "parser")]

use cageforge_command::{
    CommandError, CommandRequest, CommandSpec, CoreEnvironment, EnvironmentBase,
    EnvironmentFilterAction, EnvironmentInput, EnvironmentOverride, EnvironmentPattern,
    EnvironmentSpec, StdioMode, StdioSpec, TimeoutPolicy,
};
use cageforge_config::{Config, ConfigError, DiagnosticSeverity, GatewayConfig};
use cageforge_network_proxy::GatewayConfigError;
use cageforge_policy::{
    Access, DomainAccess, DomainMode, FilesystemMode, FilesystemTarget, LocalNetworkAccess,
    MissingPathBehavior, NetworkMode, PathSelector, UnixSocketMode,
};
use pretty_assertions::assert_eq;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

const COMMON_EXAMPLES: &[(&str, &str)] = &[
    ("build.toml", include_str!("../examples/build.toml")),
    (
        "minimal-policy.toml",
        include_str!("../examples/minimal-policy.toml"),
    ),
    (
        "private-temp.toml",
        include_str!("../examples/private-temp.toml"),
    ),
    (
        "workspace-development.toml",
        include_str!("../examples/workspace-development.toml"),
    ),
    (
        "profile-inheritance.toml",
        include_str!("../examples/profile-inheritance.toml"),
    ),
    (
        "environment-order.toml",
        include_str!("../examples/environment-order.toml"),
    ),
    (
        "trusted-metadata-write.toml",
        include_str!("../examples/trusted-metadata-write.toml"),
    ),
    (
        "network-gateway.toml",
        include_str!("../examples/network-gateway.toml"),
    ),
];

fn absolute_path() -> PathBuf {
    std::env::current_dir()
        .expect("test working directory")
        .join("cageforge-config-state")
}

fn absolute_socket() -> PathBuf {
    absolute_path().join("agent.sock")
}

fn empty_profile() -> Config {
    Config::from_toml(
        r#"
default_profile = "safe"

[profiles.safe]
"#,
    )
    .expect("valid empty profile")
}

#[cfg(unix)]
fn platform_example() -> (&'static str, &'static str) {
    (
        "platform-targets-unix.toml",
        include_str!("../examples/platform-targets-unix.toml"),
    )
}

#[cfg(windows)]
fn platform_example() -> (&'static str, &'static str) {
    (
        "platform-targets-windows.toml",
        include_str!("../examples/platform-targets-windows.toml"),
    )
}

#[test]
fn documented_examples_are_live_parse_and_resolution_fixtures() {
    for &(name, source) in COMMON_EXAMPLES {
        let config = Config::from_toml(source)
            .unwrap_or_else(|error| panic!("{name} should remain valid TOML: {error}"));
        config
            .resolve_default()
            .unwrap_or_else(|error| panic!("{name} should resolve: {error}"));
    }

    let (name, source) = platform_example();
    let config = Config::from_toml(source)
        .unwrap_or_else(|error| panic!("{name} should remain valid TOML: {error}"));
    config
        .resolve_default()
        .unwrap_or_else(|error| panic!("{name} should resolve: {error}"));
}

#[test]
fn documented_examples_cover_their_declared_behavior() {
    let inherited = Config::from_toml(include_str!("../examples/profile-inheritance.toml"))
        .expect("inheritance example parses")
        .resolve_default()
        .expect("inheritance example resolves");
    assert_eq!(inherited.temp(), cageforge_policy::Temp::Private);
    let entries = inherited.policy().filesystem().entries();
    assert_eq!(entries.len(), 5);
    for (selector, access) in [
        (PathSelector::tmpdir(), Access::ReadWrite),
        (PathSelector::workspace("cache").unwrap(), Access::Deny),
    ] {
        assert!(entries.iter().any(|rule| rule.target()
            == &FilesystemTarget::Scope(selector.clone())
            && rule.access() == access));
    }
    assert!(
        inherited
            .policy()
            .filesystem()
            .entries()
            .iter()
            .any(|entry| entry.access() == Access::ReadWrite)
    );
    assert!(inherited
        .policy()
        .filesystem()
        .entries()
        .iter()
        .any(|entry| matches!(entry.target(), FilesystemTarget::Scope(selector) if selector.is_runtime_scope())));
    assert_eq!(
        inherited.policy().network().domains()[1].access(),
        DomainAccess::Allow
    );
    let inherited_environment = inherited
        .command()
        .expect("inherited command")
        .environment();
    assert_eq!(
        inherited_environment.filter_action_for("PATH"),
        Some(EnvironmentFilterAction::Exclude)
    );

    let ordered = Config::from_toml(include_str!("../examples/environment-order.toml"))
        .expect("environment-order example parses")
        .resolve_default()
        .expect("environment-order example resolves");
    let result = ordered
        .command()
        .expect("ordered command")
        .environment()
        .apply_to(
            EnvironmentInput::all([
                (OsString::from("PATH"), OsString::from("/usr/bin")),
                (OsString::from("ACCESS_TOKEN"), OsString::from("secret")),
                (OsString::from("REMOVE_ME"), OsString::from("old")),
            ])
            .expect("valid environment input"),
        )
        .expect("all-variable input should match the inherited base")
        .into_variables();
    assert_eq!(
        result,
        [
            (OsString::from("PATH"), OsString::from("/custom/bin")),
            (OsString::from("OVERRIDE"), OsString::from("explicit"))
        ]
        .into_iter()
        .collect()
    );

    let trusted = Config::from_toml(include_str!("../examples/trusted-metadata-write.toml"))
        .expect("trusted metadata example parses")
        .resolve_default()
        .expect("trusted metadata example resolves");
    assert_eq!(
        trusted.policy().filesystem().protected_relative_paths(),
        &[PathBuf::from(".cargo"), PathBuf::from(".env")]
    );

    let gateway_profiles = Config::from_toml(include_str!("../examples/network-gateway.toml"))
        .expect("network gateway example parses");
    let parent = gateway_profiles.resolve("gateway-base").unwrap();
    assert_eq!(
        parent.network_gateway().dns_timeout(),
        Duration::from_millis(1200)
    );
    assert_eq!(
        parent.network_gateway().relay_byte_limit().unwrap().get(),
        1048576
    );
    let gateway = gateway_profiles
        .resolve_default()
        .expect("network gateway example resolves");
    assert_eq!(
        gateway.network_gateway().handshake_timeout(),
        Duration::from_millis(1500)
    );
    assert_eq!(
        gateway.network_gateway().dns_timeout(),
        Duration::from_millis(750)
    );
    assert_eq!(
        gateway.network_gateway().connect_timeout(),
        Duration::from_millis(2500)
    );
    assert_eq!(
        gateway.network_gateway().response_header_timeout(),
        Duration::from_millis(4000)
    );
    assert_eq!(
        gateway.network_gateway().relay_idle_timeout(),
        Duration::from_millis(30000)
    );
    assert_eq!(
        gateway.network_gateway().max_concurrent_connections().get(),
        32
    );
    assert_eq!(
        gateway
            .network_gateway()
            .max_requests_per_connection()
            .get(),
        16
    );
    assert_eq!(gateway.network_gateway().max_resolved_addresses().get(), 8);
    assert_eq!(gateway.network_gateway().http_header_bytes().get(), 16384);
    assert_eq!(gateway.network_gateway().relay_byte_limit(), None);
}

#[test]
fn omitted_gateway_table_uses_the_proxy_crates_secure_defaults() {
    let resolved = empty_profile()
        .resolve_default()
        .expect("empty profile resolves");
    assert_eq!(resolved.network_gateway(), &GatewayConfig::new());
}

#[test]
fn gateway_numbers_and_modes_fail_closed_with_typed_errors() {
    let zero = Config::from_toml(
        r#"
[profiles.safe.network.gateway]
dns_timeout_ms = 0
"#,
    )
    .expect("zero is structurally valid TOML")
    .resolve("safe")
    .expect_err("zero timeout must fail semantic validation");
    assert!(matches!(
        zero,
        ConfigError::InvalidValue {
            profile,
            field,
            value,
            context: Some(_),
        } if profile == "safe"
            && field == "network.gateway.dns_timeout_ms"
            && value == "0 must be representable and greater than zero"
    ));

    let small_header = Config::from_toml(
        r#"
[profiles.safe.network.gateway]
http_header_bytes = 4096
"#,
    )
    .expect("small header is structurally valid TOML")
    .resolve("safe")
    .expect_err("small HTTP parser buffer must fail semantic validation");
    assert!(matches!(
        small_header,
        ConfigError::NetworkGateway {
            profile,
            source: GatewayConfigError::HttpHeaderLimitTooSmall {
                minimum,
                actual,
            },
            context: Some(_),
        } if profile == "safe"
            && minimum == 8192
            && actual == 4096
    ));

    let invalid_mode = Config::from_toml(
        r#"
[profiles.safe.network.gateway]
relay_byte_limit = "none"
"#,
    )
    .expect_err("only the explicit unlimited mode is accepted");
    assert!(matches!(invalid_mode, ConfigError::InvalidToml { .. }));
}

#[test]
fn platform_example_exercises_every_config_field() {
    let (name, source) = platform_example();
    let resolved = Config::from_toml(source)
        .unwrap_or_else(|error| panic!("{name} should parse: {error}"))
        .resolve_default()
        .unwrap_or_else(|error| panic!("{name} should resolve: {error}"));

    let filesystem = resolved.policy().filesystem();
    assert_eq!(filesystem.entries().len(), 7);
    assert_eq!(filesystem.glob_scan_max_depth(), NonZeroUsize::new(6));
    assert_eq!(filesystem.protected_relative_paths().len(), 3);

    let network = resolved.policy().network();
    assert_eq!(network.mode(), NetworkMode::Enabled);
    assert_eq!(network.domain_mode(), DomainMode::Restricted);
    #[cfg(unix)]
    assert_eq!(network.unix_socket_mode(), UnixSocketMode::Restricted);
    #[cfg(windows)]
    assert_eq!(network.unix_socket_mode(), UnixSocketMode::Disabled);
    assert_eq!(network.local_network_access(), LocalNetworkAccess::Deny);
    assert_eq!(network.domains().len(), 4);
    assert_eq!(network.domains()[1].pattern(), "api.example.com:443");
    assert_eq!(network.domains()[2].pattern(), "[2001:db8::1]:443");
    #[cfg(unix)]
    assert_eq!(network.unix_sockets().len(), 1);
    #[cfg(windows)]
    assert!(network.unix_sockets().is_empty());

    let command = resolved.command().expect("platform command");
    assert_eq!(
        command.command().args(),
        [OsString::from("--profile"), OsString::from("all-targets")]
    );
    assert_eq!(command.working_directory(), Some(Path::new("src")));
    assert_eq!(command.environment().base(), EnvironmentBase::All);
    assert_eq!(command.environment().filters().len(), 3);
    assert_eq!(command.environment().overrides().len(), 2);
    assert_eq!(
        command.stdio(),
        StdioSpec::new(StdioMode::Inherit, StdioMode::Null, StdioMode::Pipe)
    );
    assert_eq!(
        command.timeout_policy(),
        TimeoutPolicy::Limit(Duration::from_millis(30000))
    );
}

#[test]
fn resolves_default_profile_and_command() {
    let config = Config::from_toml(
        r#"
default_profile = "workspace"

[profiles.workspace.filesystem]
mode = "restricted"
paths = [{ path = ".", access = "read-write" }]

[profiles.workspace.network]
mode = "disabled"

[profiles.workspace.command]
program = "echo"
args = ["hello", "world"]
working_directory = "work"

[profiles.workspace.command.environment]
inherit = "none"
set = { LANG = "C" }

[profiles.workspace.command.stdio]
stdin = "null"
stdout = "pipe"
stderr = "inherit"

[profiles.workspace.command.timeout]
mode = "limit"
milliseconds = 2500
"#,
    )
    .expect("valid config");

    assert_eq!(config.profile_names().collect::<Vec<_>>(), ["workspace"]);
    assert_eq!(config.default_profile_name(), Some("workspace"));
    let resolved = config.resolve_default().expect("default resolves");

    let expected_policy = cageforge_policy::SandboxPolicy::new(
        cageforge_policy::FilesystemPolicy::restricted([
            cageforge_policy::FilesystemRule::new(PathSelector::runtime(), Access::Read),
            cageforge_policy::FilesystemRule::new(
                PathSelector::workspace_root(),
                Access::ReadWrite,
            ),
        ]),
        cageforge_policy::NetworkPolicy::disabled(),
    );
    assert_eq!(resolved.policy(), &expected_policy);

    let expected_command = CommandRequest::new(
        CommandSpec::new("echo")
            .expect("program")
            .with_args([OsString::from("hello"), OsString::from("world")])
            .expect("args"),
    )
    .with_working_directory("work")
    .expect("working directory")
    .with_environment(
        EnvironmentSpec::empty()
            .with_var("LANG", "C")
            .expect("environment"),
    )
    .with_stdio(StdioSpec::new(
        StdioMode::Null,
        StdioMode::Pipe,
        StdioMode::Inherit,
    ))
    .with_timeout_policy(TimeoutPolicy::Limit(Duration::from_millis(2500)));
    assert_eq!(resolved.command(), Some(&expected_command));
}

#[test]
fn inheritance_merges_in_order_and_child_values_win() {
    let config = Config::from_toml(
        r#"
default_profile = "final"

[profiles.base.filesystem]
mode = "restricted"
paths = [{ path = ".", access = "read" }]

[profiles.base.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "**.example.com", access = "allow" }]

[profiles.base.command]
program = "base-program"
args = ["base"]

[profiles.base.command.environment]
inherit = "none"
filters = { "BASE_*" = "include", "*SECRET*" = "exclude" }
set = { BASE = "one", SHARED = "base" }

[profiles.base.command.timeout]
mode = "limit"
milliseconds = 100

[profiles.override.filesystem]
paths = [{ path = "cache", access = "read-write" }]

[profiles.override.network]
domains = [{ pattern = "blocked.example.com", access = "deny" }]

[profiles.override.command]
working_directory = "child"

[profiles.override.command.environment]
filters = { "OVERRIDE_*" = "include", "*TOKEN*" = "exclude" }
set = { OVERRIDE = "yes", SHARED = "override" }

[profiles.final]
inherits = ["base", "override"]

[profiles.final.filesystem]
paths = [
  { path = ".", access = "read-write" },
  { path = "artifacts", access = "read-write" },
]

[profiles.final.network]
domains = [{ pattern = "blocked.example.com", access = "allow" }]

[profiles.final.command]
args = ["final"]

[profiles.final.command.environment]
filters = { "FINAL_*" = "include" }
remove = ["BASE"]

[profiles.final.command.timeout]
mode = "disabled"
"#,
    )
    .expect("valid config");

    let resolved = config.resolve_default().expect("default resolves");
    let rules = resolved.policy().filesystem().entries();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].access(), Access::Read);
    assert!(
        rules[1..]
            .iter()
            .all(|rule| rule.access() == Access::ReadWrite)
    );
    assert_eq!(resolved.policy().network().mode(), NetworkMode::Enabled);
    assert_eq!(
        resolved.policy().network().domain_mode(),
        DomainMode::Restricted
    );
    assert_eq!(resolved.policy().network().domains().len(), 2);
    assert_eq!(
        resolved.policy().network().domains()[1].access(),
        DomainAccess::Allow
    );

    let command = resolved.command().expect("command inherited");
    assert_eq!(command.command().program(), OsStr::new("base-program"));
    assert_eq!(command.command().args(), [OsString::from("final")]);
    assert_eq!(command.working_directory(), Some(Path::new("child")));
    assert_eq!(command.environment().base(), EnvironmentBase::None);
    assert_eq!(
        command
            .environment()
            .filters()
            .keys()
            .map(EnvironmentPattern::as_str)
            .collect::<Vec<_>>(),
        ["*SECRET*", "*TOKEN*", "BASE_*", "FINAL_*", "OVERRIDE_*"]
    );
    assert_eq!(
        command
            .environment()
            .filters()
            .get(&EnvironmentPattern::new("*SECRET*").expect("secret filter")),
        Some(&EnvironmentFilterAction::Exclude)
    );
    assert_eq!(
        command.environment().override_for(OsStr::new("BASE")),
        Some(&EnvironmentOverride::Remove)
    );
    assert_eq!(
        command.environment().override_for(OsStr::new("SHARED")),
        Some(&EnvironmentOverride::Set(OsString::from("override")))
    );
    assert_eq!(command.timeout_policy(), TimeoutPolicy::Disabled);
}

#[test]
fn local_tools_example_allows_the_listed_ports_except_the_reserved_port() {
    let config = Config::from_toml(include_str!("../examples/network-gateway.toml")).unwrap();
    let profile = config.resolve("local-tools").unwrap();
    let network = profile.policy().network();
    for port in [8080, 9000, 9004, 9006, 9010] {
        assert_eq!(
            network
                .decision_for_domain(&format!("localhost:{port}"))
                .unwrap(),
            cageforge_policy::NetworkDecision::Allow
        );
    }
    for port in [8081, 8999, 9005, 9011] {
        assert_eq!(
            network
                .decision_for_domain(&format!("localhost:{port}"))
                .unwrap(),
            cageforge_policy::NetworkDecision::Deny
        );
    }
}

#[test]
fn rejects_invalid_domain_patterns_when_loading_toml() {
    for pattern in ["", "localhost:9010-9000"] {
        let source = format!(
            r#"
[profiles.tools.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{{ pattern = "{pattern}", access = "allow" }}]
"#
        );
        assert!(
            matches!(
                Config::from_toml(&source),
                Err(ConfigError::InvalidValue { field, .. }) if field == "network.domains"
            ),
            "invalid pattern {pattern:?} should fail at configuration load"
        );
    }
}

#[test]
fn inherited_domain_rules_keep_distinct_ports() {
    let config = Config::from_toml(
        r#"
[profiles.base.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.com:443", access = "deny" }]

[profiles.child]
inherits = ["base"]

[profiles.child.network]
domains = [{ pattern = "EXAMPLE.COM:8443", access = "allow" }]
"#,
    )
    .expect("normalized domain config should parse");

    let resolved = config.resolve("child").expect("child should resolve");
    let network = resolved.policy().network();
    assert_eq!(network.domains().len(), 2);
    assert_eq!(
        network.decision_for_domain("example.com:443").unwrap(),
        cageforge_policy::NetworkDecision::Deny
    );
    assert_eq!(
        network.decision_for_domain("example.com:8443").unwrap(),
        cageforge_policy::NetworkDecision::Allow
    );
}

#[test]
fn local_network_access_is_inherited_and_overridden() {
    let config = Config::from_toml(
        r#"
[profiles.base.network]
mode = "enabled"
local_network_access = "deny"

[profiles.child]
inherits = ["base"]

[profiles.child.network]
local_network_access = "allow"
"#,
    )
    .expect("local network access config should parse");

    assert_eq!(
        config
            .resolve("child")
            .expect("child should resolve")
            .policy()
            .network()
            .local_network_access(),
        LocalNetworkAccess::Allow
    );
}

#[test]
fn environment_inheritance_replaces_case_variants_safely() {
    let config = Config::from_toml(
        r#"
[profiles.base.command]
program = "runner"

[profiles.base.command.environment]
set = { PATH = "/base/bin" }

[profiles.child]
inherits = ["base"]

[profiles.child.command.environment]
set = { path = "/child/bin" }
"#,
    )
    .expect("case-variant environment override should parse");

    let resolved = config.resolve("child").expect("child should resolve");
    let environment = resolved
        .command()
        .expect("command should be inherited")
        .environment();
    assert_eq!(environment.overrides().len(), 1);
    assert_eq!(
        environment.override_for(OsStr::new("PATH")),
        Some(&EnvironmentOverride::Set(OsString::from("/child/bin")))
    );
    assert_eq!(
        environment
            .apply_to(EnvironmentInput::core(
                CoreEnvironment::from_selected([(
                    OsString::from("Path"),
                    OsString::from("/system/bin"),
                )])
                .expect("valid core environment"),
            ))
            .expect("core input should match the default core base")
            .into_variables(),
        [(OsString::from("path"), OsString::from("/child/bin"))]
            .into_iter()
            .collect()
    );

    let remove_config = Config::from_toml(
        r#"
[profiles.base.command]
program = "runner"

[profiles.base.command.environment]
set = { PATH = "/base/bin" }

[profiles.child]
inherits = ["base"]

[profiles.child.command.environment]
remove = ["path"]
"#,
    )
    .expect("case-variant environment removal should parse");
    let remove_environment = remove_config
        .resolve("child")
        .expect("child removal should resolve")
        .command()
        .expect("command should be inherited")
        .environment()
        .clone();
    assert_eq!(remove_environment.overrides().len(), 1);
    assert_eq!(
        remove_environment.override_for(OsStr::new("PATH")),
        Some(&EnvironmentOverride::Remove)
    );
}

#[test]
fn maps_all_policy_and_command_modes() {
    let root = absolute_path();
    let socket = absolute_socket();
    let source = format!(
        r#"
default_profile = "all"

[profiles.all.filesystem]
glob_scan_max_depth = 8
paths = [
  {{ path = '{root}', access = "read", missing_path = "skip" }},
  {{ path = ".", access = "read-write", read_only_subpaths = [".git"] }},
  {{ glob = '{root}/**/*.json', access = "deny" }},
  {{ glob = 'target/**/*.rlib', access = "deny" }},
]

[profiles.all.network]
mode = "enabled"
domain_mode = "restricted"
unix_socket_mode = "restricted"
local_network_access = "deny"
domains = [
  {{ pattern = "**.example.com", access = "allow" }},
  {{ pattern = "blocked.example.com", access = "deny" }},
]
unix_sockets = [{{ path = '{socket}', access = "allow" }}]

[profiles.all.command]
program = "runner"

[profiles.all.command.stdio]
stdin = "inherit"
stdout = "null"
stderr = "pipe"

[profiles.all.command.timeout]
mode = "backend-default"
"#,
        root = root.to_string_lossy(),
        socket = socket.to_string_lossy(),
    );
    let resolved = Config::from_toml(&source)
        .expect("valid all-modes config")
        .resolve_default()
        .expect("default resolves");

    let filesystem = resolved.policy().filesystem();
    assert_eq!(filesystem.mode(), FilesystemMode::Restricted);
    assert_eq!(filesystem.entries().len(), 5);
    assert_eq!(
        filesystem.glob_scan_max_depth().map(|depth| depth.get()),
        Some(8)
    );
    assert_eq!(
        filesystem.entries()[1].missing_path_behavior(),
        MissingPathBehavior::Skip
    );
    assert_eq!(filesystem.entries()[2].read_only_subpaths().len(), 1);
    assert_eq!(
        filesystem.entries()[0].target(),
        &FilesystemTarget::Scope(PathSelector::runtime())
    );
    assert!(matches!(
        filesystem.entries()[3].target(),
        FilesystemTarget::Glob(pattern) if pattern.is_absolute()
    ));
    assert!(matches!(
        filesystem.entries()[4].target(),
        FilesystemTarget::Glob(pattern) if !pattern.is_absolute()
    ));

    let network = resolved.policy().network();
    assert_eq!(network.mode(), NetworkMode::Enabled);
    assert_eq!(network.domain_mode(), DomainMode::Restricted);
    assert_eq!(network.unix_socket_mode(), UnixSocketMode::Restricted);
    assert_eq!(network.local_network_access(), LocalNetworkAccess::Deny);
    assert_eq!(network.domains().len(), 2);
    assert_eq!(network.unix_sockets().len(), 1);
    assert_eq!(
        network
            .decision_for_domain("good.example.com")
            .expect("domain"),
        cageforge_policy::NetworkDecision::Allow
    );
    assert_eq!(
        network
            .decision_for_domain("blocked.example.com")
            .expect("domain"),
        cageforge_policy::NetworkDecision::Deny
    );
    assert_eq!(
        network
            .decision_for_unix_socket(&socket)
            .expect("socket decision"),
        cageforge_policy::NetworkDecision::Allow
    );

    let command = resolved.command().expect("command");
    assert_eq!(
        command.stdio(),
        StdioSpec::new(StdioMode::Inherit, StdioMode::Null, StdioMode::Pipe)
    );
    assert_eq!(command.timeout_policy(), TimeoutPolicy::BackendDefault);
}

#[test]
fn policy_only_profile_uses_safe_defaults() {
    let resolved = empty_profile().resolve_default().expect("default resolves");
    assert_eq!(
        resolved.policy().filesystem().mode(),
        FilesystemMode::Restricted
    );
    assert_eq!(
        resolved.policy().filesystem().entries(),
        &[cageforge_policy::FilesystemRule::new(
            PathSelector::runtime(),
            Access::Read
        )]
    );
    assert_eq!(resolved.policy().network().mode(), NetworkMode::Disabled);
    assert_eq!(resolved.command(), None);
}

#[test]
fn protected_metadata_defaults_and_explicit_opt_out_are_visible() {
    let config = Config::from_toml(
        r#"
default_profile = "profile"

[profiles.profile.filesystem]
additional_protected_paths = [".cargo"]
paths = [{ path = ".", access = "read-write" }]

[profiles.profile.filesystem.security]
dangerously_allow_git_write = true
"#,
    )
    .expect("protected metadata config should parse");
    let resolved = config
        .resolve_default()
        .expect("protected metadata config should resolve");
    let policy = resolved.policy().filesystem();
    assert_eq!(policy.protected_relative_paths(), [PathBuf::from(".cargo")]);
}

#[test]
fn child_profile_can_restore_default_git_protection_after_parent_opt_out() {
    let config = Config::from_toml(
        r#"
default_profile = "restored"

[profiles.permissive.filesystem]
paths = [{ path = ".", access = "read-write" }]

[profiles.permissive.filesystem.security]
dangerously_allow_git_write = true

[profiles.inherited]
inherits = ["permissive"]

[profiles.restored]
inherits = ["permissive"]

[profiles.restored.filesystem.security]
dangerously_allow_git_write = false
"#,
    )
    .expect("metadata inheritance config should parse");

    let inherited = config
        .resolve("inherited")
        .expect("inherited opt-out should resolve");
    assert!(
        inherited
            .policy()
            .filesystem()
            .protected_relative_paths()
            .is_empty()
    );
    let restored = config
        .resolve_default()
        .expect("restored protection should resolve");
    assert_eq!(
        restored.policy().filesystem().protected_relative_paths(),
        [PathBuf::from(".git")]
    );
}

#[test]
fn inherited_protected_paths_use_native_case_semantics() {
    let config = Config::from_toml(
        r#"
default_profile = "child"

[profiles.parent.filesystem]
additional_protected_paths = [".git"]

[profiles.child]
inherits = ["parent"]

[profiles.child.filesystem]
additional_protected_paths = [".GIT"]
"#,
    )
    .expect("protected path inheritance should parse");
    let resolved = config
        .resolve_default()
        .expect("protected path inheritance should resolve");
    let protected = resolved.policy().filesystem().protected_relative_paths();

    #[cfg(windows)]
    assert_eq!(protected, [PathBuf::from(".git")]);
    #[cfg(not(windows))]
    assert_eq!(protected, [PathBuf::from(".git"), PathBuf::from(".GIT")]);
}

#[test]
fn inherited_system_sets_replace_defaults_and_omitted_access_denies() {
    let config = Config::from_toml(
        r#"
[profiles.parent]
description = "shared read policy"
[profiles.parent.filesystem]
system = "minimal"
paths = [{ path = "shared", access = "read" }, { path = "blocked" }]
[profiles.child]
description = "child policy"
inherits = ["parent"]
[profiles.child.filesystem]
system = []
paths = [{ path = "./blocked", access = "read-write" }, { path = "shared" }]
"#,
    )
    .unwrap();
    let parent = config.resolve("parent").unwrap();
    assert_eq!(parent.description(), Some("shared read policy"));
    assert_eq!(parent.system(), &cageforge_policy::SystemPaths::Minimal);
    let child = config.resolve("child").unwrap();
    assert_eq!(child.description(), Some("child policy"));
    assert_eq!(
        child.system(),
        &cageforge_policy::SystemPaths::Custom(vec![])
    );
    assert_eq!(child.temp(), cageforge_policy::Temp::Disabled);
    let entries = child.policy().filesystem().entries();
    assert_eq!(entries.len(), 3);
    assert!(
        entries[1..]
            .iter()
            .all(|entry| entry.access() == Access::Deny)
    );
}

#[test]
fn path_overrides_use_native_identity() {
    let (parent, child) = if cfg!(windows) {
        ("C:/Workspace", "c:/workspace")
    } else {
        ("/workspace/shared", "/workspace/shared/")
    };
    let source = format!(
        r#"
[profiles.parent.filesystem]
paths = [{{path = "{parent}", access = "read"}}]
[profiles.child]
inherits = ["parent"]
[profiles.child.filesystem]
paths = [{{path = "{child}", access = "deny"}}]
"#
    );
    let profile = Config::from_toml(&source)
        .unwrap()
        .resolve("child")
        .unwrap();
    assert_eq!(profile.policy().filesystem().entries().len(), 2);
    assert_eq!(
        profile.policy().filesystem().entries()[1].access(),
        Access::Deny
    );
}

#[test]
fn duplicate_paths_are_rejected_under_windows_identity() {
    let error = Config::from_toml(
        r#"
[profiles.safe.platforms.windows.filesystem]
paths = [{ path = "C:/Workspace", access = "read" }, {path = "c:/workspace"}]
"#,
    )
    .expect_err("ambiguous Windows path");
    assert!(
        matches!(error, ConfigError::InvalidValue { field, .. } if field == "filesystem.paths")
    );
}

#[test]
fn resolves_all_environment_bases_and_filters() {
    for (inherit, expected_base) in [
        ("all", EnvironmentBase::All),
        ("core", EnvironmentBase::Core),
        ("none", EnvironmentBase::None),
    ] {
        let source = format!(
            r#"
default_profile = "profile"

[profiles.profile.command]
program = "runner"

[profiles.profile.command.environment]
inherit = "{inherit}"
filters = {{ "CARGO_*" = "include", "PATH" = "include", "*TOKEN*" = "exclude" }}
"#
        );
        let resolved = Config::from_toml(&source)
            .expect("environment source should parse")
            .resolve_default()
            .expect("environment should resolve");
        let environment = resolved.command().expect("command").environment();
        assert_eq!(environment.base(), expected_base);
        assert_eq!(environment.filters().len(), 3);
        assert_eq!(
            environment
                .filters()
                .get(&EnvironmentPattern::new("CARGO_*").expect("cargo filter")),
            Some(&EnvironmentFilterAction::Include)
        );
        assert_eq!(
            environment
                .filters()
                .get(&EnvironmentPattern::new("*TOKEN*").expect("token filter")),
            Some(&EnvironmentFilterAction::Exclude)
        );
    }
}

#[test]
fn inherited_environment_filters_preserve_matcher_distinct_unicode_patterns() {
    let resolved = Config::from_toml(
        r#"
default_profile = "child"

[profiles.parent.command]
program = "runner"

[profiles.parent.command.environment]
inherit = "all"
filters = { "İ" = "include" }

[profiles.child]
inherits = ["parent"]

[profiles.child.command.environment]
filters = { "i̇" = "exclude" }
"#,
    )
    .expect("matcher-distinct patterns should parse")
    .resolve_default()
    .expect("matcher-distinct patterns should resolve");

    let environment = resolved.command().expect("inherited command").environment();
    assert_eq!(environment.filters().len(), 2);

    let variables = environment
        .apply_to(
            EnvironmentInput::all([
                (OsString::from("HOME"), OsString::from("/home/test")),
                (OsString::from("İ"), OsString::from("included")),
                (OsString::from("i̇"), OsString::from("excluded")),
            ])
            .expect("valid environment input"),
        )
        .expect("all-variable input matches the inherited base")
        .into_variables();
    assert_eq!(
        variables,
        [(OsString::from("İ"), OsString::from("included"))]
            .into_iter()
            .collect()
    );
}

#[test]
fn one_profile_accepts_matcher_distinct_unicode_environment_patterns() {
    let resolved = Config::from_toml(
        r#"
[profiles.safe.command]
program = "runner"

[profiles.safe.command.environment]
filters = { "İ" = "include", "i̇" = "exclude" }
"#,
    )
    .expect("matcher-distinct patterns are not duplicate declarations")
    .resolve("safe")
    .expect("matcher-distinct patterns should resolve");

    assert_eq!(
        resolved
            .command()
            .expect("command")
            .environment()
            .filters()
            .len(),
        2
    );
}

#[test]
fn resolves_from_file_and_reports_read_errors() {
    let path = std::env::temp_dir().join(format!(
        "cageforge-config-{}-{}.toml",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    std::fs::write(&path, "[profiles.file]\n").expect("write temporary config");
    let config = Config::from_file(&path).expect("read config");
    assert_eq!(config.profile_names().collect::<Vec<_>>(), ["file"]);
    std::fs::remove_file(&path).expect("remove temporary config");

    let error = Config::from_file(&path).expect_err("missing file must fail");
    assert!(matches!(error, ConfigError::ReadFile { .. }));
}

#[test]
fn rejects_unknown_fields_and_invalid_profile_names() {
    let error = Config::from_toml("[profiles.safe]\nunknown = true\n").expect_err("unknown field");
    assert!(matches!(error, ConfigError::InvalidToml { .. }));

    let error = Config::from_toml("[profiles.\"bad.name\"]\n").expect_err("invalid profile name");
    assert!(matches!(error, ConfigError::InvalidProfileName { name, .. } if name == "bad.name"));

    let error = Config::from_toml(
        r#"
[profiles.safe.command]
program = "runner"

[profiles.safe.command.environment.filters]
PATH = "include"
path = "exclude"
"#,
    )
    .expect_err("case-insensitive duplicate filter");
    assert!(matches!(
        error,
        ConfigError::InvalidValue { field, .. } if field == "command.environment.filters"
    ));

    let error = Config::from_toml(
        r#"
[profiles.safe.command]
program = "runner"

[profiles.safe.command.environment]
set = { PATH = "/one", path = "/two" }
"#,
    )
    .expect_err("case-insensitive duplicate set variables");
    assert!(matches!(
        error,
        ConfigError::InvalidValue { field, .. } if field == "command.environment"
    ));

    let error = Config::from_toml(
        r#"
[profiles.safe.command]
program = "runner"

[profiles.safe.command.environment]
remove = ["PATH", "path"]
"#,
    )
    .expect_err("case-insensitive duplicate removed variables");
    assert!(matches!(
        error,
        ConfigError::InvalidValue { field, .. } if field == "command.environment.remove"
    ));

    let error = Config::from_toml(
        r#"
[profiles.safe.command]
program = "runner"

[profiles.safe.command.environment]
set = { PATH = "/one" }
remove = ["path"]
"#,
    )
    .expect_err("case-insensitive set/remove conflict");
    assert!(matches!(
        error,
        ConfigError::InvalidValue { field, .. } if field == "command.environment"
    ));
}

#[test]
fn rejects_semantic_policy_duplicates_within_one_profile() {
    for source in [
        r#"
default_profile = "safe"
[profiles.safe.filesystem]
paths = [
  { path = "./src", access = "deny" },
  { path = "src", access = "read-write" },
]
"#,
        r#"
default_profile = "safe"
[profiles.safe.network]
mode = "enabled"
domains = [
  { pattern = "EXAMPLE.COM.:0443", access = "deny" },
  { pattern = "example.com:443", access = "allow" },
]
"#,
        r#"
default_profile = "safe"
[profiles.safe.filesystem]
additional_protected_paths = [".git", "./.git"]
"#,
    ] {
        let error = Config::from_toml(source)
            .expect_err("semantic duplicates in one profile must be rejected");
        assert!(matches!(error, ConfigError::InvalidValue { .. }));
    }

    let socket = absolute_socket();
    let source = format!(
        r#"
default_profile = "safe"
[profiles.safe.network]
mode = "enabled"
unix_sockets = [
  {{ path = '{}', access = "deny" }},
  {{ path = '{}', access = "allow" }},
]
"#,
        socket.display(),
        socket.display()
    );
    assert!(matches!(
        Config::from_toml(&source),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn rejects_inheritance_and_default_errors() {
    let error = Config::from_toml("default_profile = \"missing\"\n[profiles.safe]\n")
        .expect_err("unknown default profile");
    assert!(matches!(error, ConfigError::UnknownProfile { name, .. } if name == "missing"));

    let error = Config::from_toml(
        "[profiles.safe]\ninherits = [\"parent\", \"parent\"]\n[profiles.parent]\n",
    )
    .expect_err("duplicate parent");
    assert!(
        matches!(error, ConfigError::InvalidValue { field, profile, .. } if field == "inherits" && profile == "safe")
    );

    let config = Config::from_toml(
        r#"
[profiles.a]
inherits = ["b"]

[profiles.b]
inherits = ["a"]
"#,
    )
    .expect("parse cycle");
    assert!(matches!(
        config.resolve("a"),
        Err(ConfigError::ProfileCycle { chain, .. }) if chain == ["a", "b", "a"]
    ));

    let config = Config::from_toml(
        r#"
[profiles.safe]
inherits = ["missing"]
"#,
    )
    .expect("parse unknown parent");
    assert!(matches!(
        config.resolve("safe"),
        Err(ConfigError::UnknownProfile { name, .. }) if name == "missing"
    ));

    let config = Config::from_toml("[profiles.safe]\n").expect("profile");
    assert!(matches!(
        config.resolve_default(),
        Err(ConfigError::NoDefaultProfile { .. })
    ));
    assert!(matches!(
        config.resolve("missing"),
        Err(ConfigError::UnknownProfile { name, .. }) if name == "missing"
    ));
}

#[test]
fn shared_inherited_ancestors_do_not_form_a_false_cycle() {
    let config = Config::from_toml(
        r#"
[profiles.base.network]
mode = "enabled"
domain_mode = "enabled"
domains = [{ pattern = "base.example", access = "deny" }]

[profiles.left]
inherits = ["base"]

[profiles.right]
inherits = ["base"]

[profiles.child]
inherits = ["left", "right"]
"#,
    )
    .expect("shared ancestors should parse");

    let resolved = config.resolve("child").expect("shared ancestors resolve");
    assert_eq!(resolved.policy().network().domains().len(), 1);
    assert_eq!(
        resolved.policy().network().domains()[0].access(),
        DomainAccess::Deny
    );
}

#[test]
fn shared_ancestors_are_applied_once_before_sibling_overrides() {
    let config = Config::from_toml(
        r#"
[profiles.base.filesystem]
paths = [{ path = ".", access = "read" }]

[profiles.left]
inherits = ["base"]

[profiles.left.filesystem]
paths = [{ path = ".", access = "read-write" }]

[profiles.right]
inherits = ["base"]

[profiles.child]
inherits = ["left", "right"]
"#,
    )
    .expect("diamond inheritance should parse");

    let resolved = config.resolve("child").expect("diamond should resolve");
    let context = cageforge_policy::PathResolutionContext::new()
        .with_workspace_root(
            std::env::current_dir()
                .expect("test working directory")
                .join("workspace"),
        )
        .expect("workspace root");
    assert_eq!(
        resolved
            .policy()
            .filesystem()
            .access_for(&cageforge_policy::PathSelector::workspace_root(), &context,)
            .expect("workspace selector decision"),
        cageforge_policy::FilesystemDecision::Write
    );
}

#[test]
fn inherited_scope_overrides_use_semantic_path_identity() {
    let config = Config::from_toml(
        r#"
[profiles.parent.filesystem]
paths = [{ path = "./src", access = "deny" }]

[profiles.child]
inherits = ["parent"]

[profiles.child.filesystem]
paths = [{ path = "src", access = "read-write" }]
"#,
    )
    .expect("semantic path variants should parse");

    let resolved = config.resolve("child").expect("profile should resolve");
    assert_eq!(resolved.policy().filesystem().entries().len(), 2);
    assert_eq!(
        resolved.policy().filesystem().entries()[1].access(),
        cageforge_policy::Access::Deny
    );
}

#[test]
fn ownership_mode_overrides_clear_incompatible_inherited_rules() {
    let config = Config::from_toml(
        r#"
[profiles.parent.filesystem]
paths = [{ path = ".", access = "read-write" }]

[profiles.parent.network]
mode = "enabled"
domains = [{ pattern = "example.com", access = "allow" }]

[profiles.unrestricted]
inherits = ["parent"]

[profiles.unrestricted.filesystem]
mode = "unrestricted"

[profiles.external]
inherits = ["parent"]

[profiles.external.network]
mode = "external"
"#,
    )
    .expect("mode transitions should parse");

    let unrestricted = config
        .resolve("unrestricted")
        .expect("unrestricted mode should clear inherited local rules");
    assert_eq!(
        unrestricted.policy().filesystem().mode(),
        cageforge_policy::FilesystemMode::Unrestricted
    );
    assert!(unrestricted.policy().filesystem().entries().is_empty());

    let external = config
        .resolve("external")
        .expect("external mode should clear inherited local rules");
    assert_eq!(
        external.policy().network().mode(),
        cageforge_policy::NetworkMode::External
    );
    assert!(external.policy().network().domains().is_empty());
}

#[test]
fn resolves_a_long_inheritance_chain_without_recursive_stack_growth() {
    const DEPTH: usize = 2_048;
    let mut source = format!("default_profile = \"p{}\"\n\n", DEPTH - 1);
    for index in 0..DEPTH {
        source.push_str(&format!("[profiles.p{index}]\n"));
        if index > 0 {
            source.push_str(&format!("inherits = [\"p{}\"]\n", index - 1));
        }
    }

    let config = Config::from_toml(&source).expect("long trusted configuration parses");
    config
        .resolve_default()
        .expect("long inheritance chain resolves iteratively");
}

#[test]
fn rejects_invalid_policy_values_and_unused_fields() {
    let cases = [
        (
            "[profiles.p.filesystem]\nmode = \"invalid\"\n",
            "filesystem mode",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \"bad\", glob = \"bad\", access = \"read\" }]\n",
            "special selector path",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \"bad\", glob = \"src/**\", access = \"read\" }]\n",
            "glob path",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ glob = \"src/**\", access = \"read\", missing_path = \"skip\" }]\n",
            "glob missing-path behavior",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ glob = \"src/**\", access = \"read\" }]\n",
            "portable read glob",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \"../escape\", access = \"read\" }]\n",
            "parent traversal",
        ),
        (
            "[profiles.p.network]\nmode = \"external\"\ndomains = [{ pattern = \"example.com\", access = \"allow\" }]\n",
            "external network rules",
        ),
        (
            "[profiles.p.command.timeout]\nmode = \"limit\"\n",
            "missing timeout",
        ),
    ];
    for (source, label) in cases {
        match Config::from_toml(&format!("default_profile = \"p\"\n{source}")) {
            Ok(config) => assert!(config.resolve_default().is_err(), "{label} should fail"),
            Err(error) => assert!(
                matches!(
                    error,
                    ConfigError::InvalidToml { .. } | ConfigError::InvalidValue { .. }
                ),
                "{label} should fail with a typed TOML value error: {error}"
            ),
        }
    }

    let error = Config::from_toml(
        "default_profile = \"p\"\n[profiles.p.filesystem]\npaths = [{ path = \".\", access = \"read\", glob = \"oops\" }]\n",
    )
    .expect_err("ambiguous target");
    assert!(
        matches!(error, ConfigError::InvalidValue { field, .. } if field == "filesystem.paths")
    );

    let error = Config::from_toml(
        "default_profile = \"p\"\n[profiles.p.filesystem]\npaths = [{ glob = \"src/**\", access = \"read-write\" }]\n",
    )
    .expect("glob source should parse")
    .resolve_default()
    .expect_err("portable write glob should fail");
    assert!(matches!(
        error,
        ConfigError::Policy {
            source: cageforge_policy::PolicyError::UnsupportedGlobAccess {
                access: Access::ReadWrite
            },
            ..
        }
    ));
}

#[test]
fn command_timeout_requires_positive_milliseconds_after_inheritance() {
    let source = r#"
[profiles.base.command]
program = "runner"
timeout = { mode = "limit", milliseconds = 1 }

[profiles.zero]
inherits = ["base"]
command.timeout.milliseconds = 0
"#;
    let config = Config::from_toml(source).unwrap();
    let base = config.resolve("base").unwrap();
    assert_eq!(
        base.command().unwrap().timeout_policy(),
        TimeoutPolicy::Limit(Duration::from_millis(1))
    );
    assert!(matches!(
        config.resolve("zero"),
        Err(ConfigError::InvalidValue { profile, field, .. })
            if profile == "zero" && field == "command.timeout.milliseconds"
    ));
    let schema = serde_json::from_str(&cageforge_config::config_schema_json().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut document: serde_json::Value = toml::from_str(source).unwrap();
    assert!(!validator.is_valid(&document));
    document["profiles"]["zero"]["command"]["timeout"]["milliseconds"] = 1.into();
    assert!(validator.is_valid(&document));
}

#[test]
fn rejects_invalid_command_values() {
    let sources = [
        "[profiles.p.command]\nargs = [\"ok\"]\n",
        "[profiles.p.command]\nprogram = \"\\u0000\"\n",
        "[profiles.p.command]\nprogram = \"runner\"\nworking_directory = \"\\u0000\"\n",
        "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.environment]\nset = { BAD = \"\\u0000\" }\n",
        "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.environment]\nset = { \"BAD=NAME\" = \"value\" }\n",
        "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.stdio]\nstdout = \"invalid\"\n",
        "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.timeout]\nmode = \"disabled\"\nmilliseconds = 1\n",
    ];
    for source in sources {
        match Config::from_toml(&format!("default_profile = \"p\"\n{source}")) {
            Ok(config) => assert!(
                config.resolve_default().is_err(),
                "invalid command must fail"
            ),
            Err(error) => assert!(matches!(error, ConfigError::InvalidToml { .. })),
        }
    }

    let error = Config::from_toml(
        r#"
default_profile = "p"

[profiles.p.command]
program = "runner"

[profiles.p.command.environment]
set = { SAME = "value" }
remove = ["SAME"]
"#,
    )
    .expect_err("set/remove conflict");
    assert!(
        matches!(error, ConfigError::InvalidValue { field, .. } if field == "command.environment")
    );

    let error = Config::from_toml(
        "default_profile = \"p\"\n[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.timeout]\nmode = \"unknown\"\n",
    )
    .expect_err("unknown timeout");
    assert!(matches!(error, ConfigError::InvalidToml { .. }));
}

#[test]
fn rejects_remaining_policy_and_command_builder_errors() {
    let root = absolute_path();
    let absolute = root.to_string_lossy();
    let sources = [
        (
            "[profiles.p.filesystem]\npaths = [{ target = \"absolute\", access = \"read\" }]\n",
            "required absolute path",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ target = \"absolute-glob\", access = \"read\" }]\n",
            "required absolute glob",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \"PLACEHOLDER\", pattern = \"oops\", access = \"read\" }]\n",
            "absolute scope pattern",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ target = \"unknown\", access = \"read\" }]\n",
            "unknown filesystem target",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \".\", access = \"unknown\" }]\n",
            "unknown filesystem access",
        ),
        (
            "[profiles.p.filesystem]\npaths = [{ path = \".\", access = \"read\", missing_path = \"unknown\" }]\n",
            "unknown missing-path behavior",
        ),
        (
            "[profiles.p.filesystem]\nglob_scan_max_depth = 0\n",
            "zero glob depth",
        ),
        (
            "[profiles.p.filesystem]\nmode = \"unrestricted\"\npaths = [{ path = \".\", access = \"read\" }]\n",
            "unrestricted filesystem rule",
        ),
        (
            "[profiles.p.filesystem]\nmode = \"unrestricted\"\nglob_scan_max_depth = 2\n",
            "unrestricted glob depth",
        ),
        (
            "[profiles.p.network]\nmode = \"unknown\"\n",
            "unknown network mode",
        ),
        (
            "[profiles.p.network]\ndomain_mode = \"unknown\"\n",
            "unknown domain mode",
        ),
        (
            "[profiles.p.network]\nunix_socket_mode = \"unknown\"\n",
            "unknown socket mode",
        ),
        (
            "[profiles.p.network]\nmode = \"enabled\"\ndomains = [{ pattern = \"example.com\", access = \"unknown\" }]\n",
            "unknown domain access",
        ),
        (
            "[profiles.p.network]\nmode = \"enabled\"\nunix_sockets = [{ path = \"relative.sock\", access = \"allow\" }]\n",
            "relative socket",
        ),
        (
            "[profiles.p.network]\nmode = \"enabled\"\nunix_sockets = [{ path = \"PLACEHOLDER\", access = \"unknown\" }]\n",
            "unknown socket access",
        ),
        ("[profiles.p.command]\n", "missing command program"),
        (
            "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.environment]\ninherit = \"unknown\"\n",
            "unknown environment base",
        ),
        (
            "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.environment]\nremove = [\"\"]\n",
            "empty environment name",
        ),
        (
            "[profiles.p.command.environment]\nfilters = { \"\" = \"include\" }\n",
            "empty environment include pattern",
        ),
        (
            "[profiles.p.command.environment]\nfilters = { \"BAD=NAME\" = \"exclude\" }\n",
            "invalid environment exclude pattern",
        ),
        (
            "[profiles.p.command]\nprogram = \"runner\"\nargs = [\"\\u0000\"]\n",
            "NUL argument",
        ),
        (
            "[profiles.p.command]\nprogram = \"runner\"\n[profiles.p.command.timeout]\n",
            "missing timeout mode",
        ),
    ];

    for (source, label) in sources {
        let source = source.replace("PLACEHOLDER", absolute.as_ref());
        match Config::from_toml(&format!("default_profile = \"p\"\n{source}")) {
            Ok(config) => assert!(config.resolve_default().is_err(), "{label} should fail"),
            Err(error) => assert!(
                matches!(
                    error,
                    ConfigError::InvalidToml { .. } | ConfigError::InvalidValue { .. }
                ),
                "{label} should fail with a typed TOML value error: {error}"
            ),
        }
    }

    let error =
        Config::from_toml("default_profile = \"p\"\n[profiles.p.filesystem]\nsystem = [\"\"]\n")
            .expect_err("empty system path should fail validation");
    assert!(matches!(
        error,
        ConfigError::InvalidValue { field, .. } if field == "filesystem.system"
    ));
}

#[test]
fn config_errors_have_context_and_sources() {
    let errors = [
        ConfigError::InvalidToml {
            message: "bad syntax".to_owned(),
            location: None,
            context: None,
        },
        ConfigError::ReadFile {
            path: PathBuf::from("config.toml"),
            message: "missing".to_owned(),
            context: None,
        },
        ConfigError::InvalidProfileName {
            name: "bad.name".to_owned(),
            context: None,
        },
        ConfigError::UnknownProfile {
            name: "missing".to_owned(),
            context: None,
        },
        ConfigError::NoDefaultProfile { context: None },
        ConfigError::ProfileCycle {
            chain: vec!["a".to_owned(), "b".to_owned(), "a".to_owned()],
            context: None,
        },
        ConfigError::InvalidValue {
            profile: "safe".to_owned(),
            field: "filesystem.mode".to_owned(),
            value: "bad".to_owned(),
            context: None,
        },
        ConfigError::MissingCommandProgram {
            profile: "safe".to_owned(),
            context: None,
        },
        ConfigError::Policy {
            profile: "safe".to_owned(),
            source: cageforge_policy::PolicyError::EmptyPath,
            context: None,
        },
        ConfigError::Command {
            profile: "safe".to_owned(),
            source: cageforge_command::CommandError::EmptyProgram,
            context: None,
        },
    ];
    for error in &errors {
        assert!(!error.to_string().is_empty());
    }
    let expected_codes = [
        "invalid_toml",
        "config_file_unreadable",
        "invalid_profile_name",
        "unknown_profile",
        "missing_default_profile",
        "profile_inheritance_cycle",
        "invalid_value",
        "missing_command_program",
        "invalid_policy",
        "invalid_command",
    ];
    for (error, code) in errors.iter().zip(expected_codes) {
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.code(), code);
        assert_eq!(diagnostic.severity(), DiagnosticSeverity::Error);
        assert_eq!(diagnostic.message(), error.to_string());
    }
    assert_eq!(errors[6].diagnostic().profile(), Some("safe"));
    assert_eq!(errors[6].diagnostic().field(), Some("filesystem.mode"));
    assert_eq!(errors[0].diagnostic().location(), None);
    let policy = ConfigError::Policy {
        profile: "safe".to_owned(),
        source: cageforge_policy::PolicyError::EmptyPath,
        context: None,
    };
    assert!(policy.source().is_some());
    let command = ConfigError::Command {
        profile: "safe".to_owned(),
        source: cageforge_command::CommandError::EmptyProgram,
        context: None,
    };
    assert!(command.source().is_some());
    assert!(
        ConfigError::NoDefaultProfile { context: None }
            .source()
            .is_none()
    );
}

#[test]
fn exposes_json_schema_and_structured_diagnostics() {
    let schema = cageforge_config::config_schema_json().expect("schema serializes");
    let schema_json: serde_json::Value =
        serde_json::from_str(&schema).expect("schema is valid JSON");
    assert_eq!(schema_json["type"], "object");
    let schema_text = schema_json.to_string();
    assert!(!schema_text.contains("\"named_pipes\""));
    assert!(schema_text.contains("\"windows_named_pipe_mode\""));
    assert!(!schema_text.contains("workspace_roots"));
    assert!(schema_text.contains("paths"));
    assert!(!schema_text.contains("executable_roots"));
    assert!(schema_text.contains("description"));
    assert!(schema_text.contains("filters"));
    assert!(schema_text.contains("gateway"));
    assert!(schema_text.contains("relay_byte_limit"));

    let error = Config::from_toml("default_profile = [").expect_err("invalid TOML");
    let diagnostic = error.diagnostic();
    assert_eq!(diagnostic.code(), "invalid_toml");
    assert_eq!(diagnostic.severity(), DiagnosticSeverity::Error);
    assert!(diagnostic.location().is_some());
    let diagnostic_json: serde_json::Value =
        serde_json::from_str(&diagnostic.to_json().expect("diagnostic serializes"))
            .expect("diagnostic is valid JSON");
    assert_eq!(diagnostic_json["code"], "invalid_toml");
    assert_eq!(diagnostic_json["severity"], "error");

    let error = Config::from_toml(
        "default_profile = \"profile\"\n[profiles.profile.command]\nprogram = \"runner\"\n[profiles.profile.command.environment]\nfilters = { \"\" = \"include\" }\n",
    )
    .expect("invalid pattern source should parse")
    .resolve_default()
    .expect_err("invalid pattern should fail resolution");
    assert!(matches!(
        error,
        ConfigError::Command {
            source: CommandError::EmptyEnvironmentPattern,
            ..
        }
    ));
    let diagnostic = error.diagnostic();
    assert_eq!(diagnostic.code(), "invalid_command");
    assert_eq!(diagnostic.profile(), Some("profile"));
}

#[test]
fn large_inherited_profiles_merge_canonical_entries_once() {
    const ENTRY_COUNT: usize = 256;
    let mut source = String::from("default_profile = \"child\"\n");
    source.push_str("\n[profiles.base.filesystem]\nmode = \"restricted\"\npaths = [\n");
    for index in 0..ENTRY_COUNT {
        writeln!(source, "  {{ path = \"dir-{index}\", access = \"read\" }},")
            .expect("write filesystem rule");
    }
    source.push_str(
        "]\n\n[profiles.base.network]\nmode = \"enabled\"\ndomain_mode = \"restricted\"\ndomains = [\n",
    );
    for index in 0..ENTRY_COUNT {
        writeln!(
            source,
            "  {{ pattern = \"service-{index}.example\", access = \"allow\" }},"
        )
        .expect("write domain rule");
    }
    source.push_str(
        "]\n\n[profiles.base.command]\nprogram = \"runner\"\n\n[profiles.base.command.environment.set]\n",
    );
    for index in 0..ENTRY_COUNT {
        writeln!(source, "VAR_{index} = \"base-{index}\"").expect("write environment value");
    }
    source.push_str(
        r#"
[profiles.child]
inherits = ["base"]

[profiles.child.filesystem]
paths = [
  { path = "./dir-0", access = "deny" },
]

[profiles.child.network]
domains = [
  { pattern = "SERVICE-0.EXAMPLE.", access = "deny" },
]

[profiles.child.command.environment.set]
var_0 = "child"
"#,
    );

    let resolved = Config::from_toml(&source)
        .expect("large config parses")
        .resolve_default()
        .expect("large config resolves");
    assert_eq!(
        resolved.policy().filesystem().entries().len(),
        ENTRY_COUNT + 1
    );
    assert_eq!(resolved.policy().network().domains().len(), ENTRY_COUNT);
    let command = resolved.command().expect("inherited command");
    assert_eq!(command.environment().overrides().len(), ENTRY_COUNT);
    assert_eq!(
        command.environment().override_for(OsStr::new("VAR_0")),
        Some(&EnvironmentOverride::Set(OsString::from("child")))
    );
}

#[test]
fn portable_report_preserves_classification_and_redacts_parser_text() {
    let error = ConfigError::InvalidToml {
        message: "invalid value: secret-token".to_owned(),
        location: Some(cageforge_config::SourceLocation {
            line: 2,
            column: 4,
            offset: 9,
            length: 3,
        }),
        context: None,
    };
    let legacy = error.diagnostic();
    let report = error.diagnostic_report();
    let json = report.to_json().expect("report serializes");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["category"], "configuration");
    assert_eq!(value["stage"], "config_load");
    assert_eq!(value["severity"], "error");
    assert_eq!(value["code"], legacy.code());
    assert_eq!(value["location"]["line"], 2);
    assert_eq!(value["location"]["column"], 4);
    assert_eq!(value["location"]["offset"], 9);
    assert_eq!(value["location"]["length"], 3);
    assert!(value.get("command").is_none());
    assert!(value.get("platform").is_none());
    assert!(!json.contains("secret-token"));
    assert!(!report.render_human().contains("secret-token"));
    assert!(legacy.message().contains("secret-token"));
}

#[test]
fn safe_source_excerpt_marks_location_without_exposing_values() {
    let error = Config::from_toml_reported("default_profile = [").expect_err("malformed TOML");
    let report = error.report();
    let location = report.location.unwrap();
    let excerpt = report.source_excerpt.as_ref().unwrap();
    assert_eq!(excerpt.text, "default_profile = [");
    assert_eq!(excerpt.marker_column, location.column);
    assert_eq!(excerpt.marker_length, 1);
    assert!(!excerpt.redacted);
    assert!(report.render_human().contains("1 | default_profile = ["));
    assert!(report.render_human().contains("^"));

    let input = "default_profile = \"private-token";
    let error = Config::from_toml_reported(input).expect_err("malformed string");
    let report = error.report();
    let excerpt = report.source_excerpt.as_ref().unwrap();
    assert!(excerpt.redacted);
    assert!(excerpt.text.starts_with("default_profile = "));
    assert!(!report.to_json().unwrap().contains("private-token"));
    assert!(!report.render_human().contains("private-token"));
}

#[test]
fn unknown_assignment_field_suggests_only_public_schema_names() {
    for (key, expected) in [
        ("filsystem", "filesystem"),
        ("filesytem", "filesystem"),
        ("filesystemm", "filesystem"),
    ] {
        let source = format!("[profiles.demo]\n{key} = {{ \"private-path\" = true }}");
        let error = Config::from_toml_reported(&source).expect_err("unknown field");
        let report = error.report();
        assert_eq!(report.code, "invalid_toml");
        assert_eq!(report.suggestion.as_deref(), Some(expected), "{error:?}");
        let excerpt = report.source_excerpt.as_ref().unwrap();
        assert!(excerpt.redacted);
        assert!(excerpt.text.contains(" = "));
        let json = report.to_json().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["suggestion"],
            expected
        );
        let human = report.render_human();
        assert!(human.contains(&format!("Did you mean `{expected}`?")));
        for secret in [key, "private-path"] {
            assert!(!json.contains(secret));
            assert!(!human.contains(secret));
        }
    }
}

#[test]
fn unrelated_unknown_fields_and_invalid_values_do_not_generate_suggestions() {
    for source in [
        "[profiles.demo]\nprivate_token_identifier = \"private-value\"",
        "[profiles.demo.network]\nworkspce_roots = \"private-value\"",
        "default_profile = \"workspce_roots",
        "[profiles.demo.command]\nargs = [\"private-value\"",
    ] {
        let error = Config::from_toml_reported(source).expect_err("invalid configuration");
        let report = error.report();
        assert!(report.suggestion.is_none(), "{error:?}");
        assert!(!report.to_json().unwrap().contains("private-value"));
        assert!(!report.render_human().contains("private_token_identifier"));
    }
}

#[test]
fn configured_stdin_distinguishes_profile_choices_from_sdk_defaults() {
    let config = Config::from_toml(
        r#"
[profiles.policy]
[profiles.tool.command]
program = "tool"
[profiles.batch]
inherits = ["tool"]
[profiles.batch.command.stdio]
stdin = "null"
[profiles.pipe]
inherits = ["batch"]
[profiles.pipe.command.stdio]
stdin = "pipe"
"#,
    )
    .unwrap();
    assert_eq!(config.resolve("policy").unwrap().configured_stdin(), None);
    let tool = config.resolve("tool").unwrap();
    let batch = config.resolve("batch").unwrap();
    assert_eq!(tool.configured_stdin(), None);
    assert_eq!(batch.configured_stdin(), Some(StdioMode::Null));
    assert_eq!(tool.command(), batch.command());
    assert_ne!(tool, batch);
    let request = batch.command().unwrap().with_argv(["other"]).unwrap();
    assert_eq!(request.stdio(), StdioSpec::captured());
    assert_eq!(
        config.resolve("pipe").unwrap().configured_stdin(),
        Some(StdioMode::Pipe)
    );
}

#[test]
fn explicit_output_pipes_survive_inheritance_and_platform_overrides() {
    use cageforge_config::PlatformId;
    let config = Config::from_toml(
        r#"
[profiles.tool.command]
program = "tool"
[profiles.batch]
inherits = ["tool"]
command.stdio.stdout = "pipe"
[profiles.pipe]
inherits = ["batch"]
command.stdio.stderr = "pipe"
[profiles.pipe.platforms.windows.command.stdio]
stdout = "inherit"
"#,
    )
    .unwrap();
    let tool = config.resolve("tool").unwrap();
    let batch = config.resolve("batch").unwrap();
    let pipe = config.resolve("pipe").unwrap();
    assert_eq!(tool.command(), batch.command());
    assert_eq!(batch.command(), pipe.command());
    assert_ne!(tool, batch);
    assert_ne!(batch, pipe);
    assert_eq!(tool.configured_stdout(), None);
    assert_eq!(batch.configured_stderr(), None);
    assert_eq!(pipe.configured_stdout(), Some(StdioMode::Pipe));
    assert_eq!(pipe.configured_stderr(), Some(StdioMode::Pipe));
    let windows = config
        .resolve_for_platform("pipe", PlatformId::Windows)
        .unwrap();
    assert_eq!(windows.configured_stdout(), Some(StdioMode::Inherit));
    assert_eq!(windows.configured_stderr(), Some(StdioMode::Pipe));
    assert_eq!(windows.configured_stdin(), None);
}

#[test]
fn config_identity_normalizes_only_physical_line_endings() {
    let text = "# λ  \n\n[profiles.tool.command]\nprogram = 'reader'\nargs = [\"a\\rb \"]\n";
    let digest = Config::source_digest(text);
    for input in [
        text.to_owned(),
        text.replace('\n', "\r\n"),
        text.replace('\n', "\r"),
        text.replacen('\n', "\r\n", 2),
    ] {
        let doc = Config::from_toml(&input).unwrap();
        assert_eq!(doc.source_fingerprint(<[u8]>::to_vec), text.as_bytes());
        let profile = doc.resolve("tool").unwrap();
        assert_eq!(Config::source_digest(&input), digest);
        assert_eq!(
            profile
                .document_digest()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            digest
        );
        assert_eq!(
            profile.command().unwrap().command().args(),
            [OsString::from("a\rb ")]
        );
    }
    for changed in [
        text.trim_end().to_owned(),
        text.replace("b ", "b"),
        text.replace("\\r", "\\n"),
    ] {
        assert_ne!(Config::source_digest(&changed), digest);
    }
}

#[test]
fn command_defaults_survive_inheritance_without_making_a_template() {
    let profile = Config::from_toml(
        r#"
[profiles.base.command]
working_directory = "work"
environment.set.FIRST = "one"

[profiles.tool]
inherits = ["base"]
command.environment.set.SECOND = "two"
"#,
    )
    .unwrap()
    .resolve("tool")
    .unwrap();
    assert!(profile.command().is_none());
    assert_eq!(profile.working_directory(), Some(Path::new("work")));
    let env = profile.environment().overrides();
    assert_eq!(
        env.get(OsStr::new("FIRST")),
        Some(&EnvironmentOverride::Set("one".into()))
    );
    assert_eq!(
        env.get(OsStr::new("SECOND")),
        Some(&EnvironmentOverride::Set("two".into()))
    );
    for setting in [
        "",
        "args = []",
        "working_directory = ''",
        "working_directory = '../other'",
        "working_directory = '.'\nstdio.stdout = 'pipe'",
        "environment.inherit = 'none'\ntimeout.mode = 'disabled'",
    ] {
        assert!(
            Config::from_toml(&format!("[profiles.tool.command]\n{setting}"))
                .and_then(|doc| doc.resolve("tool"))
                .is_err(),
            "{setting}"
        );
    }
}

#[test]
fn profile_descriptions_are_bounded_single_lines_on_every_platform() {
    use cageforge_config::MAX_DESCRIPTION_CHARS;
    let limit = "я".repeat(MAX_DESCRIPTION_CHARS);
    for table in ["profiles.demo", "profiles.demo.platforms.windows"] {
        let short = "😀".repeat(MAX_DESCRIPTION_CHARS - 1);
        let source = format!("[{table}]\ndescription = \"{short}\"");
        assert_eq!(
            Config::from_toml(&source)
                .unwrap()
                .resolve_for_platform("demo", cageforge_permissions::PlatformId::Windows)
                .unwrap()
                .description(),
            Some(short.as_str())
        );
        let source = format!("[{table}]\ndescription = \"{limit}\"");
        let parsed = Config::from_toml(&source).unwrap();
        let win = cageforge_permissions::PlatformId::Windows;
        assert_eq!(
            parsed.profile_descriptions(Some(win)).next(),
            Some(("demo", Some(limit.as_str())))
        );
        for extra in ["x", r"\n", r"\u001B", r"\u2028", r"\u202E"] {
            let prefix = if extra == "x" {
                limit.as_str()
            } else {
                "private-value"
            };
            let source = format!("[{table}]\ndescription = \"{prefix}{extra}\"");
            let err = Config::from_toml(&source).unwrap_err();
            assert_eq!(err.diagnostic().field(), Some("description"));
            assert!(err.to_string().contains("160"));
            assert!(!err.to_string().contains("private-value"));
        }
    }
    let schema: serde_json::Value =
        serde_json::from_str(&cageforge_config::config_schema_json().unwrap()).unwrap();
    for name in ["RawProfile", "RawPlatformProfile"] {
        assert_eq!(
            schema["$defs"][name]["properties"]["description"]["maxLength"],
            MAX_DESCRIPTION_CHARS
        );
    }
}

#[test]
fn profile_listing_uses_the_same_local_description_as_resolution() {
    let config = Config::from_toml(
        r#"
        [profiles.base]
        description = "Common"
        [profiles.base.platforms.linux]
        description = "Linux only"
        [profiles.child]
        inherits = ["base"]
        [profiles.empty]
        description = ""
    "#,
    )
    .unwrap();
    let linux = cageforge_permissions::PlatformId::Linux;
    assert_eq!(
        config.profile_descriptions(None).collect::<Vec<_>>(),
        [
            ("base", Some("Common")),
            ("child", None),
            ("empty", Some(""))
        ]
    );
    for (name, text) in config.profile_descriptions(Some(linux)) {
        assert_eq!(
            text,
            config
                .resolve_for_platform(name, linux)
                .unwrap()
                .description()
        );
    }
}

#[test]
fn profile_order_never_decides_the_default() {
    for body in [
        "[profiles.a]\n[profiles.z]\n",
        "[profiles.z]\n[profiles.a]\n",
    ] {
        let config = Config::from_toml(body).unwrap();
        assert!(matches!(
            config.resolve_default(),
            Err(ConfigError::NoDefaultProfile { .. })
        ));
        let config = Config::from_toml(&format!("default_profile = 'z'\n{body}")).unwrap();
        assert_eq!(
            config.resolve_default().unwrap().source_context().profile(),
            "z"
        );
        assert_eq!(config.resolve("a").unwrap().source_context().profile(), "a");
    }
}
