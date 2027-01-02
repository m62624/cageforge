// SPDX-License-Identifier: Apache-2.0

//! Compare the typed profile, including deferred owner limits, before a
//! backend is selected. A successful parse alone cannot catch swapped flags.

use super::*;
use crate::{Cli, Command};
use cageforge::{Config, DomainAccess, Sandbox};
use clap::Parser;

fn options(flags: &[&str]) -> Box<PolicyArgs> {
    let cli =
        Cli::try_parse_from(["cf", "explain"].into_iter().chain(flags.iter().copied())).unwrap();
    let Command::Explain(args) = cli.command else {
        unreachable!()
    };
    args.policy
}

fn equivalent(flags: &[&str], document: &str) -> ResolvedProfile {
    let base = std::env::current_dir().unwrap();
    let platform = PlatformId::current().unwrap();
    let expected = Config::from_toml(document)
        .unwrap()
        .resolve_for_platform("test", platform)
        .unwrap();
    let actual = options(flags)
        .resolve(&base, platform, Some("command".as_ref()))
        .unwrap();
    assert_eq!(actual, expected, "{flags:?}");
    assert_eq!(
        actual.ceiling(&base).unwrap(),
        expected.ceiling(&base).unwrap()
    );
    actual
}

#[test]
fn files_and_owner_use_the_same_rule_keys() {
    equivalent(
        &[
            "--read-only-subpath",
            "./app",
            "app/info",
            "--read-write",
            "app",
            "--missing-path",
            "src",
            "skip",
            "--filesystem-mode",
            "restricted",
            "--read",
            "src",
            "--deny",
            "app/secret",
            "--deny-glob",
            "**/*.key",
            "--protect",
            "private",
            "--glob-scan-max-depth",
            "4",
            "--dangerously-allow-git-write",
            "--temp",
            "private",
            "--system",
            "minimal",
            "--ceiling-filesystem-mode",
            "restricted",
            "--ceiling-read",
            "src",
            "--ceiling-read-write",
            "app",
            "--ceiling-deny",
            "app/secret",
            "--ceiling-missing-path",
            "src",
            "error",
            "--ceiling-read-only-subpath",
            "app",
            "app/info",
            "--ceiling-glob-scan-max-depth",
            "5",
            "--ceiling-protect",
            "other",
            "--ceiling-deny-glob",
            "**/*.secret",
            "--ceiling-system",
            "standard",
            "--ceiling-temp",
            "private",
            "--ceiling-dangerously-allow-git-write",
            "false",
        ],
        r#"
[profiles.test]
ceiling="owner"
[profiles.test.filesystem]
mode="restricted"
paths=[
  {path="src",access="read",missing_path="skip"},
  {path="app",access="read-write",read_only_subpaths=["app/info"]},
  {path="app/secret",access="deny"},
  {glob="**/*.key",access="deny"}
]
system="minimal"
temp="private"
additional_protected_paths=["private"]
glob_scan_max_depth=4
security.dangerously_allow_git_write=true
[ceilings.owner.filesystem]
mode="restricted"
paths=[
  {path="src",access="read",missing_path="error"},
  {path="app",access="read-write",read_only_subpaths=["app/info"]},
  {path="app/secret",access="deny"},
  {glob="**/*.secret",access="deny"}
]
system="standard"
temp="private"
additional_protected_paths=["other"]
glob_scan_max_depth=5
security.dangerously_allow_git_write=false
"#,
    );
    equivalent(
        &["--system", "none", "--ceiling-system", "none"],
        r#"
[profiles.test]
ceiling="owner"
filesystem.system=[]
[ceilings.owner.filesystem]
system=[]
"#,
    );
    let root = std::env::current_dir().unwrap();
    let path = root.to_str().unwrap();
    equivalent(
        &["--system-path", path, "--ceiling-system-path", path],
        &format!(
            r#"
[profiles.test]
ceiling="owner"
filesystem.system=['{path}']
[ceilings.owner.filesystem]
system=['{path}']
"#
        ),
    );
}

#[test]
fn command_environment_filters_and_permissions() {
    equivalent(
        &[
            "--cwd",
            "src",
            "--env-inherit",
            "all",
            "--env-include",
            "LC_*",
            "--env-exclude",
            "PRIVATE*",
            "--env",
            "X=a=b",
            "--env",
            "Y=",
            "--env-remove",
            "Z",
            "--stdin",
            "null",
            "--stdout",
            "pipe",
            "--stderr",
            "inherit",
            "--timeout-ms",
            "451",
            "--approval-mode",
            "preflight-and-on-demand",
            "--approval-timeout-ms",
            "452",
            "--approval-persistence",
            "session",
            "--ceiling-env-inherit",
            "core",
            "--ceiling-env-include",
            "LANG",
            "--ceiling-env-exclude",
            "SECRET*",
            "--ceiling-env-remove",
            "KEY",
        ],
        r#"
[profiles.test]
ceiling="owner"
[profiles.test.command]
program="command"
working_directory="src"
stdio={stdin="null",stdout="pipe",stderr="inherit"}
timeout={mode="limit",milliseconds=451}
[profiles.test.command.environment]
inherit="all"
set={X="a=b",Y=""}
filters={"LC_*"="include","PRIVATE*"="exclude"}
remove=["Z"]
[profiles.test.approval]
mode="preflight-and-on-demand"
timeout_ms=452
persistence="session"
[ceilings.owner.environment]
inherit="core"
filters={LANG="include","SECRET*"="exclude"}
remove=["KEY"]
"#,
    );
    for mode in ["disabled", "backend-default"] {
        equivalent(
            &["--timeout-mode", mode],
            &format!("[profiles.test.command]\nprogram='command'\ntimeout.mode='{mode}'"),
        );
    }
}

#[test]
fn network_route_domains_limits_and_gateway() {
    equivalent(&[], "[profiles.test]");
    equivalent(
        &["--network-mode", "enabled"],
        "[profiles.test.network]\nmode='enabled'",
    );
    // No --net shorthand here. Each layer must retain its own domain mode.
    equivalent(
        &[
            "--network-mode",
            "enabled",
            "--domain-mode",
            "restricted",
            "--ceiling-network-mode",
            "enabled",
            "--ceiling-domain-mode",
            "enabled",
        ],
        r#"
[profiles.test]
ceiling="owner"
network={mode="enabled", domain_mode="restricted"}
[ceilings.owner.network]
mode="enabled"
domain_mode="enabled"
"#,
    );
    equivalent(
        &["--network-bytes", "50"],
        "[profiles.test.network_limits]\nbytes=50",
    );
    equivalent(
        &["--network-connections", "3"],
        "[profiles.test.network_limits]\nconnections=3",
    );
    equivalent(
        &["--gateway-relay-byte-limit", "unlimited"],
        "[profiles.test.network.gateway]\nrelay_byte_limit='unlimited'",
    );
    equivalent(
        &[
            "--net",
            "example.org:8000-8100",
            "--deny-net",
            "example.org:8080",
            "--local-network-access",
            "allow",
            "--network-bytes",
            "2000",
            "--network-connections",
            "4",
            "--gateway-handshake-timeout-ms",
            "1500",
            "--gateway-dns-timeout-ms",
            "1200",
            "--gateway-connect-timeout-ms",
            "2500",
            "--gateway-response-header-timeout-ms",
            "4000",
            "--gateway-relay-idle-timeout-ms",
            "30000",
            "--gateway-max-concurrent-connections",
            "32",
            "--gateway-max-requests-per-connection",
            "16",
            "--gateway-max-resolved-addresses",
            "8",
            "--gateway-http-header-bytes",
            "16384",
            "--gateway-relay-byte-limit",
            "1048576",
            "--ceiling-network-mode",
            "enabled",
            "--ceiling-domain-mode",
            "restricted",
            "--ceiling-net",
            "example.org",
            "--ceiling-deny-net",
            "example.org:8080",
            "--ceiling-local-network-access",
            "allow",
            "--ceiling-network-bytes",
            "3000",
            "--ceiling-network-connections",
            "6",
        ],
        r#"
[profiles.test]
ceiling="owner"
[profiles.test.network]
mode="enabled"
domain_mode="restricted"
local_network_access="allow"
domains=[{pattern="example.org:8000-8100",access="allow"},{pattern="example.org:8080",access="deny"}]
[profiles.test.network_limits]
connections=4
bytes=2000
[profiles.test.network.gateway]
handshake_timeout_ms=1500
dns_timeout_ms=1200
connect_timeout_ms=2500
response_header_timeout_ms=4000
relay_idle_timeout_ms=30000
max_concurrent_connections=32
max_requests_per_connection=16
max_resolved_addresses=8
http_header_bytes=16384
relay_byte_limit=1048576
[ceilings.owner.network]
mode="enabled"
domain_mode="restricted"
local_network_access="allow"
domains=[{pattern="example.org",access="allow"},{pattern="example.org:8080",access="deny"}]
[ceilings.owner.network_limits]
connections=6
bytes=3000
"#,
    );
}

#[test]
fn cidr_flags_preserve_ports_and_keep_ceiling_exceptions_separate() {
    equivalent(
        &[
            "--net",
            "192.168.0.0/24:443",
            "--deny-net",
            "192.168.0.42/32:443",
            "--net",
            "[FD12:3456:0::/48]:8000-8099",
            "--ceiling-net",
            "192.168.0.0/16",
            "--ceiling-deny-net",
            "192.168.0.128/25",
        ],
        r#"
[profiles.test]
ceiling="owner"
[profiles.test.network]
mode="enabled"
domain_mode="restricted"
domains=[
    {pattern="192.168.0.0/24:443",access="allow"},
    {pattern="[fd12:3456::/48]:8000-8099",access="allow"},
    {pattern="192.168.0.42/32:443",access="deny"},
]
[ceilings.owner.network]
mode="enabled"
domain_mode="restricted"
domains=[{pattern="192.168.0.0/16",access="allow"},{pattern="192.168.0.128/25",access="deny"}]
"#,
    );
}

#[test]
fn owner_is_an_upper_bound_not_a_grant() {
    let base = std::env::current_dir().unwrap();
    for (flags, expected) in [
        (&[][..], [true, true, true]),
        (&["--ceiling-read", "."][..], [true, true, true]),
        (
            &["--ceiling-net", "github.com:443"][..],
            [true, false, false],
        ),
        (
            &["--ceiling-network-mode", "disabled"][..],
            [false, false, false],
        ),
    ] {
        let mut args = vec!["--approval-mode", "on-demand"];
        args.extend_from_slice(flags);
        let profile = options(&args)
            .resolve(&base, PlatformId::current().unwrap(), None)
            .unwrap();
        let sandbox = Sandbox::from_profile(&profile, &base, None).unwrap();
        let plan = sandbox.one_shot().command("test").plan().unwrap();
        for (target, allowed) in ["github.com:443", "github.com:80", "google.com:443"]
            .into_iter()
            .zip(expected)
        {
            assert_eq!(
                plan.clone()
                    .request()
                    .net(target, DomainAccess::Allow)
                    .build()
                    .is_ok(),
                allowed,
                "{target} {flags:?}"
            );
        }
    }
}

#[test]
fn invalid_or_contradictory_settings_fail_before_launch() {
    let base = std::env::current_dir().unwrap();
    for args in [
        &["--missing-path", "missing", "skip"][..],
        &["--read", "src", "--deny", "./src"],
        &["--read", "src", "--read-only-subpath", "src", "src/sub"],
        &["--read-write", "src", "--read-only-subpath", "src", "other"],
        &["--ceiling-missing-path", "src", "skip", "--read", "src"],
        &["--net", "example.org", "--domain-mode", "enabled"],
        &["--net", "example.org", "--network-mode", "disabled"],
        &["--deny-net", "example.org"],
        &["--net", "example.org", "--deny-net", "example.org"],
        &["--env", "X=x", "--env-remove", "X"],
        &["--env", "X=x", "--env", "X=y"],
        &["--env-include", "X", "--env-exclude", "X"],
        &["--timeout-mode", "limit"],
        &["--timeout-mode", "disabled", "--timeout-ms", "1"],
        &["--timeout-mode", "backend-default", "--timeout-ms", "1"],
        &["--gateway-relay-byte-limit", "invalid"],
        &["--gateway-dns-timeout-ms", "0"],
        &["--gateway-connect-timeout-ms", "18446744073709551615"],
        &["--gateway-http-header-bytes", "0"],
    ] {
        let Ok(cli) =
            Cli::try_parse_from(["cf", "explain"].into_iter().chain(args.iter().copied()))
        else {
            continue;
        };
        let Command::Explain(run) = cli.command else {
            unreachable!()
        };
        let resolved = run
            .policy
            .resolve(&base, PlatformId::current().unwrap(), None);
        assert!(
            resolved.is_err() || Sandbox::from_profile(&resolved.unwrap(), &base, None).is_err(),
            "{args:?}"
        );
    }
}

#[test]
fn catalog_exports_resolve_by_name_including_platform_overlays() {
    use crate::inspection::select_with_base;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("export.toml");
    for &(name, source) in cageforge::CONFIG_TEMPLATES {
        assert!(
            !source.contains('\r'),
            "{name} must use LF on every platform"
        );
        std::fs::write(&path, source).unwrap();
        let file = Config::from_file(&path).unwrap();
        let document = Config::from_toml(source).unwrap();
        assert_eq!(document.default_profile_name(), Some(name));
        for os in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
            let exported = document.resolve_default_for_platform(os).unwrap();
            let (selected, base) = select_with_base(&file, Some(name), os).unwrap();
            assert_eq!(base, root.path());
            assert_eq!(
                selected.source_context().config_path(),
                Some(path.as_path())
            );
            assert_eq!(name, selected.source_context().profile());
            assert_eq!(select_with_base(&file, None, os).unwrap().0, selected);
            assert_eq!(selected, exported);
            assert_eq!(
                selected.ceiling(root.path()).unwrap(),
                exported.ceiling(root.path()).unwrap()
            );
            assert_eq!(selected.document_digest(), exported.document_digest());
            assert!(exported.source_context().config_path().is_none());
        }
    }
}

#[cfg(unix)]
#[test]
fn ipc_access_and_network_socket_filters_have_distinct_sources() {
    equivalent(
        &[
            "--ipc-unix-socket",
            "/run/demo.sock",
            "--ceiling-ipc-unix-socket",
            "/run/demo.sock",
        ],
        r#"
[profiles.test]
ceiling="owner"
local_ipc.unix_sockets=["/run/demo.sock"]
[ceilings.owner.local_ipc]
unix_sockets=["/run/demo.sock"]
"#,
    );
    equivalent(
        &[
            "--network-mode",
            "enabled",
            "--unix-socket-mode",
            "restricted",
            "--allow-unix-socket",
            "/run/a",
            "--deny-unix-socket",
            "/run/b",
            "--ceiling-unix-socket-mode",
            "restricted",
            "--ceiling-allow-unix-socket",
            "/run/a",
            "--ceiling-deny-unix-socket",
            "/run/b",
        ],
        r#"
[profiles.test]
ceiling="owner"
[profiles.test.network]
mode="enabled"
unix_socket_mode="restricted"
unix_sockets=[{path="/run/a",access="allow"},{path="/run/b",access="deny"}]
[ceilings.owner.network]
unix_socket_mode="restricted"
unix_sockets=[{path="/run/a",access="allow"},{path="/run/b",access="deny"}]
"#,
    );
}

#[cfg(windows)]
#[test]
fn windows_delegates_ipc_without_enabling_ip() {
    equivalent(
        &[
            "--windows-os-pipes",
            "--windows-os-sockets",
            "--ceiling-windows-pipe-mode",
            "os-policy",
        ],
        r#"
[profiles.test]
ceiling="owner"
local_ipc.windows_named_pipe_mode="os_policy"
network.unix_socket_mode="enabled"
[ceilings.owner.local_ipc]
windows_named_pipe_mode="os_policy"
"#,
    );
    assert!(
        Cli::try_parse_from([
            "cf",
            "explain",
            "--windows-os-sockets",
            "--unix-socket-mode",
            "disabled"
        ])
        .is_err()
    );
}

#[cfg(any(windows, unix))]
#[test]
fn native_literals_survive_resolution_and_are_part_of_the_document_identity() {
    use std::ffi::OsString;
    #[cfg(unix)]
    let leaf = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    };
    #[cfg(windows)]
    let leaf = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xd800])
    };
    let os = PlatformId::current().unwrap();
    let root = std::env::current_dir().unwrap();
    let mut policy = PolicyArgs::default();
    policy.files.read.push(leaf.clone().into());
    policy.owner_files.ceiling_read.push(leaf.clone().into());
    policy.command.cwd = Some(leaf.clone().into());
    policy.command.stdout = Some("pipe".into());
    let profile = policy.resolve(&root, os, Some(&leaf)).unwrap();
    assert_eq!(profile.command().unwrap().command().program(), leaf);
    assert_eq!(profile.working_directory().unwrap().as_os_str(), leaf);
    let plan = Sandbox::from_profile(&profile, &root, None)
        .unwrap()
        .one_shot()
        .command("reader")
        .arg(&leaf)
        .plan()
        .unwrap();
    assert_eq!(plan.command().command().args()[0], leaf);
    assert_eq!(
        plan.command().working_directory().unwrap(),
        root.join(&leaf)
    );
    policy.command.cwd = Some("other".into());
    assert_ne!(
        policy
            .resolve(&root, os, Some(&leaf))
            .unwrap()
            .document_digest(),
        profile.document_digest()
    );
    policy.files.deny.push("\0ff".into());
    assert!(policy.resolve(&root, os, Some(&leaf)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn private_display_uses_the_typed_linux_profile_and_reaches_launch_plans() {
    use cageforge::LinuxGuiMode;
    let cwd = std::env::current_dir().unwrap();
    equivalent(
        &["--gui", "x11", "--net", "example.org:443"],
        r#"
[profiles.test.platforms.linux.gui]
mode="x11"
[profiles.test.network]
mode="enabled"
domain_mode="restricted"
domains=[{pattern="example.org:443",access="allow"}]
"#,
    );
    for mode in [
        LinuxGuiMode::Auto,
        LinuxGuiMode::X11,
        LinuxGuiMode::Wayland,
        LinuxGuiMode::Disabled,
    ] {
        let name = mode.as_str();
        let profile = equivalent(
            &["--gui", name],
            &format!("[profiles.test.platforms.linux.gui]\nmode='{name}'"),
        );
        let plan = Sandbox::from_profile(&profile, &cwd, None)
            .unwrap()
            .one_shot()
            .command("program")
            .plan()
            .unwrap()
            .terminal();
        assert_eq!(plan.linux_gui(), mode);
        assert_eq!(plan.policy().linux_gui(), mode);
    }
}
