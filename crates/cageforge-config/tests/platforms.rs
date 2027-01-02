// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "parser")]

use cageforge_config::{Config, ConfigError};
use cageforge_permissions::PlatformId;
use cageforge_permissions::{ApprovalPersistence, PermissionMode};

#[test]
fn one_document_selects_the_named_platform_overlay() {
    let config = Config::from_toml(
        r#"
default_profile = "tool"

[profiles.tool]
description = "portable"

[profiles.tool.platforms.linux]
description = "linux"

[profiles.tool.platforms.macos]
description = "macos"

[profiles.tool.platforms.windows]
description = "windows"
"#,
    )
    .expect("platform profile should parse");

    assert_eq!(
        config
            .resolve_for_platform("tool", PlatformId::Linux)
            .unwrap()
            .description(),
        Some("linux")
    );
    assert_eq!(
        config
            .resolve_for_platform("tool", PlatformId::Macos)
            .unwrap()
            .description(),
        Some("macos")
    );
    assert_eq!(
        config
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap()
            .description(),
        Some("windows")
    );
    assert_eq!(
        config.resolve("tool").unwrap().description(),
        Some("portable")
    );
}

#[test]
fn platform_overlays_inherit_and_child_values_win() {
    let config = Config::from_toml(
        r#"
[profiles.parent.platforms.linux]
description = "parent-linux"

[profiles.child]
inherits = ["parent"]

[profiles.child.platforms.linux]
description = "child-linux"
"#,
    )
    .expect("inherited platform profile should parse");

    assert_eq!(
        config
            .resolve_for_platform("child", PlatformId::Linux)
            .unwrap()
            .description(),
        Some("child-linux")
    );
}

#[test]
fn approval_settings_are_typed_and_platform_overridable() {
    let config = Config::from_toml(
        r#"
default_profile = "tool"

[profiles.tool]

[profiles.tool.approval]
mode = "preflight"
timeout_ms = 5000
on_timeout = "deny"
persistence = "persistent"

[profiles.tool.platforms.windows.approval]
mode = "disabled"
"#,
    )
    .unwrap();

    assert_eq!(
        config
            .resolve_default_for_platform(PlatformId::Linux)
            .unwrap()
            .approval()
            .mode(),
        PermissionMode::Preflight
    );
    assert_eq!(
        config
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap()
            .approval()
            .mode(),
        PermissionMode::Disabled
    );
}

#[test]
fn permission_inheritance_example_merges_approval_fields_before_platform_overlay() {
    let source = include_str!("../examples/permission-inheritance.toml");
    let config = Config::from_toml(source).expect("permission inheritance example");
    let linux = config
        .resolve_default_for_platform(PlatformId::Linux)
        .expect("Linux approval profile");
    assert_eq!(linux.approval().mode(), PermissionMode::Preflight);
    assert_eq!(linux.approval().timeout_ms(), 3000);
    assert_eq!(
        linux.approval().on_timeout(),
        cageforge_config::ApprovalTimeoutAction::Deny
    );
    assert_eq!(linux.approval().persistence(), ApprovalPersistence::Session);

    let windows = config
        .resolve_default_for_platform(PlatformId::Windows)
        .expect("Windows approval overlay");
    assert_eq!(windows.approval().mode(), PermissionMode::Disabled);
    assert_eq!(windows.approval().timeout_ms(), 3000);
    assert_eq!(
        windows.approval().persistence(),
        ApprovalPersistence::Session
    );
    assert_eq!(
        windows.policy().filesystem().entries()[1].access(),
        cageforge_policy::Access::ReadWrite
    );
}

#[test]
fn unknown_platform_names_are_rejected() {
    let error =
        Config::from_toml("[profiles.tool.platforms.freebsd]\ndescription = \"unsupported\"\n")
            .expect_err("unknown platform must not become an arbitrary string");
    assert!(error.to_string().contains("invalid TOML"));
}

#[test]
fn windows_pipe_list_is_rejected_only_when_resolving_for_windows() {
    let config = Config::from_toml(
        r#"
default_profile = "tool"

[profiles.tool.platforms.linux.local_ipc]
unix_sockets = ["/run/linux-service.sock"]

[profiles.tool.platforms.macos.local_ipc]
unix_sockets = ["/var/run/macos-service.sock"]

[profiles.tool.platforms.windows.local_ipc]
named_pipes = ["\\\\.\\pipe\\windows-service"]
"#,
    )
    .expect("local IPC configuration");

    let linux = config
        .resolve_default_for_platform(PlatformId::Linux)
        .expect("Linux profile");
    assert_eq!(
        linux.policy().network().mode(),
        cageforge_policy::NetworkMode::Disabled
    );
    assert_eq!(linux.policy().network().local_ipc().len(), 1);
    assert!(
        linux.policy().network().local_ipc()[0]
            .endpoint()
            .unix_path()
            .is_some()
    );

    let macos = config
        .resolve_default_for_platform(PlatformId::Macos)
        .unwrap();
    assert!(
        macos.policy().network().local_ipc()[0]
            .endpoint()
            .unix_path()
            .is_some()
    );
    let error = config
        .resolve_default_for_platform(PlatformId::Windows)
        .unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidValue { field, .. } if field == "local_ipc.named_pipes")
    );
    let report = error.diagnostic_report();
    assert!(
        report
            .render_human()
            .contains("Windows profiles do not support named_pipes lists")
    );
    assert!(report.message.contains("os_policy"));
}

#[test]
fn platform_overlays_reject_obsolete_runtime_grants_instead_of_ignoring_them() {
    for profile in ["profiles.tool", "profiles.tool.platforms.macos"] {
        let source = format!("[{profile}.runtime]\nexecutable_roots = ['/opt/sdk']");
        let error = Config::from_toml(&source).expect_err("unknown profile section");
        assert!(error.to_string().contains("runtime"), "{error}");
    }
}

#[test]
fn windows_overlay_merges_use_windows_identity_on_a_non_windows_host() {
    let config = Config::from_toml(
        r#"
default_profile = "child"

[profiles.base.platforms.windows.filesystem]
paths = [{path = "Runtime/bin", access = "read"}]

[profiles.child]
inherits = ["base"]

[profiles.child.platforms.windows.filesystem]
paths = [{path = "runtime/bin", access = "deny"}]
"#,
    )
    .expect("portable Windows overlay should parse");

    let resolved = config
        .resolve_default_for_platform(PlatformId::Windows)
        .expect("Windows overlay should resolve");
    let entries = resolved.policy().filesystem().entries();
    assert_eq!(entries.len(), 2, "system and one merged path");
    assert_eq!(entries[1].access(), cageforge_config::Access::Deny);
}

#[test]
fn windows_pipe_mode_is_explicit_and_scoped_to_the_target() {
    use cageforge_policy::WindowsNamedPipeMode::{OsPolicy, Strict};
    let source =
        "[profiles.tool.platforms.windows.local_ipc]\nwindows_named_pipe_mode = \"os_policy\"\n";
    let config = Config::from_toml(source).unwrap();
    for (platform, expected) in [
        (PlatformId::Windows, OsPolicy),
        (PlatformId::Linux, Strict),
        (PlatformId::Macos, Strict),
    ] {
        let profile = config.resolve_for_platform("tool", platform).unwrap();
        assert_eq!(
            profile.policy().network().windows_named_pipe_mode(),
            expected
        );
    }
    for list in ["[]", r#"['\\.\pipe\example']"#] {
        let conflict = Config::from_toml(&format!("{source}named_pipes = {list}")).unwrap();
        assert!(
            conflict
                .resolve_for_platform("tool", PlatformId::Windows)
                .is_err()
        );
    }
    for list in ["[]", r#"['\\.\pipe\example']"#] {
        let config = Config::from_toml(&format!(
            "[profiles.base.platforms.windows.local_ipc]\nnamed_pipes = {list}\n[profiles.tool]\ninherits = [\"base\"]"
        )).unwrap();
        assert!(
            config
                .resolve_for_platform("tool", PlatformId::Windows)
                .is_err()
        );
        for platform in [PlatformId::Linux, PlatformId::Macos] {
            assert!(config.resolve_for_platform("tool", platform).is_ok());
        }
    }
    assert!(Config::from_toml(&source.replace("os_policy", "automatic")).is_err());
}

#[test]
fn windows_backend_selection_is_inherited_and_can_be_reset() {
    use cageforge_policy::WindowsBackendMode::{Acl, Auto, Mxc};
    let source = r#"
[profiles.parent.platforms.windows]
backend = "acl"

[profiles.inherited]
inherits = ["parent"]

[profiles.child]
inherits = ["parent"]
[profiles.child.platforms.windows]
backend = "mxc"

[profiles.reset]
inherits = ["child"]
[profiles.reset.platforms.windows]
backend = "auto"
"#;
    let config = Config::from_toml(source).unwrap();
    for (name, expected) in [("inherited", Acl), ("child", Mxc), ("reset", Auto)] {
        assert_eq!(
            config
                .resolve_for_platform(name, PlatformId::Windows)
                .unwrap()
                .windows_backend(),
            expected
        );
        assert_eq!(
            config
                .resolve_for_platform(name, PlatformId::Macos)
                .unwrap()
                .windows_backend(),
            Auto
        );
    }
    assert!(Config::from_toml(&source.replace("mxc", "unknown")).is_err());
}

#[test]
fn platform_file_command_network_and_local_ipc_are_selected_together() {
    use cageforge_config::{Access, DomainAccess, NetworkMode};

    let profiles = Config::from_toml(
        r#"
        default_profile = "read"
        [profiles.read]
        command.program = "portable"
        local_ipc.unix_sockets = ["/run/cageforge-demo.sock"]
        [profiles.read.platforms.linux]
        filesystem.paths = [{path = "logs", access = "read"}]
        command.program = "native"
        network.mode = "enabled"
    "#,
    )
    .unwrap();
    let common = profiles.resolve_default().unwrap();
    let linux = profiles
        .resolve_default_for_platform(PlatformId::Linux)
        .unwrap();
    assert_eq!(common.command().unwrap().command().program(), "portable");
    assert_eq!(linux.command().unwrap().command().program(), "native");
    assert_eq!(common.policy().filesystem().entries().len(), 1);
    assert_eq!(
        linux.policy().filesystem().entries()[1].access(),
        Access::Read
    );
    assert_eq!(common.policy().network().mode(), NetworkMode::Disabled);
    assert_eq!(linux.policy().network().mode(), NetworkMode::Enabled);
    for policy in [common.policy().network(), linux.policy().network()] {
        assert_eq!(policy.local_ipc().len(), 1);
        let rule = &policy.local_ipc()[0];
        assert_eq!(rule.access(), DomainAccess::Allow);
        assert_eq!(
            rule.endpoint().unix_path(),
            Some(std::path::Path::new("/run/cageforge-demo.sock"))
        );
    }
}

#[test]
fn linux_display_selection_is_scoped_inherited_and_can_be_disabled() {
    use cageforge_config::{Access, LinuxGuiMode, NetworkMode, WindowsBackendMode};

    let source = r#"
default_profile = "child"
[profiles.base]
filesystem.paths = [{path = "private", access = "deny"}]
network.mode = "disabled"
[profiles.base.platforms.linux.gui]
mode = "auto"
[profiles.base.platforms.macos]
filesystem.paths = [{path = "manual", access = "read"}]
[profiles.base.platforms.windows]
backend = "acl"

[profiles.child]
inherits = ["base"]

[profiles.override]
inherits = ["child"]
[profiles.override.platforms.linux.gui]
mode = "wayland"

[profiles.x11]
inherits = ["override"]
[profiles.x11.platforms.linux.gui]
mode = "x11"

[profiles.reset]
inherits = ["x11"]
[profiles.reset.platforms.linux.gui]
mode = "disabled"

[profiles.plain]
"#;
    let config = Config::from_toml(source).unwrap();
    assert_eq!(
        config.resolve_default().unwrap().policy().linux_gui(),
        LinuxGuiMode::Disabled
    );
    for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let selected = config.resolve_default_for_platform(platform).unwrap();
        assert_eq!(
            selected,
            config.resolve_for_platform("child", platform).unwrap()
        );
        assert_eq!(
            selected.windows_backend(),
            if platform == PlatformId::Windows {
                WindowsBackendMode::Acl
            } else {
                WindowsBackendMode::Auto
            }
        );
        for (name, linux) in [
            ("base", LinuxGuiMode::Auto),
            ("child", LinuxGuiMode::Auto),
            ("override", LinuxGuiMode::Wayland),
            ("x11", LinuxGuiMode::X11),
            ("reset", LinuxGuiMode::Disabled),
            ("plain", LinuxGuiMode::Disabled),
        ] {
            let profile = config.resolve_for_platform(name, platform).unwrap();
            let location = profile.source_context().field_location("gui.mode");
            if platform == PlatformId::Linux && name != "plain" {
                let line = source.lines().nth(location.unwrap().line - 1).unwrap();
                assert_eq!(line, format!("mode = \"{}\"", linux.as_str()));
            } else {
                assert_eq!(location, None);
            }
            let policy = profile.policy();
            assert_eq!(
                policy.linux_gui(),
                if platform == PlatformId::Linux {
                    linux
                } else {
                    LinuxGuiMode::Disabled
                }
            );
            assert_eq!(policy.network().mode(), NetworkMode::Disabled);
            if name != "plain" {
                let files = policy.filesystem().entries();
                assert_eq!(
                    files.len(),
                    if platform == PlatformId::Macos { 3 } else { 2 }
                );
                assert_eq!(files[1].access(), Access::Deny);
            }
        }
    }
}

#[test]
fn linux_gui_requires_a_valid_linux_overlay_in_the_parser_and_schema() {
    let schema: serde_json::Value =
        serde_json::from_str(&cageforge_config::config_schema_json().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for (section, contents) in [
        ("profiles.demo.gui", "mode = 'auto'"),
        ("profiles.demo.platforms.macos.gui", "mode = 'auto'"),
        ("profiles.demo.platforms.windows.gui", "mode = 'disabled'"),
        ("profiles.demo.platforms.linux.gui", "mode = 'host'"),
        (
            "profiles.demo.platforms.linux.gui",
            "mode = 'x11'\nextra = true",
        ),
        ("profiles.demo.platforms.linux.gui", ""),
        ("profiles.demo.platforms.linux.gu", "mode = 'auto'"),
        ("profiles.demo.platforms.unknown.gui", "mode = 'auto'"),
        ("ceilings.owner.platforms.linux.gui", "mode = 'auto'"),
    ] {
        let text = format!("[{section}]\n{contents}\n");
        let err = Config::from_toml(&text).unwrap_err();
        assert!(err.diagnostic().location().is_some(), "{text}: {err:?}");
        let value = serde_json::to_value(toml::from_str::<toml::Value>(&text).unwrap()).unwrap();
        assert!(!validator.is_valid(&value), "{text}");
    }
    let duplicate = "[profiles.demo.platforms.linux.gui]\nmode='auto'\nmode='x11'";
    assert!(
        Config::from_toml(duplicate)
            .unwrap_err()
            .diagnostic()
            .location()
            .is_some()
    );
}

#[test]
fn linux_private_display_with_proxy_is_scoped_to_the_linux_overlay() {
    use cageforge_config::{DomainAccess, DomainMode, LinuxGuiMode, NetworkMode};

    let source = concat!(
        include_str!("../examples/linux-desktop.toml"),
        r#"
[profiles.desktop.platforms.linux.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.org:443", access = "allow" }]
"#
    );
    let config = Config::from_toml(source).unwrap();
    let linux = config
        .resolve_default_for_platform(PlatformId::Linux)
        .unwrap();
    let network = linux.policy().network();
    assert_eq!(linux.policy().linux_gui(), LinuxGuiMode::Auto);
    assert_eq!(network.mode(), NetworkMode::Enabled);
    assert_eq!(network.domain_mode(), DomainMode::Restricted);
    assert_eq!(network.domains().len(), 1);
    assert_eq!(network.domains()[0].pattern(), "example.org:443");
    assert_eq!(network.domains()[0].access(), DomainAccess::Allow);
    for platform in [PlatformId::Macos, PlatformId::Windows] {
        let other = config.resolve_default_for_platform(platform).unwrap();
        assert_eq!(other.policy().linux_gui(), LinuxGuiMode::Disabled);
        assert_eq!(other.policy().network().mode(), NetworkMode::Disabled);
    }
}

#[test]
fn gui_conflicts_are_checked_after_resolving_the_chosen_platform() {
    use cageforge_config::PolicyError;

    for (policy, network) in [
        (
            "network.mode = 'enabled'\nnetwork.local_network_access = 'allow'",
            true,
        ),
        ("local_ipc.unix_sockets = ['/run/example.sock']", false),
        (
            "network.mode = 'enabled'\nlocal_ipc.unix_sockets = ['/run/example.sock']",
            false,
        ),
    ] {
        let text = format!(
            "[profiles.parent.platforms.linux.gui]\nmode='auto'\n[profiles.child]\ninherits=['parent']\n{policy}"
        );
        let config = Config::from_toml(&text).unwrap();
        let error = config
            .resolve_for_platform("child", PlatformId::Linux)
            .unwrap_err();
        assert_eq!(error.diagnostic().field(), Some("gui.mode"));
        assert_eq!(error.diagnostic().location().unwrap().line, 2);
        match error {
            ConfigError::Policy {
                source: PolicyError::LinuxGuiNetworkConflict,
                ..
            } => assert!(network),
            ConfigError::Policy {
                source: PolicyError::LinuxGuiIpcConflict,
                ..
            } => assert!(!network),
            other => panic!("wrong error: {other:?}"),
        }
        #[cfg(unix)]
        config
            .resolve_for_platform("child", PlatformId::Macos)
            .unwrap();
    }
}
