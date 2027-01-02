// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

use cageforge::{Config, ConfigError, PlatformId, ProfileInputs, RunError};
use cageforge_bindings_core::{profile_base, resolve_profile};

const SOURCE: &str = include_str!("fixtures/profile-selection.toml");

#[test]
fn linux_display_mode_only_applies_to_linux_and_can_be_switched_off() {
    use cageforge::LinuxGuiMode::{Disabled, Wayland};

    let config = Config::from_toml(include_str!("fixtures/linux-gui.toml")).unwrap();
    for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let desktop = config.resolve_default_for_platform(platform).unwrap();
        let console = config.resolve_for_platform("console", platform).unwrap();
        let online = config.resolve_for_platform("online", platform).unwrap();
        let expected = if platform == PlatformId::Linux {
            Wayland
        } else {
            Disabled
        };
        assert_eq!(desktop.policy().linux_gui(), expected);
        assert_eq!(console.policy().linux_gui(), Disabled);
        assert_eq!(online.policy().linux_gui(), expected);
        if platform == PlatformId::Linux {
            assert_eq!(
                online.policy().network().mode(),
                cageforge::NetworkMode::Enabled
            );
            let direct = config.resolve_for_platform("direct", platform).unwrap_err();
            assert_eq!(
                direct.diagnostic_report().code,
                "linux_gui_network_conflict"
            );
        } else {
            assert_eq!(online.policy().network(), desktop.policy().network());
            config.resolve_for_platform("direct", platform).unwrap();
        }
    }
}

#[test]
fn adapter_profile_choices_bind_only_the_selected_directory() {
    let root = tempfile::tempdir().unwrap();
    let document = root.path().join("document");
    let host = root.path().join("host");
    let minimal = root.path().join("runtime");
    fs::create_dir(&minimal).unwrap();
    for directory in [&document, &host] {
        fs::create_dir_all(directory.join("app/command")).unwrap();
        fs::create_dir(directory.join("app/readonly")).unwrap();
    }
    let file = document.join("profile.toml");
    fs::write(&file, SOURCE).unwrap();
    let disk = Config::from_file_reported(&file).unwrap();
    let memory = Config::from_toml_reported(SOURCE).unwrap();
    // Empty names select the default only at the Python and JVM boundary.
    assert!(
        memory
            .resolve_for_platform("", PlatformId::current().unwrap())
            .is_err()
    );
    for row in include_str!("fixtures/profile-selection.tsv")
        .lines()
        .skip(1)
    {
        let cells = row.split('\t').collect::<Vec<_>>();
        let [name, description, connections, timeout] = cells.as_slice() else {
            panic!("invalid profile decision {row}");
        };
        let name = match *name {
            "<omitted>" => None,
            "<empty>" => Some(""),
            name => Some(name),
        };
        for (config, explicit, expected) in [
            (&disk, None, &document),
            (&disk, Some(host.as_path()), &host),
            (&memory, Some(host.as_path()), &host),
        ] {
            let profile = resolve_profile(config, name).unwrap();
            assert_eq!(profile.description(), Some(*description));
            assert_eq!(
                profile.network_gateway().dns_timeout().as_millis(),
                timeout.parse::<u128>().unwrap()
            );
            let base = profile_base(config, &profile, explicit).unwrap();
            assert_eq!(&base, expected);
            let inputs = ProfileInputs::resolve(&profile, &base, Some(&minimal)).unwrap();
            assert_eq!(
                inputs.network_limits().connections.unwrap().get(),
                connections.parse::<u32>().unwrap()
            );
            assert_eq!(
                inputs.context().current_directory(),
                Some(expected.as_path())
            );
            assert!(inputs.context().minimal_paths().contains(&minimal));
        }
    }
    let profile = resolve_profile(&memory, None).unwrap();
    assert!(matches!(
        profile_base(&memory, &profile, None),
        Err(RunError::MissingBase)
    ));
    assert!(profile_base(&disk, &profile, Some(Path::new("relative"))).is_err());
    let absolute = Config::from_toml("[profiles.plain]").unwrap();
    let profile = resolve_profile(&absolute, Some("plain")).unwrap();
    assert_eq!(
        profile_base(&absolute, &profile, None).unwrap(),
        std::env::current_dir().unwrap()
    );
}

#[test]
fn selection_failures_preserve_the_source_and_never_pick_the_first_name() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("profiles.toml");
    let without_default = SOURCE.split_once('\n').unwrap().1;
    fs::write(&file, without_default).unwrap();
    let config = Config::from_file_reported(&file).unwrap();
    for name in [None, Some("")] {
        let failure = resolve_profile(&config, name).err().unwrap();
        assert!(matches!(
            failure.error(),
            ConfigError::NoDefaultProfile { .. }
        ));
        assert_eq!(
            failure.error().context().unwrap().config_path.as_ref(),
            Some(&file)
        );
    }
    assert!(resolve_profile(&config, Some("reader")).is_ok());
    for (document, name) in [
        (SOURCE.to_owned(), "missing"),
        (
            SOURCE.replace("inherits = [\"reader\"]", "inherits = [\"missing\"]"),
            "alternate",
        ),
    ] {
        fs::write(&file, document).unwrap();
        let config = Config::from_file_reported(&file).unwrap();
        let failure = resolve_profile(&config, Some(name)).err().unwrap();
        assert!(matches!(
            failure.error(),
            ConfigError::UnknownProfile { .. }
        ));
        let context = failure.error().context().unwrap();
        assert_eq!(context.config_path.as_ref(), Some(&file));
        assert_eq!(context.platform, Some(PlatformId::current().unwrap()));
    }
    fs::write(
        &file,
        SOURCE.replace("backend = \"acl\"", "backend = \"unknown\""),
    )
    .unwrap();
    let failure = Config::from_file_reported(&file).err().unwrap();
    let context = failure.error().context().unwrap();
    assert_eq!(context.config_path.as_ref(), Some(&file));
    assert!(context.location.is_some());
}

#[cfg(target_os = "windows")]
#[test]
fn stale_binding_snapshots_match_verification_without_repair() {
    use cageforge::{
        BackendDiagnostic, WindowsBackendMode, WindowsSetup, WindowsSetupConfig,
        WindowsSetupStaleReason, WindowsSetupStatus,
    };
    use cageforge_bindings_core::BindingWindowsSetupStatus;

    // Only this test directory is used. No installed accounts or helpers are needed.
    let temp = tempfile::tempdir().unwrap();
    let config = WindowsSetupConfig::new()
        .with_state_directory(temp.path())
        .unwrap();
    let setup = WindowsSetup::new(config);
    let directory = setup.state_directory().unwrap();
    fs::create_dir(&directory).unwrap();
    let path = directory.join("setup.json");
    let mut marker = serde_json::json!({
        "version": 0, "owner_sid": "test-owner", "backends": "acl", "accounts": null,
        "proxy_ports": [], "firewall_policy_id": "", "wfp_provider_id": "",
        "setup_helper_sha256": "", "command_runner_sha256": "", "credential_sha256": ""
    });

    // Resolve one mismatch at a time. ACL without its account identities is stale.
    for reason in ["version", "owner", "account_identity"] {
        let bytes = serde_json::to_vec(&marker).unwrap();
        fs::write(&path, &bytes).unwrap();
        let status =
            BindingWindowsSetupStatus::read(&setup, WindowsBackendMode::Acl, false).unwrap();
        assert_eq!(status.state, "stale");
        assert_eq!(status.stale_reason, Some(reason));
        assert!(status.requires_setup && status.installed_backends.is_empty());
        assert_eq!(status.install_target, None);
        let report = setup.verify().unwrap_err().diagnostic_report();
        assert_eq!(report.code, format!("windows_setup_{reason}_mismatch"));
        assert!(status.hint.is_some());
        assert_eq!(status.hint, BindingWindowsSetupStatus::stale_hint(&report));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let WindowsSetupStatus::Stale { reason, .. } = setup.status().unwrap() else {
            panic!("stale setup changed during verification");
        };
        match reason {
            WindowsSetupStaleReason::Version { expected, .. } => {
                marker["version"] = expected.into()
            }
            WindowsSetupStaleReason::Owner { expected, .. } => {
                marker["owner_sid"] = expected.into()
            }
            WindowsSetupStaleReason::AccountIdentity => {}
            WindowsSetupStaleReason::LegacyAcl => panic!("explicit ACL is not a legacy marker"),
        }
    }
    for invalid in [serde_json::Value::Null, serde_json::json!("unknown")] {
        marker["backends"] = invalid;
        fs::write(&path, serde_json::to_vec(&marker).unwrap()).unwrap();
        assert!(matches!(
            setup.status(),
            Err(cageforge::WindowsSetupError::StateDecode { .. })
        ));
        assert!(matches!(
            setup.install_for(cageforge::WindowsSetupTarget::Acl),
            Err(cageforge::WindowsSetupError::StateDecode { .. })
        ));
        assert_eq!(
            fs::read(&path).unwrap(),
            serde_json::to_vec(&marker).unwrap()
        );
    }
}
