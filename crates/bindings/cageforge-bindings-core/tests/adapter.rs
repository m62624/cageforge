// SPDX-License-Identifier: Apache-2.0

#[cfg(target_os = "windows")]
#[test]
fn stale_binding_snapshots_match_verification_without_repair() {
    use cageforge::{
        BackendDiagnostic, WindowsBackendMode, WindowsSetup, WindowsSetupConfig,
        WindowsSetupStaleReason, WindowsSetupStatus,
    };
    use cageforge_bindings_core::BindingWindowsSetupStatus;
    use std::fs;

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
