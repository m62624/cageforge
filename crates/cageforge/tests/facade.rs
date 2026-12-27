// SPDX-License-Identifier: Apache-2.0

use cageforge::{CommandSpec, SandboxPolicy};

#[test]
fn portable_types_and_facade_traits_are_available_from_the_root_crate() {
    let command = CommandSpec::new("cargo").expect("valid command");
    let _policy = SandboxPolicy::workspace();
    let _gateway_config = cageforge::GatewayConfig::new();
    assert_eq!(command.program(), "cargo");
}

#[test]
fn native_diagnostic_metadata_uses_the_host_platform_code() {
    let error = std::io::Error::other("native test error");
    let metadata = cageforge::native_diagnostic_metadata(&error);
    #[cfg(target_os = "linux")]
    assert_eq!(metadata.code(), "linux_native_error");
    #[cfg(target_os = "windows")]
    assert_eq!(metadata.code(), "windows_native_error");
    #[cfg(target_os = "macos")]
    assert_eq!(metadata.code(), "macos_native_error");
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    assert_eq!(metadata.code(), "native_error");
    assert_eq!(metadata.field(), None);
}

#[cfg(feature = "config")]
#[test]
fn config_diagnostic_helper_combines_backend_and_toml_context() {
    let config = cageforge::Config::from_toml("default_profile = \"safe\"\n\n[profiles.safe]\n")
        .expect("valid profile");
    let profile = config.resolve("safe").expect("profile resolves");
    let error = std::io::Error::other("native test error");

    let diagnostic = cageforge::config_diagnostic_for_runtime_failure(
        profile.source_context(),
        Some("/bin/tool --worker"),
        &error,
    );

    assert_eq!(diagnostic.profile(), Some("safe"));
    assert_eq!(diagnostic.command(), Some("/bin/tool --worker"));
    assert!(diagnostic.location().is_some());
    assert_eq!(diagnostic.message(), "native test error");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_native_diagnostic_metadata_preserves_runtime_fields() {
    use cageforge::BackendDiagnostic;
    use std::path::PathBuf;

    let direct = cageforge::MacosFilesystemError::ProgramRequiresRead {
        path: PathBuf::from("/opt/tool/bin/runner"),
    };
    assert_eq!(
        direct.diagnostic_metadata().code(),
        "macos_program_requires_read"
    );

    let cases: &[(Box<dyn std::error::Error>, &str, Option<&str>)] = &[
        (
            Box::new(cageforge::MacosFilesystemError::ProgramRequiresRead {
                path: PathBuf::from("/opt/tool/bin/runner"),
            }),
            "macos_program_requires_read",
            Some("command.program"),
        ),
        (
            Box::new(
                cageforge::MacosFilesystemError::ProgramRequiresExecutableRoot {
                    path: PathBuf::from("/opt/tool/bin/runner"),
                },
            ),
            "macos_program_requires_executable_root",
            Some("runtime.executable_roots"),
        ),
        (
            Box::new(cageforge::MacosFilesystemError::ExecutableRootMissing {
                path: PathBuf::from("/opt/tool/runtime"),
            }),
            "macos_invalid_executable_root",
            Some("runtime.executable_roots"),
        ),
        (
            Box::new(
                cageforge::MacosFilesystemError::ExecutableRootNotDirectory {
                    path: PathBuf::from("/opt/tool/runtime"),
                },
            ),
            "macos_invalid_executable_root",
            Some("runtime.executable_roots"),
        ),
        (
            Box::new(cageforge::MacosFilesystemError::ExecutableRootNotReadable {
                path: PathBuf::from("/opt/tool/runtime"),
            }),
            "macos_invalid_executable_root",
            Some("runtime.executable_roots"),
        ),
        (
            Box::new(cageforge::MacosFilesystemError::InvalidExecutableRoot {
                path: PathBuf::from("relative/runtime"),
            }),
            "macos_invalid_executable_root",
            Some("runtime.executable_roots"),
        ),
    ];

    for (error, code, field) in cases {
        let metadata = cageforge::native_diagnostic_metadata(error.as_ref());
        assert_eq!(metadata.code(), *code);
        assert_eq!(metadata.field(), *field);
    }
}

#[cfg(feature = "network-runtime")]
#[test]
fn network_runtime_public_api_is_available_from_the_root_crate() {
    use cageforge::{NetworkGateway, NetworkResolver, SystemResolver};

    fn assert_resolver<R: NetworkResolver>() {}

    let _: Option<NetworkGateway<SystemResolver>> = None;
    assert_resolver::<SystemResolver>();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_backend_implements_the_unified_facade_contract() {
    use cageforge::{PreparedExecution, SandboxChild};

    fn assert_sandbox<B: PreparedExecution + cageforge::Backend>() {}
    fn assert_child<C: SandboxChild>() {}

    assert_sandbox::<cageforge::LinuxBackend>();
    assert_child::<cageforge::LinuxChild>();
}

#[cfg(target_os = "windows")]
#[test]
fn windows_backend_implements_the_unified_facade_contract() {
    use cageforge::{PreparedExecution, SandboxChild};

    fn assert_sandbox<B: PreparedExecution + cageforge::Backend>() {}
    fn assert_child<C: SandboxChild>() {}

    assert_sandbox::<cageforge::WindowsBackend>();
    assert_child::<cageforge::WindowsChild>();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_backend_implements_the_unified_facade_contract() {
    use cageforge::{PreparedExecution, SandboxChild};

    fn assert_sandbox<B: PreparedExecution + cageforge::Backend>() {}
    fn assert_child<C: SandboxChild>() {}

    assert_sandbox::<cageforge::MacosBackend>();
    assert_child::<cageforge::MacosChild>();
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[test]
fn native_selection_reports_an_unsupported_host() {
    let error = cageforge::native_sandbox()
        .err()
        .expect("no native backend");
    assert!(matches!(
        error,
        cageforge::NativeSandboxError::UnsupportedPlatform { target_os }
            if target_os == std::env::consts::OS
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn native_selection_preserves_the_typed_initialization_error() {
    use std::error::Error;
    let config = cageforge::NativeSandboxConfig::new()
        .with_hardening_helper_path("/cageforge-nonexistent-helper/entry");
    let error = cageforge::native_sandbox_with(config)
        .err()
        .expect("missing helper");
    assert!(matches!(
        error,
        cageforge::NativeSandboxError::Initialization { .. }
    ));
    assert!(
        error
            .source()
            .expect("native cause")
            .is::<cageforge::LinuxBackendError>()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_report_preserves_typed_classification_without_config() {
    use cageforge::{BackendDiagnostic, DiagnosticCategory, DiagnosticStage, LinuxBackendError};
    let error = LinuxBackendError::ProcessTimedOut;
    let direct = error.diagnostic_report();
    let wrapped = cageforge::SandboxExecutionError::Wait {
        source: Box::new(error),
    };
    assert_eq!(direct, cageforge::native_diagnostic_report(&wrapped));
    assert_eq!(direct.category, DiagnosticCategory::Timeout);
    assert_eq!(direct.stage, DiagnosticStage::Wait);
    assert_eq!(direct.code, "linux_process_timed_out");
    assert_eq!(
        cageforge::native_diagnostic_metadata(&wrapped).code(),
        "linux_native_error"
    );
    use std::error::Error;
    assert!(wrapped.source().unwrap().is::<LinuxBackendError>());
}

#[cfg(target_os = "linux")]
#[test]
fn typed_launch_errno_report_is_shared_without_toml() {
    use cageforge::{
        BackendDiagnostic, DiagnosticCategory, DiagnosticDecisionSource, LinuxBackendError,
        NativeDiagnosticFact, SandboxExecutionError,
    };
    let error = LinuxBackendError::ProcessSpawnFailed {
        source: std::io::Error::from_raw_os_error(2),
    };
    let report = error.diagnostic_report();
    assert_eq!(report.category, DiagnosticCategory::Launch);
    assert_eq!(report.operation.as_deref(), Some("create_process"));
    assert_eq!(report.decision_source, Some(DiagnosticDecisionSource::Os));
    assert_eq!(
        report.native,
        vec![NativeDiagnosticFact::Errno { code: 2, api: None }]
    );
    let wrapped = SandboxExecutionError::Spawn {
        source: Box::new(error),
    };
    assert_eq!(cageforge::native_diagnostic_report(&wrapped), report);
    assert!(report.message.contains("exact authorization cause"));
}

#[cfg(target_os = "linux")]
#[test]
fn portable_contract_report_survives_native_wrapper_without_toml() {
    use cageforge::{
        BackendCapability, BackendContractError, BackendDiagnostic, DiagnosticCategory,
        DiagnosticResourceKind, LinuxBackendError,
    };
    let error = BackendContractError::UnsupportedCapability {
        capability: BackendCapability::StdioPipe,
    };
    let mut expected = error.diagnostic_report();
    assert_eq!(expected.category, DiagnosticCategory::Unsupported);
    let resource = expected.resource.as_ref().unwrap();
    assert_eq!(resource.kind, DiagnosticResourceKind::Capability);
    assert_eq!(resource.value.as_deref(), Some("stdio_pipe"));
    let wrapped = LinuxBackendError::Contract(error);
    expected.platform = Some("linux".to_owned());
    assert_eq!(wrapped.diagnostic_report(), expected);
    assert_eq!(cageforge::native_diagnostic_report(&wrapped), expected);
    assert_eq!(
        cageforge::native_diagnostic_metadata(&wrapped).code(),
        "linux_native_error"
    );
}

#[test]
fn journal_delivers_before_finish_and_appends_independent_runs() {
    use cageforge::{DiagnosticTraceRecorder, TraceJournal, TraceOperation, TraceOutcome};
    use std::{
        fs, thread,
        time::{Duration, Instant},
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.jsonl");
    let mut ids = Vec::new();
    for run in 1..=2 {
        let journal = TraceJournal::open(&path).unwrap();
        let mut recorder =
            DiagnosticTraceRecorder::new(Default::default()).with_sink(journal.sink());
        recorder.record(TraceOperation::Launch, TraceOutcome::Started);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let data = fs::read(&path).unwrap();
            if data.iter().filter(|&&b| b == b'\n').count() == (run - 1) * 2 + 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "live event missing before journal finish"
            );
            thread::sleep(Duration::from_millis(10));
        }
        recorder.record(TraceOperation::Launch, TraceOutcome::Completed);
        journal.finish().unwrap();
        let rows: Vec<serde_json::Value> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), run * 2);
        let pair = &rows[(run - 1) * 2..];
        assert_eq!(pair[0]["sequence"], 1);
        assert_eq!(pair[1]["sequence"], 2);
        assert_eq!(pair[0]["run_id"], pair[1]["run_id"]);
        ids.push(pair[0]["run_id"].clone());
    }
    assert_ne!(ids[0], ids[1]);
}

#[cfg(feature = "config")]
#[test]
fn preflight_lists_the_intersection_of_inherited_limits() {
    use cageforge::{Config, FilesystemOperation, PlatformId, PreflightIdentity, ProfileInputs};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let project = root.join("app");
    let private = project.join("private");
    std::fs::create_dir_all(&private).unwrap();
    let config = Config::from_toml(include_str!(
        "../../cageforge-config/examples/permission-ceiling-shared.toml"
    ))
    .unwrap();
    let profile = config.resolve("review").unwrap();
    let inputs = ProfileInputs::resolve(&profile, &root, None).unwrap();
    let plan = inputs
        .preflight(PreflightIdentity::new(
            "review",
            "1",
            "a".repeat(64),
            "b".repeat(64),
            PlatformId::current().unwrap(),
            std::env::consts::ARCH,
        ))
        .unwrap();
    let paths = plan.request().capabilities().filesystem();
    for (path, expected) in [
        (project, FilesystemOperation::Read),
        (private, FilesystemOperation::Deny),
    ] {
        let found: Vec<_> = paths
            .iter()
            .filter(|cap| std::path::Path::new(cap.path()) == path)
            .map(|cap| cap.operation())
            .collect();
        assert_eq!(found, [expected]);
    }
}

#[cfg(feature = "config")]
#[test]
fn profile_inputs_bind_the_program_and_require_the_configured_grant() {
    use cageforge::{Config, PlatformId, PreflightAccessError, PreflightIdentity, ProfileInputs};
    let directory = tempfile::tempdir().unwrap();
    let config = Config::from_toml(
        r#"
        [profiles.tool]
        [profiles.tool.command]
        program = "test-tool"
        [profiles.tool.approval]
        mode = "preflight"
    "#,
    )
    .unwrap();
    let profile = config.resolve("tool").unwrap();
    let inputs = ProfileInputs::resolve(&profile, directory.path(), None).unwrap();
    assert_eq!(inputs.context().workspace_roots(), &[directory.path()]);
    let plan = inputs
        .preflight(PreflightIdentity::new(
            "tool",
            "1",
            "a".repeat(64),
            "b".repeat(64),
            PlatformId::current().unwrap(),
            std::env::consts::ARCH,
        ))
        .unwrap();
    assert_eq!(
        plan.request().capabilities().child_processes()[0].program(),
        "test-tool"
    );
    assert!(matches!(
        inputs.into_base(),
        Err(PreflightAccessError::GrantRequired)
    ));
    let approved = plan
        .authorize(
            cageforge_permissions::GrantAuthority::new()
                .approve(plan.request(), cageforge::PermissionScope::Launch)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        approved.context().unwrap().workspace_roots(),
        &[directory.path()]
    );
}

#[cfg(feature = "config")]
#[test]
fn profile_inputs_validate_paths_before_exposing_the_base_policy() {
    use cageforge::{Config, ProfileInputs, RuntimeInputError};
    use std::path::Path;

    let profile = Config::from_toml("[profiles.tool]")
        .unwrap()
        .resolve("tool")
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    for bad in [
        Path::new("relative"),
        Path::new(".."),
        Path::new("bad\0path"),
    ] {
        assert!(matches!(
            ProfileInputs::resolve(&profile, bad, None),
            Err(RuntimeInputError::Policy(_))
        ));
        assert!(matches!(
            ProfileInputs::resolve(&profile, directory.path(), Some(bad)),
            Err(RuntimeInputError::Policy(_))
        ));
    }
    let inputs =
        ProfileInputs::resolve(&profile, directory.path(), Some(directory.path())).unwrap();
    assert!(
        inputs
            .context()
            .minimal_paths()
            .contains(&directory.path().to_path_buf())
    );
    assert!(inputs.into_base().is_ok());
}

#[test]
fn packaged_sandbox_rejects_invalid_directories_before_initialization() {
    let parent = tempfile::tempdir().unwrap();
    for path in [
        std::path::PathBuf::from("relative"),
        parent.path().join(".."),
        parent.path().join("bad\0name"),
    ] {
        let result = cageforge::packaged_sandbox(&path, cageforge::GatewayConfig::new());
        assert!(
            matches!(result, Err(cageforge::NativeSandboxError::Initialization { source })
            if source.is::<cageforge::PolicyError>())
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn stale_binding_snapshots_match_verification_without_repair() {
    use cageforge::{
        BackendDiagnostic, BindingWindowsSetupStatus, WindowsBackendMode, WindowsSetup,
        WindowsSetupConfig, WindowsSetupStaleReason, WindowsSetupStatus,
    };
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
