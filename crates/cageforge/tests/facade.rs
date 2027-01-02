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
fn macos_program_read_error_identifies_the_command_field() {
    use cageforge::BackendDiagnostic;
    use std::path::PathBuf;

    let direct = cageforge::MacosFilesystemError::ProgramRequiresRead {
        path: PathBuf::from("/opt/tool/bin/runner"),
    };
    assert_eq!(
        direct.diagnostic_metadata().code(),
        "macos_program_requires_read"
    );

    let metadata = cageforge::native_diagnostic_metadata(&direct);
    assert_eq!(metadata.code(), direct.diagnostic_metadata().code());
    assert_eq!(metadata.field(), Some("command.program"));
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

#[test]
fn run_error_keeps_related_failures_and_helper_initialization() {
    use cageforge::{
        HelperError, NativeSandboxError, RunError, SandboxExecutionError as E,
        native_diagnostic_report,
    };
    let execution = E::Spawn {
        source: Box::new(std::io::Error::from_raw_os_error(2)),
    }
    .with_related(E::Kill {
        source: Box::new(std::io::Error::from_raw_os_error(5)),
    })
    .with_related(E::Wait {
        source: Box::new(std::io::Error::from_raw_os_error(6)),
    });
    let report = native_diagnostic_report(&execution);
    assert_eq!(report.related.len(), 2);
    assert_eq!(
        native_diagnostic_report(&RunError::Execution(execution)),
        report
    );

    let error = NativeSandboxError::Initialization {
        source: Box::new(HelperError::Untrusted),
    };
    let report = native_diagnostic_report(&error);
    assert_eq!(report.code, HelperError::Untrusted.code());
    assert_eq!(native_diagnostic_report(&RunError::Native(error)), report);
}

#[cfg(target_os = "windows")]
#[test]
fn windows_preview_uses_the_reviewed_engine_only_for_its_target() {
    use cageforge::{PermissionMode, RunError, Sandbox, WindowsBackendMode};
    let sandbox = Sandbox::builder()
        .windows_backend(WindowsBackendMode::Acl)
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let plan = sandbox.one_shot().command("reader").plan().unwrap();
    let other = sandbox.one_shot().command("writer").plan().unwrap();
    let request = plan.clone().request().build().unwrap();
    for review in [None, Some(&request)] {
        assert_eq!(
            plan.selected_windows_backend(review).unwrap(),
            WindowsBackendMode::Acl
        );
        plan.check_windows_compatibility(review).unwrap();
    }
    assert!(matches!(
        other.selected_windows_backend(Some(&request)),
        Err(RunError::ForeignGrant)
    ));
    assert!(matches!(
        other.check_windows_compatibility(Some(&request)),
        Err(RunError::ForeignGrant)
    ));
}

#[cfg(target_os = "windows")]
#[test]
fn mxc_reports_survive_profile_and_run_errors() {
    use cageforge::{
        BackendDiagnostic, RunError, RuntimeInputError, WindowsBackendError as E,
        native_diagnostic_metadata, native_diagnostic_report,
    };
    for error in [
        E::MxcGlobUnsupported,
        E::MxcPolicy("unsupported stream combination"),
    ] {
        let report = error.diagnostic_report();
        let metadata = error.diagnostic_metadata();
        let input = RuntimeInputError::Windows(Box::new(error));
        assert_eq!(native_diagnostic_report(&input), report);
        assert_eq!(native_diagnostic_metadata(&input), metadata);
        let run = RunError::Inputs(input);
        assert_eq!(native_diagnostic_report(&run), report);
        assert_eq!(native_diagnostic_metadata(&run), metadata);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn native_diagnostics_keep_the_operation_and_cause_through_wrappers() {
    use cageforge::{
        BackendDiagnostic, NativeSandboxError, native_diagnostic_metadata, native_diagnostic_report,
    };
    fn check(
        error: impl BackendDiagnostic + std::error::Error + Send + Sync + 'static,
        code: &str,
    ) {
        let metadata = error.diagnostic_metadata();
        let report = error.diagnostic_report();
        assert_eq!(report.code, code);
        assert_eq!(
            metadata.code(),
            format!("{}_native_error", std::env::consts::OS)
        );
        assert_eq!(native_diagnostic_metadata(&error), metadata);
        assert_eq!(native_diagnostic_report(&error), report);
        let boxed = Box::new(error);
        assert_eq!(native_diagnostic_report(&boxed), report);
        let wrapped = NativeSandboxError::Initialization { source: boxed };
        assert_eq!(native_diagnostic_metadata(&wrapped), metadata);
        assert_eq!(native_diagnostic_report(&wrapped), report);
        assert!(!report.to_json().unwrap().contains("private-fixture-value"));
    }
    #[cfg(target_os = "linux")]
    {
        check(
            cageforge::LinuxBackendError::ProcessTimedOut,
            "linux_process_timed_out",
        );
        check(
            cageforge::LinuxBackendConfigError::ZeroDefaultTimeout,
            "linux_config_zero_default_timeout",
        );
    }
    #[cfg(target_os = "macos")]
    {
        check(
            cageforge::MacosBackendError::ProcessTimedOut,
            "macos_process_timed_out",
        );
        check(
            cageforge::MacosBackendConfigError::ZeroDefaultTimeout,
            "macos_config_zero_default_timeout",
        );
        check(
            cageforge::MacosFilesystemError::ExternalOwnership,
            "macos_filesystem_external_ownership",
        );
        check(
            cageforge::MacosNetworkError::ExternalOwnership,
            "macos_network_external_ownership",
        );
        check(
            cageforge::SeatbeltProfileError::InvalidDefinitionName {
                name: "private-fixture-value".into(),
            },
            "macos_seatbelt_invalid_definition_name",
        );
        check(
            cageforge::MacosHelperError::RecoveryOwned,
            "macos_helper_recovery_owned",
        );
    }
    #[cfg(target_os = "windows")]
    {
        check(
            cageforge::WindowsBackendError::ProcessTimedOut,
            "windows_process_timed_out",
        );
        check(
            cageforge::WindowsSetupError::MaintenanceConflict,
            "windows_setup_maintenance_conflict",
        );
        check(
            cageforge::WindowsElevationError::MissingProcessHandle,
            "windows_elevation_missing_process_handle",
        );
        check(
            cageforge::WindowsBackendConfigError::ZeroDefaultTimeout,
            "windows_config_zero_default_timeout",
        );
        let secret = "private-fixture-value";
        let lookup = || cageforge::WindowsAccountLookupError::SidRead {
            account: secret.into(),
            code: 5,
        };
        check(lookup(), "windows_account_lookup_sid_read");
        let verify = cageforge::WindowsAccountVerificationError::GroupSidLookup {
            account: secret.into(),
            group: secret.into(),
            source: lookup(),
        };
        assert_eq!(
            native_diagnostic_report(&verify).causes[0].code,
            "windows_account_lookup_sid_read"
        );
        check(verify, "windows_account_verify_group_sid_lookup");
        check(
            cageforge::WindowsStandardStreamError::InvalidPipe { stream: "stdin" },
            "windows_stream_invalid_pipe",
        );
        check(
            cageforge::WindowsFilesystemShapeError::ExternalOwnership,
            "windows_filesystem_external_ownership",
        );
        check(
            cageforge::WindowsNetworkCombinationError::ExternalOwnership,
            "windows_network_external_ownership",
        );
    }
}

#[test]
fn linux_gui_is_an_owner_choice_even_for_inline_commands() {
    use cageforge::{Cageforge, LinuxGuiMode as Mode, Sandbox};
    assert_eq!(
        Sandbox::builder().build().unwrap().linux_gui(),
        Mode::Disabled
    );
    for mode in [Mode::Wayland, Mode::X11, Mode::Auto] {
        let plan = Cageforge::command("application").linux_gui(mode).plan();
        #[cfg(target_os = "linux")]
        {
            let plan = plan.unwrap();
            assert_eq!(plan.linux_gui(), mode);
            assert_eq!(plan.policy().linux_gui(), mode);
            let sandbox = Sandbox::builder().linux_gui(mode).build().unwrap();
            assert!(matches!(
                sandbox
                    .command("application")
                    .linux_gui(Mode::Disabled)
                    .plan(),
                Err(cageforge::RunError::LockedProfile)
            ));
        }
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(
            plan,
            Err(cageforge::RunError::Inputs(
                cageforge::RuntimeInputError::UnsupportedLinuxGui
            ))
        ));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn private_display_choices_are_visible_in_preflight_and_change_the_grant_id() {
    use cageforge::{
        DisplayCapability as Display, DomainAccess, LinuxGuiMode as Mode, NetworkRoute,
        PermissionMode, Sandbox,
    };
    let mut ids = std::collections::HashSet::new();
    for (mode, capability, protocols) in [
        (Mode::Disabled, None, vec![]),
        (Mode::Wayland, Some(Display::Wayland), vec!["wayland"]),
        (Mode::X11, Some(Display::X11), vec!["x11"]),
        (
            Mode::Auto,
            Some(Display::WaylandOrX11),
            vec!["wayland", "x11"],
        ),
    ] {
        let sandbox = Sandbox::builder()
            .linux_gui(mode)
            .approval(PermissionMode::PreflightAndOnDemand)
            .build()
            .unwrap();
        assert_eq!(sandbox.linux_gui(), mode);
        let request = sandbox.command("/usr/bin/true").request().build().unwrap();
        let identity = request.permissions();
        assert_eq!(identity.private_display(), capability);
        assert!(ids.insert(identity.grant_id()));
        let review: serde_json::Value =
            serde_json::from_str(&request.review_json().unwrap()).unwrap();
        for stage in ["base", "proposed"] {
            if mode == Mode::Disabled {
                assert!(review[stage].get("linux_gui").is_none());
            } else {
                assert_eq!(
                    review[stage]["linux_gui"],
                    serde_json::json!({
                        "mode":mode.as_str(),"allowed_protocols":protocols
                    })
                );
            }
        }
        let proxy = sandbox
            .command("/usr/bin/true")
            .request()
            .net("example.org:443", DomainAccess::Allow)
            .build()
            .unwrap();
        assert_eq!(proxy.current_route(), NetworkRoute::Offline);
        assert_eq!(proxy.proposed_route(), NetworkRoute::Proxy);
        assert_eq!(proxy.permissions().private_display(), capability);
        assert_eq!(proxy.proposed_policy().linux_gui(), mode);
        assert!(ids.insert(proxy.permissions().grant_id()));
        assert_eq!(sandbox.network_route(), NetworkRoute::Offline);
    }
}

#[cfg(feature = "config")]
#[test]
fn profile_display_survives_native_resolution_and_preflight() {
    use cageforge::{
        Config, DisplayCapability, LinuxGuiMode, PlatformId, PreflightIdentity, ProfileInputs,
        Sandbox,
    };

    let platform = PlatformId::current().unwrap();
    let config = Config::from_toml(
        r#"
        [profiles.base.platforms.linux.gui]
        mode = "auto"

        [profiles.tool]
        inherits = ["base"]
        command.program = "tool"
        approval.mode = "preflight"
    "#,
    )
    .unwrap();
    let profile = config.resolve_for_platform("tool", platform).unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::from_profile(&profile, cwd.path(), None).unwrap();
    let expected = if platform == PlatformId::Linux {
        LinuxGuiMode::Auto
    } else {
        LinuxGuiMode::Disabled
    };
    assert_eq!(sandbox.linux_gui(), expected);
    assert_eq!(
        sandbox
            .template_command()
            .unwrap()
            .plan()
            .unwrap()
            .linux_gui(),
        expected
    );
    let review = ProfileInputs::resolve(&profile, cwd.path(), None)
        .unwrap()
        .preflight(PreflightIdentity::new(
            "tool",
            "1",
            "a".repeat(64),
            "b".repeat(64),
            platform,
            std::env::consts::ARCH,
        ))
        .unwrap();
    assert_eq!(
        review.request().private_display(),
        (platform == PlatformId::Linux).then_some(DisplayCapability::WaylandOrX11)
    );
}
