// SPDX-License-Identifier: Apache-2.0

//! Report snapshots for portable model errors. These are typed values, not
//! attempts to exercise or bypass a native security boundary.

use std::path::PathBuf;

use cageforge::{
    Access, BackendDiagnostic, CommandError, CompositionBoundary, CompositionError,
    EnvironmentBase, PermissionError, PermissionMode, PlatformError, PolicyError, PreflightError,
};
use cageforge_cli::CliError;

use super::snapshot;

#[test]
fn command_variants_have_named_reports() {
    use CommandError as E;
    for (name, error) in [
        ("command_empty_program", E::EmptyProgram),
        ("command_program_contains_nul", E::ProgramContainsNul),
        ("command_argument_contains_nul", E::ArgumentContainsNul),
        ("command_empty_working_directory", E::EmptyWorkingDirectory),
        (
            "command_working_directory_contains_nul",
            E::WorkingDirectoryContainsNul,
        ),
        (
            "command_working_directory_parent_traversal",
            E::WorkingDirectoryParentTraversal {
                path: PathBuf::from("untrusted fixture text"),
            },
        ),
        ("command_empty_environment_name", E::EmptyEnvironmentName),
        (
            "command_environment_name_contains_equals",
            E::EnvironmentNameContainsEquals,
        ),
        (
            "command_environment_name_contains_nul",
            E::EnvironmentNameContainsNul,
        ),
        (
            "command_environment_value_contains_nul",
            E::EnvironmentValueContainsNul,
        ),
        (
            "command_empty_environment_pattern",
            E::EmptyEnvironmentPattern,
        ),
        (
            "command_environment_pattern_contains_nul",
            E::EnvironmentPatternContainsNul,
        ),
        (
            "command_environment_pattern_contains_equals",
            E::EnvironmentPatternContainsEquals,
        ),
        (
            "command_environment_base_too_permissive",
            E::EnvironmentBaseTooPermissive {
                required: EnvironmentBase::None,
                supplied: EnvironmentBase::All,
            },
        ),
    ] {
        let report = error.diagnostic_report();
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        assert_eq!(CliError::Command(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn policy_variants_have_named_reports() {
    use PolicyError as E;
    let path = || PathBuf::from("untrusted fixture text");
    let input = || "untrusted fixture text".to_owned();
    for (name, error) in [
        ("policy_empty_path", E::EmptyPath),
        (
            "policy_expected_absolute",
            E::ExpectedAbsolute { path: path() },
        ),
        (
            "policy_expected_relative",
            E::ExpectedRelative { path: path() },
        ),
        (
            "policy_path_contains_nul",
            E::PathContainsNul { path: path() },
        ),
        (
            "policy_parent_traversal",
            E::ParentTraversal { path: path() },
        ),
        (
            "policy_invalid_domain_pattern",
            E::InvalidDomainPattern { pattern: input() },
        ),
        (
            "policy_resolved_address_mismatch",
            E::ResolvedAddressMismatch {
                literal: input(),
                address: ([192, 0, 2, 1], 1).into(),
            },
        ),
        (
            "policy_invalid_glob_pattern",
            E::InvalidGlobPattern {
                pattern: input(),
                reason: input(),
            },
        ),
        (
            "policy_unsupported_glob_access",
            E::UnsupportedGlobAccess {
                access: Access::Read,
            },
        ),
        (
            "policy_invalid_protected_path",
            E::InvalidProtectedPath {
                path: path(),
                reason: input(),
            },
        ),
        (
            "policy_invalid_context",
            E::InvalidContext { message: input() },
        ),
        ("policy_invalid_rule", E::InvalidRule { message: input() }),
        (
            "policy_invalid_local_ipc_endpoint",
            E::InvalidLocalIpcEndpoint {
                endpoint: input(),
                reason: "untrusted fixture text",
            },
        ),
    ] {
        let report = error.diagnostic_report();
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        assert_eq!(CliError::Policy(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn composition_variants_have_named_reports() {
    use CompositionError as E;
    let policy = || PolicyError::InvalidContext {
        message: "untrusted fixture text".to_owned(),
    };
    let path = || PathBuf::from("untrusted fixture text");
    for (name, error) in [
        (
            "composition_invalid_requested_policy",
            E::InvalidRequestedPolicy { source: policy() },
        ),
        (
            "composition_invalid_ceiling",
            E::InvalidCeiling { source: policy() },
        ),
        (
            "composition_invalid_workspace_root",
            E::InvalidWorkspaceRoot {
                path: path(),
                reason: "untrusted fixture text",
            },
        ),
        (
            "composition_workspace_root_not_granted",
            E::WorkspaceRootNotGranted { path: path() },
        ),
        (
            "composition_invalid_path_context",
            E::InvalidPathContext { source: policy() },
        ),
        ("composition_path_context_mismatch", E::PathContextMismatch),
        (
            "composition_environment_base_too_permissive",
            E::EnvironmentBaseTooPermissive {
                required: EnvironmentBase::None,
                supplied: EnvironmentBase::All,
            },
        ),
        (
            "composition_environment_application",
            E::EnvironmentApplication {
                source: CommandError::EmptyEnvironmentName,
            },
        ),
        (
            "composition_enforcement_ownership_conflict",
            E::EnforcementOwnershipConflict {
                boundary: CompositionBoundary::Filesystem,
            },
        ),
        (
            "composition_external_owner_mismatch",
            E::ExternalOwnerMismatch {
                boundary: CompositionBoundary::Filesystem,
            },
        ),
        (
            "composition_unexpected_external_owner",
            E::UnexpectedExternalOwner {
                boundary: CompositionBoundary::Network,
            },
        ),
        (
            "composition_policy_evaluation",
            E::PolicyEvaluation {
                boundary: CompositionBoundary::Network,
                source: policy(),
            },
        ),
    ] {
        let report = error.diagnostic_report();
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        assert_eq!(CliError::Composition(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn network_limit_error_keeps_the_portable_code_and_adds_cli_guidance() {
    let error = CompositionError::NetworkLimitsRequireProxy;
    let portable = error.diagnostic_report();
    let mut report = CliError::Composition(error).diagnostic_report();
    snapshot("composition_network_limits_require_proxy", &report);
    assert!(report.hint.take().is_some());
    assert_eq!(report, portable);
}

#[test]
fn permission_model_variants_have_named_reports() {
    use PermissionError as E;
    for (name, error) in [
        (
            "permission_invalid_capability",
            E::InvalidCapability {
                value: "untrusted fixture text".to_owned(),
            },
        ),
        (
            "permission_invalid_identity",
            E::InvalidIdentity { field: "tool_id" },
        ),
        (
            "permission_invalid_digest",
            E::InvalidDigest {
                field: "manifest_digest",
            },
        ),
        ("permission_invalid_grant_id", E::InvalidGrantId),
        (
            "permission_invalid_scope",
            E::InvalidScope {
                value: "untrusted fixture text".to_owned(),
            },
        ),
        ("permission_grant_exceeds_request", E::GrantExceedsRequest),
        ("permission_invalid_expiration", E::InvalidExpiration),
        ("permission_invalid_timeout", E::InvalidTimeout),
        (
            "permission_invalid_escalation_reason",
            E::InvalidEscalationReason,
        ),
        ("permission_empty_escalation", E::EmptyEscalation),
    ] {
        let report = cageforge::permission_diagnostic_report(&error);
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        snapshot(name, &report);
    }
}

#[test]
fn lexical_path_and_runtime_input_reports_preserve_the_owner() {
    use cageforge::{DiagnosticCategory, PathResolutionError, RuntimeInputError};
    for error in [
        PathResolutionError::Empty,
        PathResolutionError::ContainsNul,
        PathResolutionError::ParentTraversal,
    ] {
        let direct = error.diagnostic_report();
        assert_eq!(direct.code, error.diagnostic_code());
        assert_eq!(direct.category, DiagnosticCategory::Configuration);
        assert!(direct.field.is_none());
        snapshot(&direct.code, &direct);
        let wrapped = RuntimeInputError::from(error);
        let report = wrapped.diagnostic_report();
        let mut expected = direct;
        expected.field = Some("filesystem.paths".to_owned());
        assert_eq!(report, expected);
        assert!(
            std::error::Error::source(&wrapped)
                .unwrap()
                .is::<PathResolutionError>()
        );
        assert_eq!(
            CliError::RuntimeInput(wrapped).diagnostic_report(),
            expected
        );
        snapshot(&format!("workspace_{}", report.code), &report);
    }
    let policy = PolicyError::EmptyPath;
    let expected = policy.diagnostic_report();
    let wrapped = RuntimeInputError::from(policy);
    assert_eq!(wrapped.diagnostic_report(), expected);
    assert!(
        std::error::Error::source(&wrapped)
            .unwrap()
            .is::<PolicyError>()
    );
    assert_eq!(
        CliError::RuntimeInput(wrapped).diagnostic_report(),
        expected
    );
    snapshot("runtime_input_policy", &expected);
    let composition = CompositionError::InvalidRequestedPolicy {
        source: PolicyError::EmptyPath,
    };
    let expected = composition.diagnostic_report();
    let wrapped = RuntimeInputError::from(composition);
    assert_eq!(wrapped.diagnostic_report(), expected);
    assert!(
        std::error::Error::source(&wrapped)
            .unwrap()
            .is::<CompositionError>()
    );
    assert_eq!(
        CliError::RuntimeInput(wrapped).diagnostic_report(),
        expected
    );
    snapshot("runtime_input_composition", &expected);
}

#[test]
fn owner_directory_variants_have_named_reports() {
    use cageforge::OwnerDirectoryError as E;
    for (code, error) in [
        ("owner_directory_path_not_absolute", E::RelativePath),
        ("owner_directory_parent_traversal", E::ParentTraversal),
        ("owner_directory_not_directory", E::NotDirectory),
        ("owner_directory_reparse_point", E::ReparsePoint),
        ("owner_directory_owner_mismatch", E::OwnerMismatch),
        ("owner_directory_excess_access", E::ExcessAccess),
        ("owner_directory_unsupported", E::Unsupported),
        (
            "owner_directory_inspection_failed",
            E::Io(std::io::Error::other("private-fixture-value")),
        ),
    ] {
        let report = cageforge::owner_directory_diagnostic_report(&error);
        assert_eq!(report.code, code);
        assert_eq!(error.diagnostic_metadata().code, code);
        let registry = include_str!("../../../cageforge-backend-api/diagnostic-codes.md");
        let category = serde_json::to_value(report.category).unwrap();
        assert!(
            registry.lines().any(
                |row| row == format!("| {code} | {} | authorize |", category.as_str().unwrap())
            )
        );
        assert_eq!(report.operation.as_deref(), Some("verify_owner_directory"));
        assert!(!report.to_json().unwrap().contains("private-fixture-value"));
        assert!(!report.render_human().contains("private-fixture-value"));
        snapshot(code, &report);
    }
}

#[test]
fn owner_directory_native_io_namespaces_have_named_reports() {
    use cageforge::{
        DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage,
        NativeDiagnosticFact, OwnerDirectoryError,
    };
    for (platform, name, native) in [
        (
            "linux",
            "owner_directory_io_linux",
            NativeDiagnosticFact::Errno { code: 5, api: None },
        ),
        (
            "macos",
            "owner_directory_io_macos",
            NativeDiagnosticFact::Errno { code: 5, api: None },
        ),
        (
            "windows",
            "owner_directory_io_windows",
            NativeDiagnosticFact::Win32 { code: 5, api: None },
        ),
    ] {
        let mut expected = DiagnosticReport::new(
            DiagnosticCategory::Permission,
            "owner_directory_inspection_failed",
            DiagnosticStage::Authorize,
            "The directory could not be inspected. The exact authorization cause is not established.",
        );
        expected.platform = Some(platform.to_owned());
        expected.operation = Some("verify_owner_directory".to_owned());
        expected.decision_source = Some(DiagnosticDecisionSource::Os);
        expected.native.push(native);
        if std::env::consts::OS == platform {
            let source = OwnerDirectoryError::Io(std::io::Error::from_raw_os_error(5));
            assert_eq!(
                cageforge::owner_directory_diagnostic_report(&source),
                expected
            );
            assert!(std::error::Error::source(&source).is_some());
        }
        snapshot(name, &expected);
    }
}

#[test]
fn preflight_variants_have_named_reports() {
    use PreflightError as E;
    for (name, error) in [
        (
            "preflight_permission",
            E::Permission(PermissionError::InvalidGrantId),
        ),
        ("preflight_grant_mismatch", E::GrantMismatch),
        ("preflight_grant_expired", E::GrantExpired),
        ("preflight_approval_timeout", E::ApprovalTimeout),
        (
            "preflight_unsupported_mode",
            E::UnsupportedMode(PermissionMode::OnDemand),
        ),
        (
            "preflight_partial_grant_unsupported",
            E::PartialGrantUnsupported,
        ),
        (
            "preflight_narrowing",
            E::Narrowing("untrusted fixture text".to_owned()),
        ),
        ("preflight_escalation_unsupported", E::EscalationUnsupported),
        (
            "preflight_unsupported_escalation_capability",
            E::UnsupportedEscalationCapability("untrusted fixture text"),
        ),
        (
            "preflight_unsupported_platform",
            E::Platform(PlatformError::UnsupportedTarget),
        ),
    ] {
        let report = error.diagnostic_report();
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        assert_eq!(CliError::Preflight(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn packaged_native_resource_reports_identify_only_known_basename() {
    use cageforge::{
        DiagnosticCategory, DiagnosticDecisionSource, DiagnosticResourceKind, NativeResourceError,
        NativeSandboxError, PackagedNativeResource as R,
    };
    // The JVM loader cannot call Rust before its native library is loaded.
    // Its packaged data must be the same owner-generated report contract.
    let properties = include_str!(
        "../../../bindings/cageforge-java/jvm/src/main/resources/META-INF/cageforge/native-resource-reports.properties"
    );
    let mut jvm_reports = std::collections::BTreeMap::new();
    for line in properties
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let (name, json) = line.split_once('=').unwrap();
        assert!(
            jvm_reports.insert(name, json).is_none(),
            "duplicate resource report {name}"
        );
    }
    for (name, resource) in [
        ("linux_helper", R::LinuxHelper),
        ("linux_bubblewrap", R::Bubblewrap),
        ("linux_bubblewrap_digest", R::BubblewrapDigest),
        ("linux_bubblewrap_license", R::BubblewrapLicense),
        ("macos_helper", R::MacosHelper),
        ("windows_setup", R::WindowsSetup),
        ("windows_runner", R::WindowsRunner),
        ("linux_jvm_library", R::LinuxJvmLibrary),
        ("macos_jvm_library", R::MacosJvmLibrary),
        ("windows_jvm_library", R::WindowsJvmLibrary),
    ] {
        let error = NativeResourceError::Unavailable { resource };
        let report = error.diagnostic_report();
        assert_eq!(report.code, "native_resource_unavailable");
        assert_eq!(report.category, DiagnosticCategory::Setup);
        assert_eq!(
            report.decision_source,
            Some(DiagnosticDecisionSource::Unknown)
        );
        assert_eq!(report.platform.as_deref(), Some(resource.platform()));
        let known = report.resource.as_ref().unwrap();
        assert_eq!(known.kind, DiagnosticResourceKind::Path);
        assert_eq!(known.value.as_deref(), Some(resource.file_name()));
        assert!(report.native.is_empty());
        let jvm: serde_json::Value = serde_json::from_str(
            jvm_reports
                .remove(resource.file_name())
                .expect("JVM resource report"),
        )
        .unwrap();
        assert_eq!(jvm, serde_json::to_value(&report).unwrap());
        assert_eq!(cageforge::native_diagnostic_report(&error), report);
        let wrapped = NativeSandboxError::Initialization {
            source: Box::new(error),
        };
        assert_eq!(cageforge::native_diagnostic_report(&wrapped), report);
        assert!(
            std::error::Error::source(&wrapped)
                .unwrap()
                .is::<NativeResourceError>()
        );
        assert_eq!(CliError::NativeSandbox(wrapped).diagnostic_report(), report);
        snapshot(&format!("native_resource_{name}"), &report);
    }
    assert!(jvm_reports.is_empty(), "unexpected JVM resource reports");
}

#[test]
fn opaque_native_operation_reports_retain_only_observed_facts() {
    use cageforge::{
        DiagnosticCategory as Category, DiagnosticDecisionSource, DiagnosticReport,
        DiagnosticStage as Stage, NativeDiagnosticFact, NativeSandboxError, SandboxExecutionError,
    };
    for (code, category, stage, operation, summary) in [
        (
            "native_prepare_failed",
            Category::Setup,
            Stage::Prepare,
            "prepare",
            "Sandbox preparation failed. The exact authorization cause is not established.",
        ),
        (
            "native_spawn_failed",
            Category::Launch,
            Stage::Spawn,
            "launch",
            "Sandbox launch failed. The exact authorization cause is not established.",
        ),
        (
            "native_try_wait_failed",
            Category::Runtime,
            Stage::Wait,
            "try_wait",
            "Checking sandbox completion failed. The exact authorization cause is not established.",
        ),
        (
            "native_wait_failed",
            Category::Runtime,
            Stage::Wait,
            "wait",
            "Waiting for the sandbox failed. The exact authorization cause is not established.",
        ),
        (
            "native_termination_failed",
            Category::Cleanup,
            Stage::Cleanup,
            "terminate",
            "Sandbox termination failed. The exact authorization cause is not established.",
        ),
        (
            "native_initialization_failed",
            Category::Setup,
            Stage::Prepare,
            "initialize_backend",
            "Native sandbox initialization failed. The exact cause is not established.",
        ),
    ] {
        for (platform, fact) in [
            ("linux", NativeDiagnosticFact::Errno { code: 5, api: None }),
            ("macos", NativeDiagnosticFact::Errno { code: 5, api: None }),
            (
                "windows",
                NativeDiagnosticFact::Win32 { code: 5, api: None },
            ),
        ] {
            let mut report = DiagnosticReport::new(category, code, stage, summary);
            report.platform = Some(platform.to_owned());
            report.operation = Some(operation.to_owned());
            report.decision_source = Some(DiagnosticDecisionSource::Os);
            report.native.push(fact);
            if std::env::consts::OS == platform {
                let source = Box::new(std::io::Error::from_raw_os_error(5));
                let error = match code {
                    "native_prepare_failed" => {
                        CliError::Execution(SandboxExecutionError::Prepare { source })
                    }
                    "native_spawn_failed" => {
                        CliError::Execution(SandboxExecutionError::Spawn { source })
                    }
                    "native_try_wait_failed" => {
                        CliError::Execution(SandboxExecutionError::TryWait { source })
                    }
                    "native_wait_failed" => {
                        CliError::Execution(SandboxExecutionError::Wait { source })
                    }
                    "native_termination_failed" => {
                        CliError::Execution(SandboxExecutionError::Kill { source })
                    }
                    "native_initialization_failed" => {
                        CliError::NativeSandbox(NativeSandboxError::Initialization { source })
                    }
                    _ => unreachable!(),
                };
                assert_eq!(cageforge::native_diagnostic_report(&error), report);
                assert_eq!(error.diagnostic_report(), report);
                assert_eq!(
                    cageforge::native_diagnostic_metadata(&error).code(),
                    format!("{platform}_native_error")
                );
            }
            snapshot(&format!("{code}_{platform}"), &report);
        }
    }
    let opaque = SandboxExecutionError::Spawn {
        source: Box::new(std::io::Error::other("private-fixture-value")),
    };
    let actual = cageforge::native_diagnostic_report(&opaque);
    assert_eq!(
        actual.decision_source,
        Some(DiagnosticDecisionSource::Unknown)
    );
    assert!(actual.native.is_empty());
    assert!(actual.resource.is_none());
    assert!(actual.authority.is_none());
    assert!(!actual.render_human().contains("private-fixture-value"));
    assert!(!actual.to_json().unwrap().contains("private-fixture-value"));
    for platform in ["linux", "macos", "windows"] {
        let mut report = DiagnosticReport::new(
            Category::Launch,
            "native_spawn_failed",
            Stage::Spawn,
            "Sandbox launch failed. The exact authorization cause is not established.",
        );
        report.platform = Some(platform.to_owned());
        report.operation = Some("launch".to_owned());
        report.decision_source = Some(DiagnosticDecisionSource::Unknown);
        if std::env::consts::OS == platform {
            assert_eq!(actual, report);
        }
        snapshot(&format!("native_spawn_unknown_cause_{platform}"), &report);
    }
    let unsupported = NativeSandboxError::UnsupportedPlatform {
        target_os: "fixture-target",
    };
    let report = cageforge::native_diagnostic_report(&unsupported);
    assert_eq!(report.code, "native_unsupported_platform");
    assert_eq!(report.category, Category::Unsupported);
    assert_eq!(report.platform.as_deref(), Some("fixture-target"));
    assert_eq!(
        CliError::NativeSandbox(unsupported).diagnostic_report(),
        report
    );
    snapshot("native_unsupported_platform", &report);
}

#[test]
fn preflight_access_errors_have_named_reports() {
    use cageforge::{
        DiagnosticCategory, DiagnosticDecisionSource, DiagnosticWorkloadState,
        PreflightAccessError as E,
    };
    for (code, error, not_created) in [
        ("preflight_grant_required", E::GrantRequired, true),
        ("preflight_command_mismatch", E::CommandMismatch, true),
        (
            "preflight_escalation_disabled",
            E::EscalationDisabled,
            false,
        ),
    ] {
        let report = error.diagnostic_report();
        assert_eq!(report.code, code);
        assert_eq!(report.category, DiagnosticCategory::Permission);
        assert_eq!(
            report.decision_source,
            Some(DiagnosticDecisionSource::Unknown)
        );
        assert_eq!(
            report.workload_state,
            not_created.then_some(DiagnosticWorkloadState::NotCreated)
        );
        assert!(report.native.is_empty());
        snapshot(code, &report);
    }
}

#[cfg(feature = "config")]
#[test]
fn configuration_variants_have_named_reports() {
    use cageforge::{ConfigError as E, GatewayConfigError};
    let profile = || "fixture-profile".to_owned();
    let input = || "untrusted fixture text".to_owned();
    for (name, error) in [
        (
            "config_invalid_toml",
            E::InvalidToml {
                message: input(),
                location: None,
                context: None,
            },
        ),
        (
            "config_read_file",
            E::ReadFile {
                path: PathBuf::from("fixture.toml"),
                message: input(),
                context: None,
            },
        ),
        (
            "config_invalid_profile_name",
            E::InvalidProfileName {
                name: input(),
                context: None,
            },
        ),
        (
            "config_unknown_profile",
            E::UnknownProfile {
                name: profile(),
                context: None,
            },
        ),
        (
            "config_no_default_profile",
            E::NoDefaultProfile { context: None },
        ),
        (
            "config_resolution_invariant",
            E::ResolutionInvariant {
                message: "untrusted fixture text",
                context: None,
            },
        ),
        (
            "config_profile_cycle",
            E::ProfileCycle {
                chain: vec![profile(), profile()],
                context: None,
            },
        ),
        (
            "config_invalid_value",
            E::InvalidValue {
                profile: profile(),
                field: "command.program".to_owned(),
                value: input(),
                context: None,
            },
        ),
        (
            "config_missing_command_program",
            E::MissingCommandProgram {
                profile: profile(),
                context: None,
            },
        ),
        (
            "config_policy",
            E::Policy {
                profile: profile(),
                source: PolicyError::EmptyPath,
                context: None,
            },
        ),
        (
            "config_command",
            E::Command {
                profile: profile(),
                source: CommandError::EmptyProgram,
                context: None,
            },
        ),
        (
            "config_network_gateway",
            E::NetworkGateway {
                profile: profile(),
                source: GatewayConfigError::ZeroTimeout { field: "connect" },
                context: None,
            },
        ),
    ] {
        let report = error.diagnostic_report();
        if let E::Command { source, .. } = &error {
            assert_eq!(report.code, source.diagnostic_report().code);
            assert_eq!(error.diagnostic().code(), "invalid_command");
        }
        if let E::Policy { source, .. } = &error {
            assert_eq!(report.code, source.diagnostic_report().code);
            assert_eq!(error.diagnostic().code(), "invalid_policy");
        }
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        assert_eq!(CliError::Config(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

#[test]
fn gateway_config_variants_have_named_reports() {
    use cageforge::GatewayConfigError as E;
    for (name, error) in [
        ("gateway_zero_timeout", E::ZeroTimeout { field: "fixture" }),
        (
            "gateway_http_header_limit_too_small",
            E::HttpHeaderLimitTooSmall {
                actual: 1,
                minimum: 2,
            },
        ),
        (
            "gateway_limit_too_large",
            E::LimitTooLarge {
                field: "fixture",
                maximum: 1,
                actual: 2,
            },
        ),
    ] {
        let report = cageforge::gateway_config_diagnostic_report(&error);
        #[cfg(feature = "config")]
        {
            let wrapped = cageforge::ConfigError::NetworkGateway {
                profile: "fixture-profile".to_owned(),
                source: error,
                context: None,
            };
            assert_eq!(wrapped.diagnostic().code(), "invalid_network_gateway");
            let mut expected = report.clone();
            expected.profile = Some("fixture-profile".to_owned());
            assert_eq!(wrapped.diagnostic_report(), expected);
        }
        snapshot(name, &report);
    }
}
