// SPDX-License-Identifier: Apache-2.0

//! Named snapshots of typed report classification. These fixtures do not
//! execute a workload, prove native policy enforcement, or discover denials.
//! Native jobs separately exercise real backend behavior.

#[path = "diagnostic_reports/capability_matrix.rs"]
mod capability_matrix;

#[cfg(target_os = "linux")]
#[path = "diagnostic_reports/linux.rs"]
mod linux;

#[path = "diagnostic_reports/platform_extended.rs"]
mod platform_extended;

#[path = "diagnostic_reports/portable.rs"]
mod portable;

use std::path::PathBuf;

use cageforge::{
    BackendCapability, BackendContractError, BackendDiagnostic, CompositionError,
    DiagnosticAuthority, DiagnosticCategory as Category, DiagnosticDecisionSource as Source,
    DiagnosticReport, DiagnosticResource, DiagnosticResourceKind, DiagnosticStage as Stage,
    DiagnosticWorkloadState, NativeDiagnosticFact, PolicyError, StoreError,
};
use cageforge_cli::CliError;

fn snapshot(name: &str, report: &DiagnosticReport) {
    let json: serde_json::Value = serde_json::from_str(&report.to_json().unwrap()).unwrap();
    assert_eq!(json, serde_json::to_value(report).unwrap());
    assert_registered_report(
        &json,
        matches!(
            name,
            "multiple_related_failures" | "multiple_related_failures_truncated"
        ),
    );
    let rendered = format!(
        "{}\n\nJSON:\n{}",
        report.render_human(),
        serde_json::to_string_pretty(&json).unwrap()
    );
    insta::assert_snapshot!(name, rendered);
}

fn assert_registered_report(report: &serde_json::Value, synthetic_fixture: bool) {
    let code = report["code"].as_str().unwrap();
    let category = report["category"].as_str().unwrap();
    let stage = report.get("stage").map(|stage| stage.as_str().unwrap());
    // The envelope-only fixtures deliberately use invented codes. Every
    // owner-classified report and causal summary must match the registry.
    let synthetic =
        synthetic_fixture && matches!(code, "fixture_launch" | "fixture_setup" | "fixture_cleanup");
    if !synthetic {
        let registry = include_str!("../../cageforge-backend-api/diagnostic-codes.md");
        let registered = registry
            .lines()
            .filter_map(|line| {
                let mut fields = line.strip_prefix("| ")?.strip_suffix(" |")?.split(" | ");
                let registered_code = fields.next()?;
                let registered_category = fields.next()?;
                let registered_stage = fields.next()?;
                if fields.next().is_some() {
                    return None;
                }
                Some((registered_code, registered_category, registered_stage))
            })
            .any(|(registered_code, registered_category, registered_stage)| {
                registered_code == code
                    && (registered_category == category
                        || registered_category.starts_with("varies by typed "))
                    && stage.is_none_or(|stage| {
                        registered_stage == stage
                            || registered_stage.starts_with("varies by typed ")
                    })
            });
        assert!(
            registered,
            "report or cause is not registered: {code}, {category}, {stage:?}"
        );
    }
    for field in ["causes", "related"] {
        if let Some(children) = report.get(field).and_then(serde_json::Value::as_array) {
            for child in children {
                assert_registered_report(child, synthetic_fixture);
            }
        }
    }
}

#[test]
fn approval_unavailable_is_not_an_owner_denial() {
    let denied = CliError::PermissionDenied.diagnostic_report();
    let unavailable = CliError::PermissionApprovalUnavailable.diagnostic_report();
    assert_eq!(denied.category, Category::PolicyDenied);
    assert_eq!(denied.decision_source, Some(Source::Owner));
    assert_eq!(denied.authority, Some(DiagnosticAuthority::TrustedOwner));
    assert_eq!(
        serde_json::to_value(&denied).unwrap()["authority"],
        "trusted_owner"
    );
    assert_eq!(unavailable.category, Category::Permission);
    assert_eq!(unavailable.decision_source, Some(Source::Unknown));
    assert_eq!(unavailable.authority, None);
    assert!(
        serde_json::to_value(&unavailable)
            .unwrap()
            .get("authority")
            .is_none()
    );
    let mut recorder = cageforge::DiagnosticTraceRecorder::new(Default::default());
    recorder.record_failure(&denied);
    recorder.record_failure(&unavailable);
    let trace = recorder.finish();
    assert_eq!(
        trace.events[0].attribution,
        cageforge::TraceAttribution::ConfirmedCause
    );
    assert_eq!(
        trace.events[1].attribution,
        cageforge::TraceAttribution::Unknown
    );
    for report in [&denied, &unavailable] {
        assert_eq!(
            report.workload_state,
            Some(DiagnosticWorkloadState::NotCreated)
        );
        snapshot(&report.code, report);
    }
}

#[test]
fn store_error_variants_have_named_reports() {
    for (name, error) in [
        (
            "store_path_not_absolute",
            StoreError::PathNotAbsolute {
                path: PathBuf::from("relative-store"),
            },
        ),
        (
            "store_read",
            StoreError::Read {
                message: "untrusted fixture text".to_owned(),
            },
        ),
        (
            "store_format",
            StoreError::Format {
                message: "untrusted fixture text".to_owned(),
            },
        ),
        (
            "store_unsupported_schema",
            StoreError::UnsupportedSchema(99),
        ),
        ("store_poisoned", StoreError::Poisoned),
        ("store_grant_mismatch", StoreError::GrantMismatch),
        ("store_non_persistent_grant", StoreError::NonPersistentGrant),
        (
            "store_write",
            StoreError::Write {
                message: "untrusted fixture text".to_owned(),
            },
        ),
        ("store_invalid_grant_id", StoreError::InvalidGrantId),
        ("store_grant_not_found", StoreError::GrantNotFound),
        (
            "store_listing_snapshot_expired",
            StoreError::ListingSnapshotExpired,
        ),
        (
            "store_invalid_page_size",
            StoreError::InvalidPageSize {
                requested: 0,
                maximum: 50,
            },
        ),
        ("store_invalid_cursor", StoreError::InvalidCursor),
        (
            "store_locked",
            StoreError::StoreLocked {
                message: "untrusted fixture text".to_owned(),
            },
        ),
    ] {
        let report = cageforge::store_diagnostic_report(&error);
        let cli = CliError::PermissionStore(error);
        assert_eq!(cli.diagnostic_report(), report);
        assert!(!report.to_json().unwrap().contains("untrusted fixture text"));
        snapshot(name, &report);
    }
}

#[test]
fn backend_contract_error_variants_have_named_reports() {
    let composition_error = || CompositionError::InvalidPathContext {
        source: PolicyError::EmptyPath,
    };
    for (name, error) in [
        (
            "contract_unsupported_capability",
            BackendContractError::UnsupportedCapability {
                capability: BackendCapability::StdioPipe,
            },
        ),
        (
            "contract_command_environment_mismatch",
            BackendContractError::CommandEnvironmentMismatch,
        ),
        (
            "contract_invalid_runtime_context",
            BackendContractError::InvalidRuntimeContext {
                source: composition_error(),
            },
        ),
        (
            "contract_environment_preparation",
            BackendContractError::EnvironmentPreparation {
                source: composition_error(),
            },
        ),
        (
            "contract_filesystem_evaluation",
            BackendContractError::FilesystemEvaluation {
                source: composition_error(),
            },
        ),
        (
            "contract_working_directory_denied",
            BackendContractError::WorkingDirectoryDenied {
                path: PathBuf::from("configured-directory"),
            },
        ),
        (
            "contract_working_directory_resolution",
            BackendContractError::WorkingDirectoryResolution {
                path: PathBuf::from("configured-directory"),
            },
        ),
        (
            "contract_missing_runtime_current_directory",
            BackendContractError::MissingRuntimeCurrentDirectory,
        ),
        (
            "contract_network_evaluation",
            BackendContractError::NetworkEvaluation {
                source: composition_error(),
            },
        ),
        (
            "contract_backend_identity_mismatch",
            BackendContractError::BackendIdentityMismatch,
        ),
        (
            "contract_backend_capabilities_mismatch",
            BackendContractError::BackendCapabilitiesMismatch,
        ),
    ] {
        snapshot(name, &error.diagnostic_report());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_classified_errors_have_named_reports() {
    use cageforge::LinuxBackendError;
    for (name, error) in [
        (
            "linux_bubblewrap_unavailable",
            LinuxBackendError::BubblewrapUnavailable,
        ),
        (
            "linux_helper_unavailable",
            LinuxBackendError::HardeningHelperUnavailable,
        ),
        (
            "linux_unsupported_capability",
            LinuxBackendError::UnsupportedCapability {
                capability: BackendCapability::StdioPipe,
            },
        ),
        (
            "linux_process_spawn_failed",
            LinuxBackendError::ProcessSpawnFailed {
                source: std::io::Error::from_raw_os_error(2),
            },
        ),
        (
            "linux_process_timed_out",
            LinuxBackendError::ProcessTimedOut,
        ),
        (
            "linux_boundary_termination_unconfirmed",
            LinuxBackendError::BoundaryTerminationUnconfirmed,
        ),
    ] {
        let report = error.diagnostic_report();
        assert_eq!(cageforge::native_diagnostic_report(&error), report);
        assert_eq!(CliError::Linux(error).diagnostic_report(), report);
        snapshot(name, &report);
    }
}

// Expected platform contracts are deliberately independent of the native
// classifiers. This allows the wire snapshots to be checked on every host;
// the platform-specific tests below compare the real typed error reports
// against these expected values on the appropriate host.
fn expected(
    platform: &'static str,
    category: Category,
    code: &'static str,
    stage: Stage,
    summary: &'static str,
) -> DiagnosticReport {
    let mut report = DiagnosticReport::new(category, code, stage, summary);
    report.platform = Some(platform.to_owned());
    report
}

fn macos_contracts() -> Vec<(&'static str, DiagnosticReport)> {
    let root = || {
        let mut r = expected(
            "macos",
            Category::Configuration,
            "macos_invalid_executable_root",
            Stage::Prepare,
            "The configured executable root is invalid or unavailable.",
        );
        r.field = Some("runtime.executable_roots".to_owned());
        r
    };
    let denial = |code, field: &str, operation: &str, message, path: &str| {
        let mut r = expected(
            "macos",
            Category::PolicyDenied,
            code,
            Stage::Prepare,
            message,
        );
        r.field = Some(field.to_owned());
        r.operation = Some(operation.to_owned());
        r.resource = Some(DiagnosticResource {
            kind: DiagnosticResourceKind::Path,
            value: Some(path.to_owned()),
        });
        r.workload_state = Some(DiagnosticWorkloadState::NotCreated);
        r.decision_source = Some(Source::CageforgePolicy);
        r
    };
    let mut start = expected(
        "macos",
        Category::Launch,
        "macos_process_start",
        Stage::Spawn,
        "The macOS execution process could not be started. The requested object and exact authorization cause are not established.",
    );
    start.operation = Some("create_process".to_owned());
    start.decision_source = Some(Source::Os);
    start.native = vec![NativeDiagnosticFact::Errno { code: 2, api: None }];
    let mut wait = expected(
        "macos",
        Category::Runtime,
        "macos_process_wait",
        Stage::Wait,
        "The macOS backend could not obtain the workload outcome. The exact cause is not established.",
    );
    wait.operation = Some("wait_process".to_owned());
    wait.decision_source = Some(Source::Os);
    wait.native = vec![NativeDiagnosticFact::Errno { code: 4, api: None }];
    let mut unsupported = expected(
        "macos",
        Category::Unsupported,
        "macos_unsupported_capability",
        Stage::Prepare,
        "The macOS backend cannot enforce a required capability.",
    );
    unsupported.resource = Some(DiagnosticResource {
        kind: DiagnosticResourceKind::Capability,
        value: Some("stdio_pipe".to_owned()),
    });
    vec![
        ("macos_executable_root_missing", {
            let mut report = root();
            report.code = "macos_executable_root_missing".to_owned();
            report.message = "The configured executable root does not exist.".to_owned();
            report.operation = Some("validate_executable_root".to_owned());
            report
        }),
        ("macos_executable_root_not_directory", {
            let mut report = root();
            report.code = "macos_executable_root_not_directory".to_owned();
            report.message = "The configured executable root is not a directory.".to_owned();
            report.operation = Some("validate_executable_root".to_owned());
            report
        }),
        ("macos_executable_root_invalid", root()),
        (
            "macos_executable_root_not_readable",
            denial(
                "macos_executable_root_read_denied",
                "runtime.executable_roots",
                "validate_executable_root",
                "The effective filesystem policy does not permit reading the configured executable root.",
                "/configured-runtime",
            ),
        ),
        (
            "macos_program_requires_executable_root",
            denial(
                "macos_program_requires_executable_root",
                "runtime.executable_roots",
                "validate_executable",
                "The executable was rejected by the effective executable-root policy.",
                "/configured-program",
            ),
        ),
        (
            "macos_program_requires_read",
            denial(
                "macos_program_requires_read",
                "command.program",
                "validate_executable",
                "The effective filesystem policy does not permit reading the executable.",
                "/configured-program",
            ),
        ),
        ("macos_process_start", start),
        ("macos_process_wait", wait),
        (
            "macos_process_timed_out",
            expected(
                "macos",
                Category::Timeout,
                "macos_process_timed_out",
                Stage::Wait,
                "The workload exceeded its deadline.",
            ),
        ),
        (
            "macos_boundary_termination_unconfirmed",
            expected(
                "macos",
                Category::Cleanup,
                "macos_boundary_termination_unconfirmed",
                Stage::Cleanup,
                "The macOS boundary could not confirm termination or complete cleanup.",
            ),
        ),
        ("macos_unsupported_capability", unsupported),
    ]
}

fn windows_contracts() -> Vec<(&'static str, DiagnosticReport)> {
    let mut unsupported = expected(
        "windows",
        Category::Unsupported,
        "windows_unsupported_capability",
        Stage::Prepare,
        "The Windows backend cannot enforce a required capability.",
    );
    unsupported.field = Some("capability".to_owned());
    unsupported.resource = Some(DiagnosticResource {
        kind: DiagnosticResourceKind::Capability,
        value: Some("stdio_pipe".to_owned()),
    });
    let native = |code, category, stage, operation: &str, summary| {
        let mut r = expected("windows", category, code, stage, summary);
        r.operation = Some(operation.to_owned());
        r.decision_source = Some(Source::Os);
        r.native = vec![NativeDiagnosticFact::Win32 { code: 5, api: None }];
        r
    };
    vec![
        ("windows_unsupported_capability", unsupported),
        (
            "windows_runner_launch",
            expected(
                "windows",
                Category::Launch,
                "windows_runner_launch",
                Stage::Spawn,
                "The Windows command runner could not be started. The exact authorization cause is not established.",
            ),
        ),
        (
            "windows_process_timed_out",
            expected(
                "windows",
                Category::Timeout,
                "windows_process_timed_out",
                Stage::Wait,
                "The workload exceeded its deadline.",
            ),
        ),
        (
            "windows_runner_setup_failed",
            native(
                "windows_runner_setup_failed",
                Category::Setup,
                Stage::Spawn,
                "prepare_launch",
                "Windows launch preparation failed. The exact authorization cause is not established.",
            ),
        ),
        (
            "windows_process_creation_failed",
            native(
                "windows_process_creation_failed",
                Category::Launch,
                Stage::Spawn,
                "create_process",
                "Windows process creation failed. The requested object and exact authorization cause are not established.",
            ),
        ),
        (
            "windows_runner_wait_failed",
            native(
                "windows_runner_wait_failed",
                Category::Runtime,
                Stage::Wait,
                "wait_process",
                "Windows could not obtain the workload outcome. The exact cause is not established.",
            ),
        ),
        (
            "windows_runner_cleanup_failed",
            native(
                "windows_runner_cleanup_failed",
                Category::Cleanup,
                Stage::Cleanup,
                "terminate_process",
                "Windows could not complete workload termination. The exact cause is not established.",
            ),
        ),
    ]
}

#[test]
fn windows_named_pipe_owner_guidance_is_preserved_in_shared_report() {
    let mut report = expected(
        "windows",
        Category::Unsupported,
        "windows_unsupported_capability",
        Stage::Prepare,
        "Strict Windows named-pipe isolation is unavailable for this command.",
    );
    report.field = Some("local_ipc.windows_named_pipe_mode".to_owned());
    report.resource = Some(DiagnosticResource {
        kind: DiagnosticResourceKind::Capability,
        value: Some(
            BackendCapability::NetworkWindowsNamedPipeRules
                .diagnostic_name()
                .to_owned(),
        ),
    });
    // Preserve the explicit owner-facing guidance from main, not an inferred
    // suggestion based on an opaque operating-system status.
    report.hint = Some(r#"If owner policy permits, explicitly set windows_named_pipe_mode = "os_policy" in the owner-controlled Windows profile."#.to_owned());
    #[cfg(target_os = "windows")]
    {
        let error = cageforge::WindowsBackendError::UnsupportedCapability {
            capability: BackendCapability::NetworkWindowsNamedPipeRules,
        };
        let metadata = error.diagnostic_metadata();
        assert_eq!(
            metadata.guidance(),
            Some(("unsupported", report.hint.as_deref().unwrap()))
        );
        assert_eq!(error.diagnostic_report(), report);
        assert_eq!(cageforge::native_diagnostic_report(&error), report);
        assert_eq!(CliError::Windows(error).diagnostic_report(), report);
    }
    snapshot("windows_named_pipe_owner_guidance", &report);
}

#[cfg(target_os = "windows")]
#[test]
fn missing_windows_network_support_has_one_actionable_report() {
    let error = cageforge::WindowsBackendError::PsecUnavailable {
        operation: "load processmodel.dll",
        native_code: 126,
    };
    let report = error.diagnostic_report();
    assert_eq!(report.code, "windows_psec_unavailable");
    assert_eq!(report.category, Category::Unsupported);
    assert_eq!(report.stage, Stage::Prepare);
    assert_eq!(report.operation.as_deref(), Some("load processmodel.dll"));
    assert!(
        report
            .hint
            .as_deref()
            .unwrap()
            .contains(r#"network.mode = "disabled""#)
    );
    assert_registered_report(&serde_json::to_value(&report).unwrap(), false);
    assert_eq!(cageforge::native_diagnostic_report(&error), report);
    assert_eq!(CliError::Windows(error).diagnostic_report(), report);
}

#[test]
fn macos_and_windows_report_contract_snapshots() {
    for (name, report) in macos_contracts().into_iter().chain(windows_contracts()) {
        snapshot(name, &report);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_typed_error_reports_match_snapshotted_contract() {
    use cageforge::{MacosBackendError as E, MacosFilesystemError as F};
    let root = || PathBuf::from("/configured-runtime");
    let program = || PathBuf::from("/configured-program");
    let errors = [
        E::Filesystem(F::ExecutableRootMissing { path: root() }),
        E::Filesystem(F::ExecutableRootNotDirectory { path: root() }),
        E::Filesystem(F::InvalidExecutableRoot { path: root() }),
        E::Filesystem(F::ExecutableRootNotReadable { path: root() }),
        E::Filesystem(F::ProgramRequiresExecutableRoot { path: program() }),
        E::Filesystem(F::ProgramRequiresRead { path: program() }),
        E::ProcessStart {
            source: std::io::Error::from_raw_os_error(2),
        },
        E::ProcessWait {
            source: std::io::Error::from_raw_os_error(4),
        },
        E::ProcessTimedOut,
        E::BoundaryTerminationUnconfirmed,
        E::UnsupportedCapability {
            capability: BackendCapability::StdioPipe,
        },
    ];
    let contracts = macos_contracts();
    assert_eq!(contracts.len(), errors.len());
    for ((name, expected), error) in contracts.into_iter().zip(errors) {
        assert_eq!(error.diagnostic_report(), expected, "{name}");
        assert_eq!(
            cageforge::native_diagnostic_report(&error),
            expected,
            "{name}"
        );
        assert_eq!(
            CliError::Macos(error).diagnostic_report(),
            expected,
            "{name}"
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn windows_typed_error_reports_match_snapshotted_contract() {
    use cageforge::{
        WindowsBackendError as E, WindowsRunnerFailureCode as Code,
        WindowsRunnerFailureStage as Phase,
    };
    let native = |stage, code| E::RunnerFailure {
        stage,
        code,
        native_code: Some(5),
        detail: "untrusted fixture text".to_owned(),
    };
    let errors = [
        E::UnsupportedCapability {
            capability: BackendCapability::StdioPipe,
        },
        E::RunnerLaunch {
            source: Box::new(std::io::Error::other("fixture")),
        },
        E::ProcessTimedOut,
        native(Phase::Request, Code::RequestFrame),
        native(Phase::Process, Code::ProcessStart),
        native(Phase::Wait, Code::ProcessWait),
        native(Phase::Termination, Code::JobTerminate),
    ];
    let contracts = windows_contracts();
    assert_eq!(contracts.len(), errors.len());
    for ((name, expected), error) in contracts.into_iter().zip(errors) {
        assert_eq!(error.diagnostic_report(), expected, "{name}");
        assert_eq!(
            cageforge::native_diagnostic_report(&error),
            expected,
            "{name}"
        );
        assert_eq!(
            CliError::Windows(error).diagnostic_report(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn typed_execution_errors_preserve_primary_and_related_sources() {
    use cageforge::SandboxExecutionError as E;
    let primary = || E::Spawn {
        source: Box::new(std::io::Error::from_raw_os_error(2)),
    };
    let secondary = || E::Kill {
        source: Box::new(std::io::Error::from_raw_os_error(5)),
    };
    let error = primary()
        .with_related(secondary())
        .with_related(secondary());
    assert_eq!(error.related_errors().len(), 2);
    assert!(std::error::Error::source(&error).unwrap().is::<E>());
    assert!(
        std::error::Error::source(error.related_errors().first().unwrap())
            .unwrap()
            .is::<std::io::Error>()
    );
    assert_eq!(error.to_string(), primary().to_string());
    let actual = cageforge::native_diagnostic_report(&error);
    assert_eq!(actual.code, "native_spawn_failed");
    assert_eq!(actual.related.len(), 2);
    assert_eq!(actual.related[0], actual.related[1]);
    assert!(actual.causes.is_empty());
    for platform in ["linux", "macos", "windows"] {
        let fact = |code| {
            if platform == "windows" {
                NativeDiagnosticFact::Win32 {
                    code: code as u32,
                    api: None,
                }
            } else {
                NativeDiagnosticFact::Errno { code, api: None }
            }
        };
        let mut first = DiagnosticReport::new(
            Category::Launch,
            "native_spawn_failed",
            Stage::Spawn,
            "Sandbox launch failed. The exact authorization cause is not established.",
        );
        first.platform = Some(platform.to_owned());
        first.operation = Some("launch".to_owned());
        first.decision_source = Some(Source::Os);
        first.native.push(fact(2));
        let mut cleanup = DiagnosticReport::new(
            Category::Cleanup,
            "native_termination_failed",
            Stage::Cleanup,
            "Sandbox termination failed. The exact authorization cause is not established.",
        );
        cleanup.platform = Some(platform.to_owned());
        cleanup.operation = Some("terminate".to_owned());
        cleanup.decision_source = Some(Source::Os);
        cleanup.native.push(fact(5));
        let expected = first.with_related(cleanup.clone()).with_related(cleanup);
        if std::env::consts::OS == platform {
            assert_eq!(actual, expected);
            assert_eq!(
                CliError::Execution(
                    primary()
                        .with_related(secondary())
                        .with_related(secondary())
                )
                .diagnostic_report(),
                expected
            );
        }
        snapshot(
            &format!("typed_related_execution_errors_{platform}"),
            &expected,
        );
    }
    let mut bounded = primary();
    for _ in 0..10 {
        bounded = bounded.with_related(secondary());
    }
    assert_eq!(bounded.related_errors().len(), 10);
    let report = cageforge::native_diagnostic_report(&bounded);
    assert_eq!(report.related.len(), 8);
    assert_eq!(report.related_dropped, Some(2));
}

#[test]
fn multiple_failures_preserve_primary_and_independent_repetitions() {
    let primary = DiagnosticReport::new(
        Category::Launch,
        "fixture_launch",
        Stage::Spawn,
        "The operation failed.",
    );
    let cause = DiagnosticReport::new(
        Category::Setup,
        "fixture_setup",
        Stage::Prepare,
        "The required component was unavailable.",
    );
    let mut cleanup = DiagnosticReport::new(
        Category::Cleanup,
        "fixture_cleanup",
        Stage::Cleanup,
        "Cleanup could not finish.",
    );
    cleanup.operation = Some("close resource".to_owned());
    let report = primary
        .clone()
        .with_cause(&cause)
        .with_related(cleanup.clone())
        .with_related(cleanup.clone());
    assert_eq!(report.code, primary.code);
    assert_eq!(report.category, primary.category);
    assert_eq!(report.causes.len(), 1);
    assert_eq!(report.related, [cleanup.clone(), cleanup]);
    snapshot("multiple_related_failures", &report);
    let mut limited = report;
    for _ in 0..10 {
        limited = limited.with_cause(&cause).with_related(primary.clone());
    }
    assert_eq!(limited.causes.len(), 8);
    assert_eq!(limited.causes_dropped, Some(3));
    assert_eq!(limited.related.len(), 8);
    assert_eq!(limited.related_dropped, Some(4));
    snapshot("multiple_related_failures_truncated", &limited);
}

#[test]
fn process_access_errors_have_named_reports() {
    use cageforge::ProcessAccessError as Error;
    for (name, error) in [
        ("process_handle_closed", Error::ProcessClosed),
        (
            "process_runtime_state_unavailable",
            Error::RuntimeStateUnavailable,
        ),
        ("process_state_unavailable", Error::ProcessStateUnavailable),
        ("stream_state_unavailable", Error::StreamStateUnavailable),
        ("stream_unavailable", Error::StreamUnavailable),
        (
            "stream_direction_unsupported",
            Error::StreamDirectionUnsupported,
        ),
        ("stream_invalid_read_size", Error::InvalidReadSize),
        (
            "stream_read_failed",
            Error::ReadFailed {
                source: std::io::Error::other("private-fixture-value"),
            },
        ),
        (
            "stream_write_failed",
            Error::WriteFailed {
                source: std::io::Error::other("private-fixture-value"),
            },
        ),
    ] {
        let report = error.diagnostic_report();
        assert_eq!(report.code, name);
        assert!(report.native.is_empty());
        assert!(report.decision_source.is_none());
        assert!(!report.to_json().unwrap().contains("private-fixture-value"));
        assert!(!report.render_human().contains("private-fixture-value"));
        snapshot(name, &report);
    }
}

#[test]
fn standard_stream_io_preserves_status_namespace_not_policy_denial() {
    use cageforge::ProcessAccessError;
    let error = ProcessAccessError::ReadFailed {
        source: std::io::Error::from_raw_os_error(5),
    };
    let report = error.diagnostic_report();
    assert_eq!(report.category, Category::Stream);
    assert_eq!(report.decision_source, Some(Source::Os));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(
        report.native,
        [NativeDiagnosticFact::Errno { code: 5, api: None }]
    );
    #[cfg(target_os = "windows")]
    assert_eq!(
        report.native,
        [NativeDiagnosticFact::Win32 { code: 5, api: None }]
    );
    assert!(std::error::Error::source(&error).is_some());
}
