// SPDX-License-Identifier: Apache-2.0

//! Shared portable report fixture contract. Each child suite checks its
//! typed error on its own platform, without launching a workload.

macro_rules! report_case {
    ($platform:literal, $name:literal, $code:literal, $class:expr, $operation:literal, $summary:literal, $evidence:literal; $error:expr, $wrap:path, $cli:path, $direct:path) => {{
        report_case!($platform, $name, $code, $class, $operation, $summary, $evidence; $error, $wrap, $cli);
        #[cfg(target_os = $platform)]
        {
            let expected = $crate::platform_extended::contract($platform, $code, $class, $operation, $summary, $evidence);
            assert_eq!($direct($error).diagnostic_report(), expected, "{}", $name);
        }
    }};
    ($platform:literal, $name:literal, $code:literal, $class:expr, $operation:literal, $summary:literal, $evidence:literal; $error:expr) => {{
        let expected = $crate::platform_extended::contract($platform, $code, $class, $operation, $summary, $evidence);
        $crate::platform_extended::check_registry(&expected);
        $crate::snapshot($name, &expected);
        #[cfg(target_os = $platform)]
        {
            use cageforge::BackendDiagnostic;
            let error = $error;
            let owner = error.diagnostic_report();
            assert_eq!(owner, expected, "{}", $name);
            assert_eq!(cageforge::native_diagnostic_report(&error), owner);
            assert!(!owner.to_json().unwrap().contains("private-fixture-value"));
            assert!(!owner.render_human().contains("private-fixture-value"));
        }
    }};

    ($platform:literal, $name:literal, $code:literal, $class:expr, $operation:literal, $summary:literal, $evidence:literal; $error:expr, $wrap:path, $cli:path) => {{
        let expected = $crate::platform_extended::contract(
            $platform, $code, $class, $operation, $summary, $evidence,
        );
        $crate::platform_extended::check_registry(&expected);
        $crate::snapshot($name, &expected);
        #[cfg(target_os = $platform)]
        {
            use cageforge::BackendDiagnostic;
            let error = $error;
            let owner = error.diagnostic_report();
            assert_eq!(owner, expected, "{}", $name);
            assert_eq!(cageforge::native_diagnostic_report(&error), owner);
            let wrapped = $wrap(error);
            assert_eq!(wrapped.diagnostic_report(), owner);
            assert_eq!(cageforge::native_diagnostic_report(&wrapped), owner);
            $crate::platform_extended::assert_cli_report($cli(wrapped), &owner);
            assert!(!owner.to_json().unwrap().contains("private-fixture-value"));
            assert!(!owner.render_human().contains("private-fixture-value"));
        }
    }};
    ($platform:literal, $name:literal, $code:literal, $class:expr, $operation:literal, $summary:literal, $evidence:literal; $error:expr, $cli:path) => {{
        let expected = $crate::platform_extended::contract(
            $platform, $code, $class, $operation, $summary, $evidence,
        );
        $crate::platform_extended::check_registry(&expected);
        $crate::snapshot($name, &expected);
        #[cfg(target_os = $platform)]
        {
            use cageforge::BackendDiagnostic;
            let error = $error;
            let owner = error.diagnostic_report();
            assert_eq!(owner, expected, "{}", $name);
            assert_eq!(cageforge::native_diagnostic_report(&error), owner);
            $crate::platform_extended::assert_cli_report($cli(error), &owner);
            assert!(!owner.to_json().unwrap().contains("private-fixture-value"));
            assert!(!owner.render_human().contains("private-fixture-value"));
        }
    }};
}

#[path = "platform_extended/macos.rs"]
mod macos;
#[path = "platform_extended/macos_components.rs"]
mod macos_components;
#[path = "platform_extended/windows.rs"]
mod windows;
#[path = "platform_extended/windows_setup.rs"]
mod windows_setup;
#[path = "platform_extended/windows_setup_components.rs"]
mod windows_setup_components;

use cageforge::{
    DiagnosticCategory as Category, DiagnosticDecisionSource as Source, DiagnosticReport,
    DiagnosticStage as Stage, NativeDiagnosticFact,
};

use super::expected;

fn contract(
    platform: &'static str,
    code: &'static str,
    classification: (Category, Stage),
    operation: &str,
    message: &'static str,
    evidence: &str,
) -> DiagnosticReport {
    let mut report = expected(platform, classification.0, code, classification.1, message);
    report.operation = Some(operation.to_owned());
    report.decision_source = Some(Source::Unknown);
    match evidence {
        "io" => {
            report.decision_source = Some(Source::Os);
            report.native = vec![if platform == "macos" {
                NativeDiagnosticFact::Errno { code: 5, api: None }
            } else {
                NativeDiagnosticFact::Win32 { code: 5, api: None }
            }];
        }
        "filesystem_shape_cause" | "network_combination_cause" => {
            let (code, message) = if evidence == "filesystem_shape_cause" {
                (
                    "windows_filesystem_external_ownership",
                    "This backend does not support external filesystem ownership.",
                )
            } else {
                (
                    "windows_network_external_ownership",
                    "This backend does not support external network ownership.",
                )
            };
            report = report.with_cause(&DiagnosticReport::new(
                Category::Unsupported,
                code,
                Stage::Prepare,
                message,
            ));
        }
        "cause" => {
            report = report.with_cause(&DiagnosticReport::new(
                Category::Configuration,
                "command_empty_program",
                Stage::ConfigLoad,
                "The command program must not be empty.",
            ));
        }
        "hresult" => {
            report.decision_source = Some(Source::Os);
            report.native.push(NativeDiagnosticFact::Hresult {
                code: 0x80004005,
                api: None,
            });
        }
        "net_api" => {
            report.decision_source = Some(Source::Os);
            report.native.push(NativeDiagnosticFact::NetApi { code: 5 });
        }
        "win32" | "account_cause" | "elevation_cause" => {
            report.decision_source = Some(Source::Os);
            report
                .native
                .push(NativeDiagnosticFact::Win32 { code: 5, api: None });
            let cause = match evidence {
                "account_cause" => Some(DiagnosticReport::new(
                    Category::Setup,
                    "windows_account_lookup_sid_read",
                    Stage::Prepare,
                    "A Windows setup account could not be resolved.",
                )),
                "elevation_cause" => Some(DiagnosticReport::new(
                    Category::Setup,
                    "windows_elevation_wait",
                    Stage::Wait,
                    "Waiting for the Windows setup helper failed.",
                )),
                _ => None,
            };
            if let Some(cause) = cause {
                report = report.with_cause(&cause);
            }
        }
        "verification_cause" => {
            report = report.with_cause(&DiagnosticReport::new(
                Category::Setup,
                "windows_account_verify_disabled",
                Stage::Prepare,
                "A Windows setup account is disabled.",
            ));
        }
        "exit" | "exit_io" => {
            report
                .native
                .push(NativeDiagnosticFact::ProcessExit { code: 0xc0000005 });
            if evidence == "exit_io" {
                report
                    .native
                    .push(NativeDiagnosticFact::Win32 { code: 5, api: None });
                report.decision_source = Some(Source::Os);
            }
        }
        "unclassified" => report
            .native
            .push(NativeDiagnosticFact::Unclassified { code: 5 }),
        "stdin" | "stdout" | "stderr" | "stdin_win32" | "stdout_win32" | "stderr_win32" => {
            let (stream, has_native) = evidence
                .strip_suffix("_win32")
                .map_or((evidence, false), |stream| (stream, true));
            report.field = Some(format!("stdio.{stream}"));
            if has_native {
                report.decision_source = Some(Source::Os);
                report
                    .native
                    .push(NativeDiagnosticFact::Win32 { code: 5, api: None });
            }
        }
        "owner" => report.decision_source = Some(Source::Owner),
        "" => {}
        _ => panic!("unknown test evidence: {evidence}"),
    }
    report
}

fn check_registry(report: &DiagnosticReport) {
    let category = serde_json::to_value(report.category).unwrap();
    let stage = serde_json::to_value(report.stage).unwrap();
    let row = format!(
        "| {} | {} | {} |",
        report.code,
        category.as_str().unwrap(),
        stage.as_str().unwrap()
    );
    let registry = include_str!("../../../cageforge-backend-api/diagnostic-codes.md");
    // A few owner codes cover multiple explicit typed stages or operations.
    let variable_row = match report.code.as_str() {
        "macos_helper_io" | "macos_helper_control" => Some(format!(
            "| {} | varies by typed operation | varies by typed operation |",
            report.code
        )),
        "macos_helper_timeout" => {
            Some("| macos_helper_timeout | timeout | varies by typed operation |".to_owned())
        }
        "macos_helper_remote_failure" => Some(
            "| macos_helper_remote_failure | varies by typed stage | varies by typed stage |"
                .to_owned(),
        ),
        "windows_setup_helper_failed" => Some(
            "| windows_setup_helper_failed | varies by typed stage | varies by typed stage |"
                .to_owned(),
        ),
        _ => None,
    };
    assert!(
        registry
            .lines()
            .any(|entry| entry == row || variable_row.as_deref() == Some(entry)),
        "Missing registry row: {row}"
    );
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn assert_cli_report(error: cageforge_cli::CliError, owner: &cageforge::DiagnosticReport) {
    let mut cli = error.diagnostic_report();
    if owner.code == "macos_seatbelt_executable" {
        assert!(cli.hint.take().unwrap().contains("sandbox-exec"));
    }
    assert_eq!(&cli, owner);
}
