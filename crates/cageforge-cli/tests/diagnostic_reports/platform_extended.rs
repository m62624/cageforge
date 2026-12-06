// SPDX-License-Identifier: Apache-2.0

//! Shared portable report fixture contract. Each child suite checks its
//! typed error on its own platform, without launching a workload.

#[path = "platform_extended/macos.rs"]
mod macos;
#[path = "platform_extended/macos_components.rs"]
mod macos_components;
#[path = "platform_extended/windows.rs"]
mod windows;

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
    if evidence == "io" {
        report.decision_source = Some(Source::Os);
        report.native = vec![if platform == "macos" {
            NativeDiagnosticFact::Errno { code: 5, api: None }
        } else {
            NativeDiagnosticFact::Win32 { code: 5, api: None }
        }];
    } else if evidence == "cause" {
        report = report.with_cause(&DiagnosticReport::new(
            Category::Configuration,
            "command_empty_program",
            Stage::ConfigLoad,
            "The command program must not be empty.",
        ));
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
        _ => None,
    };
    assert!(
        registry
            .lines()
            .any(|entry| entry == row || variable_row.as_deref() == Some(entry)),
        "Missing registry row: {row}"
    );
}

macro_rules! report_case {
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
            assert_eq!($cli(wrapped).diagnostic_report(), owner);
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
            assert_eq!($cli(error).diagnostic_report(), owner);
            assert!(!owner.to_json().unwrap().contains("private-fixture-value"));
            assert!(!owner.render_human().contains("private-fixture-value"));
        }
    }};
}

use report_case;
