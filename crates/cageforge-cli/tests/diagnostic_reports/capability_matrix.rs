// SPDX-License-Identifier: Apache-2.0

//! Exhaustive portable capability-report contract, with no native execution.

use std::collections::BTreeSet;

use cageforge::{
    BackendCapabilities, BackendCapability, BackendContractError, BackendDiagnostic,
    DiagnosticCategory, DiagnosticResourceKind, DiagnosticStage, SandboxExecutionError,
};
use cageforge_cli::CliError;

use super::snapshot;

// One test-only list defines both iteration and an exhaustive match. A new
// BackendCapability variant cannot be added without extending this mapping.
macro_rules! matrix {
    ($($variant:ident => $family:literal),+ $(,)?) => {
        const CAPABILITIES: &[BackendCapability] = &[$(BackendCapability::$variant),+];
        fn family(capability: BackendCapability) -> &'static str {
            match capability { $(BackendCapability::$variant => $family),+ }
        }
    };
}

matrix! {
    CommandExecution => "Command execution",
    WorkingDirectory => "Working directory",
    StdioInherit => "Standard streams",
    StdioNull => "Standard streams",
    StdioPipe => "Standard streams",
    TimeoutBackendDefault => "Timeout policy",
    TimeoutLimit => "Timeout policy",
    TimeoutDisabled => "Timeout policy",
    FilesystemRestricted => "Filesystem policy",
    FilesystemUnrestricted => "Filesystem policy",
    FilesystemExternal => "External filesystem ownership",
    FilesystemScopes => "Filesystem policy",
    FilesystemExecutableMapping => "Executable roots",
    FilesystemAbsoluteScopes => "Filesystem policy",
    FilesystemWorkspaceScopes => "Filesystem policy",
    FilesystemRootScopes => "Filesystem policy",
    FilesystemMinimalScopes => "Filesystem policy",
    FilesystemTmpdirScopes => "Filesystem policy",
    FilesystemConventionalTemporaryScopes => "Filesystem policy",
    FilesystemGlobs => "Filesystem policy",
    FilesystemGlobScanDepth => "Filesystem policy",
    FilesystemReadOnlySubpaths => "Filesystem policy",
    FilesystemMissingPathBehavior => "Filesystem policy",
    FilesystemProtectedPaths => "Filesystem policy",
    NetworkDisabled => "Network policy",
    NetworkEnabled => "Network policy",
    NetworkExternal => "External network ownership",
    NetworkDomainRules => "Network policy",
    NetworkLocalAddressRestrictions => "Network policy",
    NetworkResolvedTargets => "Network policy",
    NetworkLocalIpcIsolation => "Local IPC policy",
    NetworkLocalIpcRules => "Local IPC policy",
    NetworkLocalIpcDenyRules => "Local IPC policy",
    NetworkWindowsNamedPipeRules => "Local IPC policy",
    NetworkWindowsNamedPipeOsPolicy => "Local IPC policy",
    EnvironmentAll => "Environment",
    EnvironmentCore => "Environment",
    EnvironmentNone => "Environment",
    EnvironmentFilters => "Environment",
    EnvironmentOverrides => "Environment",
}

#[test]
fn capability_diagnostic_matrix_is_exhaustive() {
    let matrix = include_str!("../../../cageforge-backend-api/capability-diagnostic-matrix.md");
    let actual_rows: BTreeSet<_> = matrix
        .lines()
        .filter(|line| line.starts_with("| `"))
        .collect();
    let mut expected_rows = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    for &capability in CAPABILITIES {
        let name = capability.diagnostic_name();
        assert!(capabilities.insert(name));
        assert!(!capability.to_string().is_empty());
        assert!(!BackendCapabilities::new().supports(capability));
        assert!(
            BackendCapabilities::new()
                .with(capability)
                .supports(capability)
        );
        let row = format!(
            "| `{name}` | {} | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |",
            family(capability)
        );
        assert!(expected_rows.insert(row));
        let error = BackendContractError::UnsupportedCapability { capability };
        let report = error.diagnostic_report();
        assert!(error.diagnostic_metadata().is_classified());
        assert_eq!(report.category, DiagnosticCategory::Unsupported);
        assert_eq!(report.code, "backend_unsupported_capability");
        assert_eq!(report.stage, DiagnosticStage::Prepare);
        assert_eq!(report.operation.as_deref(), Some("prepare"));
        assert!(report.platform.is_none());
        assert!(report.native.is_empty());
        assert!(report.decision_source.is_none());
        let resource = report.resource.as_ref().unwrap();
        assert_eq!(resource.kind, DiagnosticResourceKind::Capability);
        assert_eq!(resource.value.as_deref(), Some(name));
        let mut native_expected = report.clone();
        native_expected.platform = Some(std::env::consts::OS.to_owned());
        let wrapped = SandboxExecutionError::Prepare {
            source: Box::new(error),
        };
        assert_eq!(
            cageforge::native_diagnostic_report(&wrapped),
            native_expected
        );
        assert_eq!(
            CliError::Execution(wrapped).diagnostic_report(),
            native_expected
        );
        snapshot(&format!("capability_{name}_unsupported"), &report);
    }
    assert_eq!(
        actual_rows,
        expected_rows.iter().map(String::as_str).collect()
    );
    assert_eq!(
        matrix
            .lines()
            .filter(|line| line.starts_with("| `"))
            .count(),
        CAPABILITIES.len()
    );
}
