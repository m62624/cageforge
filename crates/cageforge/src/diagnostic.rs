// SPDX-License-Identifier: Apache-2.0

//! Adapts owner-classified runtime input and permission-domain errors.

use cageforge_backend_api::{
    BackendDiagnostic, DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport,
    DiagnosticStage, NativeDiagnosticFact,
};
use cageforge_permissions::{
    OwnerDirectoryError, PermissionDiagnosticCategory, PermissionDiagnosticMetadata,
    PermissionError, StoreError,
};

/// Typed failures while constructing portable runtime inputs from a profile
/// and caller-supplied context. The original domain error remains the source.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuntimeInputError {
    /// Lexical validation of a workspace root failed.
    #[error("workspace root: {0}")]
    WorkspaceRoot(#[from] cageforge_path::PathResolutionError),
    /// The caller's runtime context failed a policy input invariant.
    #[error("runtime context: {0}")]
    Policy(#[from] cageforge_policy::PolicyError),
    /// Portable policy composition failed.
    #[error("policy composition: {0}")]
    Composition(#[from] cageforge_policy_compose::CompositionError),
}

impl RuntimeInputError {
    /// Returns the owning domain's portable report, with the workspace field
    /// attached only when that operation actually identified it.
    pub fn diagnostic_report(&self) -> DiagnosticReport {
        match self {
            Self::WorkspaceRoot(source) => {
                let mut report = source.diagnostic_report();
                report.field = Some("workspace_roots".to_owned());
                report
            }
            Self::Policy(source) => source.diagnostic_report(),
            Self::Composition(source) => source.diagnostic_report(),
        }
    }
}

/// Produces a portable report for a typed permission-model error.
pub fn permission_diagnostic_report(error: &PermissionError) -> DiagnosticReport {
    permission_report(error.diagnostic_metadata())
}

/// Produces a portable report for a typed permission-store error.
pub fn store_diagnostic_report(error: &StoreError) -> DiagnosticReport {
    permission_report(error.diagnostic_metadata())
}

/// Produces a portable report for a typed host-owned directory verification error.
pub fn owner_directory_diagnostic_report(error: &OwnerDirectoryError) -> DiagnosticReport {
    let mut report = permission_report(error.diagnostic_metadata());
    if let OwnerDirectoryError::Io(source) = error
        && let Some(fact) = host_io_fact(source)
    {
        report.platform = Some(std::env::consts::OS.to_owned());
        report.decision_source = Some(DiagnosticDecisionSource::Os);
        report.native.push(fact);
    }
    report
}

/// Describes a failure to open or initialize the caller's host-side JSONL journal.
pub fn diagnostic_log_open_report(error: &std::io::Error) -> DiagnosticReport {
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::Stream,
        "diagnostic_log_open_failed",
        DiagnosticStage::Prepare,
        "The diagnostic log could not be opened for streaming.",
    );
    report.operation = Some("open_diagnostic_log".into());
    if let Some(fact) = host_io_fact(error) {
        report.native.push(fact);
        report.decision_source = Some(DiagnosticDecisionSource::Os);
    }
    report
}

pub(crate) fn host_io_fact(error: &std::io::Error) -> Option<NativeDiagnosticFact> {
    let code = error.raw_os_error()?;
    #[cfg(unix)]
    let fact = NativeDiagnosticFact::Errno { code, api: None };
    #[cfg(windows)]
    let fact = NativeDiagnosticFact::Win32 {
        code: code as u32,
        api: None,
    };
    #[cfg(not(any(unix, windows)))]
    let fact = NativeDiagnosticFact::Unclassified { code: code as u32 };
    Some(fact)
}

fn permission_report(metadata: PermissionDiagnosticMetadata) -> DiagnosticReport {
    let category = match metadata.category {
        PermissionDiagnosticCategory::Permission => DiagnosticCategory::Permission,
        PermissionDiagnosticCategory::Unsupported => DiagnosticCategory::Unsupported,
        PermissionDiagnosticCategory::Internal => DiagnosticCategory::Internal,
    };
    let mut report = DiagnosticReport::new(
        category,
        metadata.code,
        DiagnosticStage::Authorize,
        metadata.summary,
    );
    report.operation = Some(metadata.operation.to_owned());
    report
}

/// Produces a portable report for a typed gateway configuration error.
pub fn gateway_config_diagnostic_report(
    error: &cageforge_network_proxy::GatewayConfigError,
) -> DiagnosticReport {
    let metadata = error.diagnostic_metadata();
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::Configuration,
        metadata.code,
        DiagnosticStage::ConfigResolve,
        metadata.summary,
    );
    report.operation = Some("validate_gateway_configuration".to_owned());
    report.field = Some(metadata.field.to_owned());
    report
}
