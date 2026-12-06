// SPDX-License-Identifier: Apache-2.0

//! Adapts owner-classified permission-domain errors to the portable report.

use cageforge_backend_api::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};
use cageforge_permissions::{
    PermissionDiagnosticCategory, PermissionDiagnosticMetadata, PermissionError, StoreError,
};

/// Produces a portable report for a typed permission-model error.
pub fn permission_diagnostic_report(error: &PermissionError) -> DiagnosticReport {
    permission_report(error.diagnostic_metadata())
}

/// Produces a portable report for a typed permission-store error.
pub fn store_diagnostic_report(error: &StoreError) -> DiagnosticReport {
    permission_report(error.diagnostic_metadata())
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
