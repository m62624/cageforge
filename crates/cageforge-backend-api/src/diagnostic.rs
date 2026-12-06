// SPDX-License-Identifier: Apache-2.0

//! Shared metadata for native backend diagnostics.

use crate::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};

/// Stable presentation metadata for one native backend failure.
///
/// The metadata is deliberately smaller than the backend's error enum. The
/// native backend remains the owner of the typed error and its platform
/// details; this value gives adapters a stable code and, when applicable, the
/// portable configuration field that caused the failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendDiagnosticMetadata {
    code: &'static str,
    field: Option<&'static str>,
    classification: Option<DiagnosticClassification>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiagnosticClassification {
    code: &'static str,
    category: DiagnosticCategory,
    stage: DiagnosticStage,
    summary: &'static str,
    platform: Option<&'static str>,
}

impl BackendDiagnosticMetadata {
    /// Creates metadata for a backend failure.
    pub const fn new(code: &'static str, field: Option<&'static str>) -> Self {
        Self {
            code,
            field,
            classification: None,
        }
    }

    /// Adds a domain-owned classification without changing the legacy code
    /// or logical configuration field.
    pub const fn with_classification(
        mut self,
        code: &'static str,
        category: DiagnosticCategory,
        stage: DiagnosticStage,
        summary: &'static str,
        platform: Option<&'static str>,
    ) -> Self {
        self.classification = Some(DiagnosticClassification {
            code,
            category,
            stage,
            summary,
            platform,
        });
        self
    }

    /// Returns an owned report. Unclassified metadata remains explicitly
    /// unknown rather than inferring a policy decision from a generic code.
    pub fn diagnostic_report(self) -> DiagnosticReport {
        let mut report = match self.classification {
            Some(classification) => {
                let mut report = DiagnosticReport::new(
                    classification.category,
                    classification.code,
                    classification.stage,
                    classification.summary,
                );
                report.platform = classification.platform.map(str::to_owned);
                report
            }
            None => DiagnosticReport::new(
                DiagnosticCategory::Internal,
                self.code,
                DiagnosticStage::Unknown,
                "A native operation failed. Its stage and authorization cause are unknown.",
            ),
        };
        report.field = self.field.map(str::to_owned);
        report
    }

    /// Whether this metadata has an explicit report classification.
    pub const fn is_classified(self) -> bool {
        self.classification.is_some()
    }

    /// Returns the stable diagnostic code.
    pub const fn code(self) -> &'static str {
        self.code
    }

    /// Returns the portable configuration field associated with the failure.
    pub const fn field(self) -> Option<&'static str> {
        self.field
    }
}

/// Supplies stable presentation metadata for a concrete backend error.
///
/// Implement this for the backend's public top-level error and for nested
/// error types when callers may receive them directly. The implementation is
/// responsible for preserving the backend-specific typed error; this trait is
/// only an adapter-facing classification layer.
pub trait BackendDiagnostic {
    /// Classifies this error without replacing or flattening the typed error.
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata;

    /// Produces a portable report without replacing the original typed error.
    fn diagnostic_report(&self) -> DiagnosticReport {
        self.diagnostic_metadata().diagnostic_report()
    }
}
