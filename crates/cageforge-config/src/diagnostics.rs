// SPDX-License-Identifier: Apache-2.0

//! Stable diagnostic values for presenting [`crate::ConfigError`] to tools.
//!
//! The diagnostic shape is intended for editors, CLIs, and JSON-producing
//! integrations; typed [`crate::ConfigError`] remains the primary Rust error.

use cageforge_backend_api::{
    DiagnosticCategory, DiagnosticLocation, DiagnosticReport, DiagnosticStage,
};

use crate::{ConfigError, ProfileSourceContext, SourceLocation};
use serde::Serialize;
use std::fmt;
use std::path::Path;

/// Severity of a configuration diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// The configuration cannot be safely used.
    Error,
}

/// A stable, machine-readable description of a configuration problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigDiagnostic {
    code: &'static str,
    severity: DiagnosticSeverity,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<SourceLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_path: Option<std::path::PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<cageforge_permissions::PlatformId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
}

impl ConfigDiagnostic {
    /// Returns the stable diagnostic code.
    pub fn code(&self) -> &str {
        self.code
    }

    /// Returns the diagnostic severity.
    pub fn severity(&self) -> DiagnosticSeverity {
        self.severity
    }

    /// Returns the human-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the affected profile, when the error belongs to one profile.
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// Returns the logical configuration field, when one is known.
    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    /// Returns the source location, when the parser supplied one.
    pub fn location(&self) -> Option<SourceLocation> {
        self.location
    }

    /// Returns the TOML path associated with the diagnostic.
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Returns the selected platform overlay, when one was resolved.
    pub const fn platform(&self) -> Option<cageforge_permissions::PlatformId> {
        self.platform
    }

    /// Returns the command associated with a runtime failure, when known.
    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }

    /// Builds a diagnostic for a native failure while retaining the resolved
    /// profile's source metadata. The native error itself remains the typed
    /// source error owned by the caller.
    pub fn for_runtime_failure(
        source: &ProfileSourceContext,
        code: &'static str,
        message: impl Into<String>,
        field: Option<&str>,
    ) -> Self {
        Self {
            code,
            severity: DiagnosticSeverity::Error,
            message: message.into(),
            profile: Some(source.profile().to_owned()),
            field: field.map(str::to_owned),
            location: field
                .and_then(|value| source.field_location(value))
                .or_else(|| source.profile_location()),
            config_path: source.config_path().map(std::path::Path::to_path_buf),
            platform: source.platform(),
            command: source.command().map(str::to_owned),
        }
    }

    /// Serializes this diagnostic as a JSON object.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Renders one concise human-readable diagnostic for command-line tools.
    pub fn render_human(&self) -> String {
        let source = self.config_path().map_or_else(
            || "<inline TOML>".to_owned(),
            |path| path.display().to_string(),
        );
        let location = self.location.map_or_else(
            || source.clone(),
            |location| format!("{source}:{}:{}", location.line, location.column),
        );
        let mut output = format!("[{}] {}\n  --> {location}", self.code, self.message);
        if let Some(profile) = self.profile.as_deref() {
            output.push_str(&format!("\n  profile: {profile}"));
        }
        if let Some(platform) = self.platform {
            output.push_str(&format!("\n  platform: {}", platform.as_str()));
        }
        if let Some(command) = self.command.as_deref() {
            output.push_str(&format!("\n  command: {command}"));
        }
        if let Some(field) = self.field.as_deref() {
            output.push_str(&format!("\n  field: {field}"));
        }
        output
    }
}

impl fmt::Display for ConfigDiagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.render_human())
    }
}

impl ConfigError {
    /// Produces a portable version-one report without copying untrusted TOML,
    /// argument values or OS-provided messages into its English summary.
    /// The legacy diagnostic and original typed error remain available.
    pub fn diagnostic_report(&self) -> DiagnosticReport {
        let (stage, summary) = match self {
            Self::InvalidToml { .. } => (
                DiagnosticStage::ConfigLoad,
                "The configuration TOML could not be parsed or contains an unknown field.",
            ),
            Self::ReadFile { .. } => (
                DiagnosticStage::ConfigLoad,
                "The configuration file could not be read. The native error code is unavailable.",
            ),
            Self::InvalidProfileName { .. } => (
                DiagnosticStage::ConfigResolve,
                "The configuration contains an invalid profile name.",
            ),
            Self::UnknownProfile { .. } => (
                DiagnosticStage::ConfigResolve,
                "The selected profile does not exist.",
            ),
            Self::NoDefaultProfile { .. } => (
                DiagnosticStage::ConfigResolve,
                "No default profile is configured.",
            ),
            Self::ResolutionInvariant { .. } => (
                DiagnosticStage::ConfigResolve,
                "Profile resolution encountered an internal invariant failure.",
            ),
            Self::ProfileCycle { .. } => (
                DiagnosticStage::ConfigResolve,
                "Profile inheritance contains a cycle.",
            ),
            Self::InvalidValue { .. } => (
                DiagnosticStage::ConfigResolve,
                "A profile field contains an invalid or incomplete value.",
            ),
            Self::MissingCommandProgram { .. } => (
                DiagnosticStage::ConfigResolve,
                "The resolved command has no executable.",
            ),
            Self::Policy { .. } => (
                DiagnosticStage::ConfigResolve,
                "The resolved profile contains an invalid policy.",
            ),
            Self::Command { .. } => (
                DiagnosticStage::ConfigResolve,
                "The resolved profile contains an invalid command.",
            ),
            Self::NetworkGateway { .. } => (
                DiagnosticStage::ConfigResolve,
                "The resolved profile contains an invalid network gateway setting.",
            ),
        };
        let diagnostic = self.diagnostic();
        let category = if matches!(self, Self::ResolutionInvariant { .. }) {
            DiagnosticCategory::Internal
        } else {
            DiagnosticCategory::Configuration
        };
        let mut report = DiagnosticReport::new(category, diagnostic.code(), stage, summary);
        report.profile = diagnostic.profile().map(str::to_owned);
        report.field = diagnostic.field().map(str::to_owned);
        report.platform = diagnostic
            .platform()
            .map(|platform| platform.as_str().to_owned());
        report.config_path = diagnostic
            .config_path()
            .map(|path| path.display().to_string())
            .or_else(|| match self {
                Self::ReadFile { path, .. } => Some(path.display().to_string()),
                _ => None,
            });
        report.location = diagnostic.location().map(|location| DiagnosticLocation {
            line: location.line,
            column: location.column,
            offset: location.offset,
            length: location.length,
        });
        report
    }

    /// Converts this typed error into a stable diagnostic for UIs, CLIs, or
    /// structured application logs.
    pub fn diagnostic(&self) -> ConfigDiagnostic {
        let (code, profile, field, intrinsic_location) = match self {
            Self::InvalidToml { location, .. } => ("invalid_toml", None, None, *location),
            Self::ReadFile { .. } => ("config_file_unreadable", None, None, None),
            Self::InvalidProfileName { .. } => ("invalid_profile_name", None, None, None),
            Self::UnknownProfile { .. } => ("unknown_profile", None, None, None),
            Self::NoDefaultProfile { .. } => ("missing_default_profile", None, None, None),
            Self::ResolutionInvariant { .. } => ("profile_resolution_invariant", None, None, None),
            Self::ProfileCycle { .. } => ("profile_inheritance_cycle", None, None, None),
            Self::InvalidValue { profile, field, .. } => (
                "invalid_value",
                Some(profile.clone()),
                Some(field.clone()),
                None,
            ),
            Self::MissingCommandProgram { profile, .. } => {
                ("missing_command_program", Some(profile.clone()), None, None)
            }
            Self::Policy { profile, .. } => ("invalid_policy", Some(profile.clone()), None, None),
            Self::Command { profile, .. } => ("invalid_command", Some(profile.clone()), None, None),
            Self::NetworkGateway { profile, .. } => (
                "invalid_network_gateway",
                Some(profile.clone()),
                Some("network.gateway".to_owned()),
                None,
            ),
        };
        let context = self.context();
        ConfigDiagnostic {
            code,
            severity: DiagnosticSeverity::Error,
            message: self.to_string(),
            profile,
            field,
            location: context
                .and_then(|value| value.location)
                .or(intrinsic_location),
            config_path: context.and_then(|value| value.config_path.clone()),
            platform: context.and_then(|value| value.platform),
            command: None,
        }
    }
}
