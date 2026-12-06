// SPDX-License-Identifier: Apache-2.0

//! Stable diagnostic values for presenting [`crate::ConfigError`] to tools.
//!
//! The diagnostic shape is intended for editors, CLIs, and JSON-producing
//! integrations; typed [`crate::ConfigError`] remains the primary Rust error.

use cageforge_backend_api::{
    BackendDiagnostic, DiagnosticCategory, DiagnosticLocation, DiagnosticReport,
    DiagnosticSourceExcerpt, DiagnosticStage,
};

use crate::{ConfigError, ProfileSourceContext, SourceLocation};
use serde::Serialize;
use std::fmt;
use std::path::Path;

/// A stable, machine-readable description of a configuration problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigDiagnostic {
    code: &'static str,
    severity: DiagnosticSeverity,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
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

/// An original typed configuration error accompanied by its safe source report.
/// The original error remains available through the error source chain.
pub struct ReportedConfigError {
    error: ConfigError,
    report: Box<DiagnosticReport>,
}

/// Severity of a configuration diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// The configuration cannot be safely used.
    Error,
}

impl ConfigDiagnostic {
    /// Returns the stable diagnostic code.
    pub fn code(&self) -> &str {
        self.code
    }

    /// Attaches optional guidance supplied by the native backend.
    pub fn with_guidance(mut self, guidance: Option<(&'static str, &'static str)>) -> Self {
        (self.category, self.hint) = guidance.unzip();
        self
    }

    /// Returns the portable failure category when the backend supplies one.
    pub fn category(&self) -> Option<&str> {
        self.category
    }

    /// Returns the backend's advice for the owner.
    pub fn hint(&self) -> Option<&str> {
        self.hint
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
            category: None,
            hint: None,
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

impl ReportedConfigError {
    pub(crate) fn with_source(error: ConfigError, source: &str) -> Self {
        let report = error.diagnostic_report_with_source(source);
        Self {
            error,
            report: Box::new(report),
        }
    }

    /// Returns the original configuration error.
    pub fn error(&self) -> &ConfigError {
        &self.error
    }

    /// Returns the portable report including source context when available.
    pub fn report(&self) -> &DiagnosticReport {
        &self.report
    }

    /// Recovers the original typed error for legacy callers.
    pub fn into_error(self) -> ConfigError {
        self.error
    }
}

impl From<ConfigError> for ReportedConfigError {
    fn from(error: ConfigError) -> Self {
        let report = error.diagnostic_report();
        Self {
            error,
            report: Box::new(report),
        }
    }
}

impl fmt::Debug for ReportedConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReportedConfigError")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ReportedConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.report.render_human())
    }
}

impl std::error::Error for ReportedConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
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
            Self::InvalidValue { field, value, .. }
                if field == "local_ipc.named_pipes"
                    && value == crate::error::WINDOWS_PIPE_LIST_UNSUPPORTED =>
            {
                (
                    DiagnosticStage::ConfigResolve,
                    crate::error::WINDOWS_PIPE_LIST_UNSUPPORTED,
                )
            }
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
        let mut report = match self {
            Self::Command { source, .. } => source.diagnostic_report(),
            Self::Policy { source, .. } => source.diagnostic_report(),
            Self::NetworkGateway { source, .. } => {
                let metadata = source.diagnostic_metadata();
                let mut report =
                    DiagnosticReport::new(category, metadata.code, stage, metadata.summary);
                report.operation = Some("validate_gateway_configuration".to_owned());
                report.field = Some(metadata.field.to_owned());
                report
            }
            _ => DiagnosticReport::new(category, diagnostic.code(), stage, summary),
        };
        report.stage = stage;
        report.profile = diagnostic.profile().map(str::to_owned);
        report.field = report
            .field
            .or_else(|| diagnostic.field().map(str::to_owned));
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

    /// Adds a bounded source excerpt to the portable report. Supply the
    /// original TOML document from which this error was produced, not a
    /// subsequently re-read or modified file.
    pub fn diagnostic_report_with_source(&self, source: &str) -> DiagnosticReport {
        let mut report = self.diagnostic_report();
        if let (Self::InvalidToml { message, .. }, Some(location)) = (self, report.location) {
            report.suggestion = suggested_field(source, location, message).map(str::to_owned);
        }
        report.source_excerpt = report
            .location
            .and_then(|location| source_excerpt(source, location, report.suggestion.is_some()));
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
            category: None,
            hint: None,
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

const MAX_EXCERPT_COLUMNS: usize = 160;

fn source_excerpt(
    source: &str,
    location: DiagnosticLocation,
    suggested: bool,
) -> Option<DiagnosticSourceExcerpt> {
    let source_line = source
        .split('\n')
        .nth(location.line.checked_sub(1)?)?
        .trim_end_matches('\r');
    let column = location.column.checked_sub(1)?;
    let line_len = source_line.chars().count();
    if column > line_len {
        return None;
    }

    let mut redacted = false;
    let mut safe = String::new();
    let prefix_end = public_assignment_prefix(source_line);
    let assignment_separator = suggested
        .then(|| bare_assignment_separator(source_line))
        .flatten();
    let syntax_only = prefix_end
        .is_some_and(|end| matches!(source_line[end..].trim(), "" | "[" | "]" | "{" | "}"));
    let mut start = column.saturating_sub(MAX_EXCERPT_COLUMNS / 2);
    start = start.min(line_len.saturating_sub(MAX_EXCERPT_COLUMNS));
    let end = start.saturating_add(MAX_EXCERPT_COLUMNS).min(line_len);
    for (index, (byte, character)) in source_line.char_indices().enumerate() {
        let visible = character == ' '
            || (character.is_ascii() && prefix_end.is_some_and(|prefix| byte < prefix))
            || assignment_separator == Some(byte)
            || (syntax_only && matches!(character, '[' | ']' | '{' | '}'));
        if !visible && character != '\t' {
            redacted = true;
        }
        if index >= start && index < end {
            safe.push(if character == '\t' {
                ' '
            } else if visible {
                character
            } else {
                '*'
            });
        }
    }
    let span_length = source
        .get(location.offset..location.offset.saturating_add(location.length))
        .map_or(1, |span| {
            span.chars()
                .take_while(|character| *character != '\n')
                .count()
                .max(1)
        });
    Some(DiagnosticSourceExcerpt {
        text: safe,
        start_column: start + 1,
        marker_column: column - start + 1,
        marker_length: span_length.min(end.saturating_sub(column).max(1)),
        redacted,
        truncated: start != 0 || end < line_len,
    })
}

// Return only a prefix made up of a fixed public schema key and ASCII
// assignment syntax. A key from user data (e.g. an environment variable
// name) cannot become public merely by looking like TOML.
fn public_assignment_prefix(line: &str) -> Option<usize> {
    const PUBLIC_KEYS: &[&str] = &[
        "default_profile",
        "description",
        "inherits",
        "workspace_roots",
        "executable_roots",
        "program",
        "args",
        "working_directory",
        "mode",
        "rules",
        "domains",
        "domain_mode",
        "windows_named_pipe_mode",
        "timeout",
    ];
    let (key, _) = line.split_once('=')?;
    if !PUBLIC_KEYS.contains(&key.trim())
        || !key.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | ' ' | '\t')
        })
    {
        return None;
    }
    Some(key.len() + 1)
}

// Only an ASCII bare assignment key establishes the position of the equals
// sign. Quoted and dotted keys, comments and arbitrary values remain masked.
fn bare_assignment_separator(line: &str) -> Option<usize> {
    let (left, _) = line.split_once('=')?;
    let key = left.trim();
    (!key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then_some(left.len())
}

// The parser supplies an unknown-field span and a list of expected names.
// Never publish either raw parser text or the source key. A suggestion must
// be a unique one-edit match in that list AND a fixed public schema property.
fn suggested_field(
    source: &str,
    location: DiagnosticLocation,
    parser_message: &str,
) -> Option<&'static str> {
    let key = source.get(location.offset..location.offset.checked_add(location.length)?)?;
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    let prefix = format!("unknown field `{key}`, expected ");
    let expected = parser_message.lines().last()?.strip_prefix(&prefix)?;
    let mut candidates = crate::schema::public_field_names()
        .iter()
        .filter(|candidate| {
            expected.contains(&format!("`{candidate}`"))
                && one_edit_apart(key.as_bytes(), candidate.as_bytes())
        });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate.as_str())
}

// A single insertion, deletion, substitution or adjacent transposition.
fn one_edit_apart(left: &[u8], right: &[u8]) -> bool {
    if left.len() == right.len() {
        let mut differences = left
            .iter()
            .zip(right)
            .enumerate()
            .filter_map(|(index, (a, b))| (a != b).then_some(index));
        let Some(first) = differences.next() else {
            return false;
        };
        return match differences.next() {
            None => true,
            Some(second) => {
                second == first + 1
                    && left[first] == right[second]
                    && left[second] == right[first]
                    && differences.next().is_none()
            }
        };
    }
    let (shorter, longer) = if left.len() < right.len() {
        (left, right)
    } else {
        (right, left)
    };
    if longer.len() - shorter.len() != 1 {
        return false;
    }
    let first = shorter
        .iter()
        .zip(longer)
        .position(|(a, b)| a != b)
        .unwrap_or(shorter.len());
    shorter[first..] == longer[first + 1..]
}
