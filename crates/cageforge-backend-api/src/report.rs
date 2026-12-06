// SPDX-License-Identifier: Apache-2.0

//! Versioned portable error reports. These are presentation data, not proof
//! of authority or a replacement for an original typed error.

use serde::Serialize;

/// Owned, version-one diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DiagnosticReport {
    schema_version: u32,
    /// Portable failure category.
    pub category: DiagnosticCategory,
    /// Stable detailed code assigned by the error's owning domain.
    pub code: String,
    severity: &'static str,
    /// English summary that does not include raw confidential input.
    pub message: String,
    /// Stage at which the failure was reported.
    pub stage: DiagnosticStage,
    /// Known operating system or selected platform overlay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Known configuration profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Known configuration source path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    /// Known logical field, not its value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Known location in the configuration source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<DiagnosticLocation>,
    /// Bounded, safely redacted excerpt associated with the source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_excerpt: Option<DiagnosticSourceExcerpt>,
    /// Executable, when known; never the full raw argument vector.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// A bounded source excerpt with a marker relative to the displayed text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticSourceExcerpt {
    /// Safe display text; arbitrary source values may have been masked.
    pub text: String,
    /// One-based source column at the beginning of the excerpt.
    pub start_column: usize,
    /// One-based marker column within the displayed excerpt.
    pub marker_column: usize,
    /// Number of display columns covered by the marker (at least one).
    pub marker_length: usize,
    /// Whether non-public source characters were replaced.
    pub redacted: bool,
    /// Whether some of the source line was omitted to keep output bounded.
    pub truncated: bool,
}

/// Source span in a configuration document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiagnosticLocation {
    /// One-based line.
    pub line: usize,
    /// One-based column.
    pub column: usize,
    /// Zero-based byte offset.
    pub offset: usize,
    /// Byte length of the span.
    pub length: usize,
}

/// Stable portable failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticCategory {
    /// Configuration or input validation.
    Configuration,
    /// Policy composition.
    Composition,
    /// Permission request or grant management.
    Permission,
    /// Confirmed policy denial.
    PolicyDenied,
    /// Unsupported operation or capability.
    Unsupported,
    /// Backend or component setup.
    Setup,
    /// Launch failure.
    Launch,
    /// Runtime failure.
    Runtime,
    /// Resource limit.
    Limit,
    /// Deadline expired.
    Timeout,
    /// Stream operation.
    Stream,
    /// Teardown failure.
    Cleanup,
    /// Internal error.
    Internal,
}

/// Stage where a failure surfaced, independent of any inferred cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticStage {
    /// Loading a configuration or validating source input.
    ConfigLoad,
    /// Resolving a configuration profile.
    ConfigResolve,
    /// Composing policy.
    Compose,
    /// Authorizing an operation.
    Authorize,
    /// Preparing a backend.
    Prepare,
    /// Creating a process.
    Spawn,
    /// Running a workload.
    Run,
    /// Waiting for a workload.
    Wait,
    /// Cleaning up a boundary.
    Cleanup,
    /// Stage is not established by the information available.
    Unknown,
}

impl DiagnosticReport {
    /// Creates a report from a stable code and a safe English summary.
    /// Unknown optional fields are omitted rather than fabricated.
    pub fn new(
        category: DiagnosticCategory,
        code: impl Into<String>,
        stage: DiagnosticStage,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            category,
            code: code.into(),
            severity: "error",
            message: message.into(),
            stage,
            platform: None,
            profile: None,
            config_path: None,
            field: None,
            location: None,
            source_excerpt: None,
            command: None,
        }
    }

    /// Returns the report's schema version.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the report's severity wire label.
    pub const fn severity(&self) -> &'static str {
        self.severity
    }

    /// Serializes the full report as a single JSON object.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Renders a concise English summary with available source context.
    /// Control characters in user-controlled values are escaped.
    pub fn render_human(&self) -> String {
        let mut text = format!(
            "[{}] {}",
            escape_control(&self.code),
            escape_control(&self.message)
        );
        if let Some(path) = &self.config_path {
            text.push_str(&format!("\n  --> {}", escape_control(path)));
            if let Some(location) = self.location {
                text.push_str(&format!(":{}:{}", location.line, location.column));
            }
        } else if let Some(location) = self.location {
            text.push_str(&format!(
                "\n  source: line {}, column {}",
                location.line, location.column
            ));
        }
        if let (Some(location), Some(excerpt)) = (self.location, &self.source_excerpt) {
            let number = location.line.to_string();
            let width = number.len();
            let padding = " ".repeat(excerpt.marker_column.saturating_sub(1).min(160));
            let marker = "^".repeat(excerpt.marker_length.clamp(1, 160));
            text.push_str(&format!(
                "\n  {:width$} |\n  {number} | {}\n  {:width$} | {padding}{marker}",
                "",
                escape_control(&excerpt.text),
                ""
            ));
            let description = match (excerpt.redacted, excerpt.truncated) {
                (true, true) => Some("Source excerpt redacted and truncated."),
                (true, false) => Some("Source values redacted."),
                (false, true) => Some("Source excerpt truncated."),
                (false, false) => None,
            };
            if let Some(description) = description {
                text.push_str(&format!("\n  {description}"));
            }
        }
        for (label, value) in [
            ("platform", &self.platform),
            ("profile", &self.profile),
            ("field", &self.field),
            ("command", &self.command),
        ] {
            if let Some(value) = value {
                text.push_str(&format!("\n  {label}: {}", escape_control(value)));
            }
        }
        text
    }
}

fn escape_control(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}
