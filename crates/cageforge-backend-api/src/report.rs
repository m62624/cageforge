// SPDX-License-Identifier: Apache-2.0

//! Versioned portable error reports. These are presentation data, not proof
//! of authority or a replacement for an original typed error.

use serde::Serialize;

use crate::DiagnosticTrace;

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
    /// User-facing operation, only when established by the original error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Kinds and safe display values of resources actually identified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<DiagnosticResource>,
    /// Origin of a confirmed decision or observed failure status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_source: Option<DiagnosticDecisionSource>,
    /// Established role controlling the decision, not an identity or grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<DiagnosticAuthority>,
    /// Explicit owner-facing guidance supplied by the error's domain, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// A suggested public configuration field, never the original unknown key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Established creation state of the workload, not an inference from its output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_state: Option<DiagnosticWorkloadState>,
    /// Known native facts, never inferred from localized error text.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub native: Vec<NativeDiagnosticFact>,
    /// Classified causes of this failure, ordered from immediate to deeper.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<DiagnosticCause>,
    /// Number of classified causes omitted by the bounded cause list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub causes_dropped: Option<u64>,
    /// Separate failures associated with this operation (never its primary cause).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<DiagnosticReport>,
    /// Number of direct related failures omitted by the bounded list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_dropped: Option<u64>,
    /// Optional bounded observations, when explicitly requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<Box<DiagnosticTrace>>,
}

/// A short, safely classified cause. The original Rust error remains the
/// authoritative typed source rather than this presentation summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticCause {
    /// Stable detailed cause code.
    pub code: String,
    /// Portable cause category.
    pub category: DiagnosticCategory,
    /// Safe English summary.
    pub message: String,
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

/// A known resource associated with a failed operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticResource {
    /// Resource namespace.
    pub kind: DiagnosticResourceKind,
    /// Safe display value, when it is appropriate to include it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Resource namespace. The value is not an authorization token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticResourceKind {
    /// Filesystem path.
    Path,
    /// Local IPC endpoint.
    IpcEndpoint,
    /// Network destination.
    NetworkDestination,
    /// Environment variable name, never its value.
    EnvironmentName,
    /// Resource limit name.
    LimitName,
    /// Required backend capability.
    Capability,
}

/// Known workload-creation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticWorkloadState {
    /// The failed operation occurred before creating the workload.
    NotCreated,
    /// A workload process was created; entry into user code is not established.
    Created,
    /// Entry into the workload's user code is established.
    UserCodeStarted,
    /// Available evidence does not establish workload creation.
    Unknown,
}

/// Origin of an observed or confirmed result. An OS status by itself does
/// not identify the authorization rule or the party that owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticDecisionSource {
    /// A confirmed Cageforge policy decision.
    CageforgePolicy,
    /// A decision explicitly made by the trusted request owner.
    Owner,
    /// An observed operating-system result, not necessarily policy-related.
    Os,
    /// A result produced by the child workload.
    Child,
    /// The source has not been established.
    Unknown,
}

/// Role with established authority over a reported decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DiagnosticAuthority {
    /// The trusted host that explicitly decided the permission request.
    TrustedOwner,
}

/// One observed numeric native status. Namespace is part of the type;
/// identically numbered statuses from different domains are not equivalent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "domain", rename_all = "snake_case")]
#[non_exhaustive]
pub enum NativeDiagnosticFact {
    /// POSIX errno value returned by a failed operation.
    Errno {
        /// The observed errno number.
        code: i32,
        /// Native API, when independently established by the error owner.
        #[serde(skip_serializing_if = "Option::is_none")]
        api: Option<&'static str>,
    },
    /// Win32 error number.
    Win32 {
        /// Unsigned Win32 code.
        code: u32,
        /// Native API, when independently established.
        #[serde(skip_serializing_if = "Option::is_none")]
        api: Option<&'static str>,
    },
    /// NTSTATUS, preserving the original unsigned bit pattern.
    #[serde(rename = "ntstatus")]
    NtStatus {
        /// Unsigned NTSTATUS bit pattern.
        code: u32,
        /// Native API, when independently established.
        #[serde(skip_serializing_if = "Option::is_none")]
        api: Option<&'static str>,
    },
    /// HRESULT, preserving the original unsigned bit pattern.
    Hresult {
        /// Unsigned HRESULT bit pattern.
        code: u32,
        /// Native API, when independently established.
        #[serde(skip_serializing_if = "Option::is_none")]
        api: Option<&'static str>,
    },
    /// Windows NetAPI status, distinct from a Win32 last-error value.
    NetApi {
        /// Native status as an unsigned value.
        code: u32,
    },
    /// Numeric status whose original namespace was not established.
    Unclassified {
        /// Observed bit pattern, not an inferred OS error namespace.
        code: u32,
    },
    /// Observed process exit code, not an inferred NTSTATUS.
    ProcessExit {
        /// Original unsigned Windows process exit code.
        code: u32,
    },
    /// POSIX signal, never interpreted as an errno.
    Signal {
        /// Observed signal number.
        code: i32,
    },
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
            operation: None,
            resource: None,
            decision_source: None,
            authority: None,
            hint: None,
            suggestion: None,
            workload_state: None,
            native: Vec::new(),
            causes: Vec::new(),
            causes_dropped: None,
            related: Vec::new(),
            related_dropped: None,
            trace: None,
        }
    }

    /// Appends the classified cause and its bounded chain, without copying
    /// raw source-error display strings or replacing the primary report.
    pub fn with_cause(mut self, cause: &Self) -> Self {
        const MAX_CAUSES: usize = 8;
        let before = self.causes.len();
        if before < MAX_CAUSES {
            self.causes.push(DiagnosticCause {
                code: cause.code.clone(),
                category: cause.category,
                message: cause.message.clone(),
            });
            let remaining = MAX_CAUSES.saturating_sub(self.causes.len());
            self.causes
                .extend(cause.causes.iter().take(remaining).cloned());
        }
        let retained = self.causes.len().saturating_sub(before) as u64;
        let available = (cause.causes.len() as u64)
            .saturating_add(1)
            .saturating_add(cause.causes_dropped.unwrap_or(0));
        let omitted = available.saturating_sub(retained);
        if omitted != 0 {
            self.causes_dropped = Some(self.causes_dropped.unwrap_or(0).saturating_add(omitted));
        }
        self
    }

    /// Attaches a distinct secondary failure while preserving the primary
    /// category, code and outcome. Repeated errors remain separate entries.
    pub fn with_related(mut self, secondary: DiagnosticReport) -> Self {
        const MAX_RELATED: usize = 8;
        if self.related.len() < MAX_RELATED {
            self.related.push(secondary);
        } else {
            self.related_dropped = Some(self.related_dropped.unwrap_or(0).saturating_add(1));
        }
        self
    }

    /// Attaches observations collected for this operation.
    pub fn with_trace(mut self, trace: DiagnosticTrace) -> Self {
        self.trace = Some(Box::new(trace));
        self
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
        self.render_human_details(false)
    }

    /// Renders one classified cause with its source context for a compact CLI trace.
    pub fn render_human_summary(&self) -> String {
        self.render_human_details(true)
    }

    fn render_human_details(&self, compact: bool) -> String {
        let (code, message) = match (compact, self.causes.last()) {
            (true, Some(cause)) => (&cause.code, &cause.message),
            _ => (&self.code, &self.message),
        };
        let mut text = format!("[{}] {}", escape_control(code), escape_control(message));
        if !compact {
            text.push_str(&format!("\n  stage: {}", self.stage.label()));
        }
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
            ("operation", &self.operation),
        ] {
            if let Some(value) = value {
                text.push_str(&format!("\n  {label}: {}", escape_control(value)));
            }
        }
        if let Some(resource) = &self.resource {
            let kind = match resource.kind {
                DiagnosticResourceKind::Path => "path",
                DiagnosticResourceKind::IpcEndpoint => "IPC endpoint",
                DiagnosticResourceKind::NetworkDestination => "network destination",
                DiagnosticResourceKind::EnvironmentName => "environment name",
                DiagnosticResourceKind::LimitName => "limit",
                DiagnosticResourceKind::Capability => "capability",
            };
            text.push_str(&format!("\n  resource: {kind}"));
            if let Some(value) = &resource.value {
                text.push_str(&format!(" {}", escape_control(value)));
            }
        }
        if let Some(source) = self.decision_source {
            let label = match source {
                DiagnosticDecisionSource::CageforgePolicy => "Cageforge policy",
                DiagnosticDecisionSource::Owner => "trusted owner",
                DiagnosticDecisionSource::Os => "operating system",
                DiagnosticDecisionSource::Child => "child workload",
                DiagnosticDecisionSource::Unknown => "unknown",
            };
            text.push_str(&format!("\n  decision source: {label}"));
        }
        if let Some(authority) = self.authority {
            let label = match authority {
                DiagnosticAuthority::TrustedOwner => "trusted approval host",
            };
            text.push_str(&format!("\n  authority: {label}"));
        }
        if let Some(hint) = &self.hint {
            text.push_str(&format!("\n  hint: {}", escape_control(hint)));
        }
        if let Some(suggestion) = &self.suggestion {
            text.push_str(&format!(
                "\n  help: Did you mean `{}`?",
                escape_control(suggestion)
            ));
        }
        if let Some(state) = self.workload_state {
            let state = match state {
                DiagnosticWorkloadState::NotCreated => "not created",
                DiagnosticWorkloadState::Created => "created",
                DiagnosticWorkloadState::UserCodeStarted => "user code started",
                DiagnosticWorkloadState::Unknown => "unknown",
            };
            text.push_str(&format!("\n  workload: {state}"));
        }
        for fact in &self.native {
            text.push_str(&format!("\n  native: {}", fact.render_human()));
        }
        if !compact && (!self.causes.is_empty() || self.causes_dropped.is_some()) {
            text.push_str(&format!("\n  Causes ({}):", self.causes.len()));
            for (index, cause) in self.causes.iter().enumerate() {
                text.push_str(&format!(
                    "\n    {}. [{}] {}",
                    index + 1,
                    escape_control(&cause.code),
                    escape_control(&cause.message)
                ));
            }
            if let Some(dropped) = self.causes_dropped {
                text.push_str(&format!("\n    {dropped} additional causes omitted."));
            }
        }
        if !self.related.is_empty() || self.related_dropped.is_some() {
            text.push_str(&format!("\n  Related failures ({}):", self.related.len()));
            for (index, related) in self.related.iter().enumerate() {
                let rendered = related.render_human();
                let mut lines = rendered.lines();
                text.push_str(&format!(
                    "\n    {}. {}",
                    index + 1,
                    lines.next().unwrap_or("")
                ));
                for line in lines {
                    text.push_str(&format!("\n       {line}"));
                }
            }
            if let Some(dropped) = self.related_dropped {
                text.push_str(&format!(
                    "\n    {dropped} additional related failures omitted."
                ));
            }
        }
        if !compact && let Some(trace) = &self.trace {
            text.push_str("\n\n");
            text.push_str(&trace.render_human());
        }
        text
    }
}

impl NativeDiagnosticFact {
    fn render_human(self) -> String {
        let (label, code, api) = match self {
            Self::Errno { code, api } => ("errno", code.to_string(), api),
            Self::Win32 { code, api } => ("Win32", code.to_string(), api),
            Self::NtStatus { code, api } => ("NTSTATUS", format!("0x{code:08X}"), api),
            Self::Hresult { code, api } => ("HRESULT", format!("0x{code:08X}"), api),
            Self::NetApi { code } => ("NetAPI", code.to_string(), None),
            Self::Unclassified { code } => {
                ("status (unknown namespace)", format!("0x{code:08X}"), None)
            }
            Self::ProcessExit { code } => ("process exit code", format!("0x{code:08X}"), None),
            Self::Signal { code } => ("signal", code.to_string(), None),
        };
        match api {
            Some(api) => format!("{label} {code} ({})", escape_control(api)),
            None => format!("{label} {code}"),
        }
    }
}

impl DiagnosticCategory {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Composition => "policy composition",
            Self::Permission => "permission",
            Self::PolicyDenied => "policy denial",
            Self::Unsupported => "unsupported",
            Self::Setup => "setup",
            Self::Launch => "launch",
            Self::Runtime => "runtime",
            Self::Limit => "resource limit",
            Self::Timeout => "timeout",
            Self::Stream => "stream",
            Self::Cleanup => "cleanup",
            Self::Internal => "internal",
        }
    }
}

impl DiagnosticStage {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ConfigLoad => "load configuration",
            Self::ConfigResolve => "resolve profile",
            Self::Compose => "compose policy",
            Self::Authorize => "authorize operation",
            Self::Prepare => "prepare backend",
            Self::Spawn => "create process",
            Self::Run => "run workload",
            Self::Wait => "wait for workload",
            Self::Cleanup => "cleanup",
            Self::Unknown => "unknown",
        }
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
