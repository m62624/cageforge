// SPDX-License-Identifier: Apache-2.0

//! Strict TOML profile resolution for Cageforge.
//!
//! The default `parser` feature resolves trusted profiles. Disable default
//! features to embed just the documents in [`CONFIG_TEMPLATES`].

#![cfg_attr(
    feature = "parser",
    doc = r#"
Start with [`Config::from_toml`] or [`Config::from_file`], then choose
[`Config::resolve_default`] or [`Config::resolve`]. The resulting
[`ResolvedProfile`] exposes a [`SandboxPolicy`], an optional [`CommandRequest`],
[`GatewayConfig`] settings, system paths, temporary storage and a description.
Use [`ConfigDiagnostic`] for machine-readable errors and [`config_schema_json`]
for completion or structural checks. Parsing does not enable the proxy runtime.
"#
)]
#![cfg_attr(feature = "parser", doc = include_str!("../README.md"))]
#![deny(missing_docs)]

#[cfg(feature = "parser")]
mod build;
#[cfg(feature = "parser")]
mod diagnostics;
#[cfg(feature = "parser")]
mod error;
#[cfg(feature = "parser")]
mod merge;
#[cfg(feature = "parser")]
mod model;
#[cfg(feature = "parser")]
mod resolve;
#[cfg(feature = "parser")]
mod schema;

#[cfg(feature = "parser")]
pub use diagnostics::{ConfigDiagnostic, DiagnosticSeverity};
#[cfg(feature = "parser")]
pub use error::{ConfigError, ConfigErrorContext, ReportedConfigError, SourceLocation};
#[cfg(feature = "parser")]
pub use resolve::{Config, LoadPolicyCeiling, NativePaths, ProfileSourceContext, ResolvedProfile};
#[cfg(feature = "parser")]
pub use schema::config_schema_json;
/// An error that occurred while encoding the generated JSON Schema.
#[cfg(feature = "parser")]
pub use serde_json::Error as ConfigSchemaError;

#[cfg(feature = "parser")]
pub use cageforge_backend_api::{
    DiagnosticAuthority, DiagnosticCategory, DiagnosticCause, DiagnosticDecisionSource,
    DiagnosticLocation, DiagnosticReport, DiagnosticResource, DiagnosticResourceKind,
    DiagnosticSourceExcerpt, DiagnosticStage, DiagnosticWorkloadState, NativeDiagnosticFact,
};
#[cfg(feature = "parser")]
pub use cageforge_command::{
    CommandDiagnosticMetadata, CommandError, CommandRequest, CommandSpec, CoreEnvironment,
    EnvironmentBase, EnvironmentFilterAction, EnvironmentInput, EnvironmentNameKey,
    EnvironmentOverride, EnvironmentPattern, EnvironmentSpec, StdioMode, StdioSpec, TimeoutPolicy,
};
#[cfg(feature = "parser")]
pub use cageforge_network_proxy::{
    GatewayConfig, GatewayConfigDiagnosticMetadata, GatewayConfigError,
};
#[cfg(feature = "parser")]
pub use cageforge_permissions::{
    ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, PermissionDiagnosticCategory,
    PermissionDiagnosticMetadata, PermissionError, PermissionMode, PlatformError, PlatformId,
};
#[cfg(feature = "parser")]
pub use cageforge_policy::{
    AbsolutePath, Access, AuthorizedSocketAddr, ConnectionAuthorization, DomainAccess, DomainMode,
    DomainRule, FilesystemDecision, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LinuxGuiMode, LocalIpcEndpoint, LocalIpcRule, LocalNetworkAccess,
    MissingPathBehavior, NetworkDecision, NetworkLimits, NetworkMode, NetworkPolicy, PathPattern,
    PathResolutionContext, PathSelector, PolicyDiagnosticMetadata, PolicyError,
    ResolvedNetworkTarget, SandboxPolicy, SystemPaths, Temp, UnixSocketMode, UnixSocketRule,
    WindowsBackendMode, WindowsNamedPipeMode,
};
#[cfg(feature = "parser")]
pub use cageforge_policy_compose::{
    CeilingSource, CompositionBoundary, CompositionDiagnosticMetadata, CompositionError,
    CompositionRequest, EffectiveEnvironment, EffectiveEnvironmentRequirements,
    EffectiveFilesystemLayer, EffectiveFilesystemLowering, EffectiveFilesystemPolicy,
    EffectiveFilesystemRequirements, EffectiveNetworkLayer, EffectiveNetworkLowering,
    EffectiveNetworkPolicy, EffectiveNetworkRequirements, EffectivePathContext, EffectiveSandbox,
    ExternalOwner, GlobScan, PolicyCeiling, PolicyCeilingBuilder, compose,
};

/// Maximum length of a profile description in Unicode scalar values.
#[cfg(feature = "parser")]
pub const MAX_DESCRIPTION_CHARS: usize = 160;

/// Complete UTF-8 TOML examples, keyed by their default profile name.
///
/// Each pair contains a name and the corresponding source. Load the source
/// explicitly to use a policy. The names do not participate in profile lookup.
/// The first comment before the first table summarizes the example for
/// offline help. The catalog order determines the display order.
/// This catalog is available even when the `parser` feature is disabled.
/// See the [names and prerequisites](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md#toml-examples).
///
/// # Get a TOML example
///
/// ```rust
/// use cageforge_config::CONFIG_TEMPLATES;
///
/// fn main() {
///     let (name, source) = CONFIG_TEMPLATES.iter()
///         .find(|(key, _)| *key == "read-only").unwrap();
///     assert!(source.starts_with("default_profile = \"read-only\""));
///     println!("{name}");
/// }
/// ```
pub const CONFIG_TEMPLATES: &[(&str, &str)] = &[
    ("read-only", include_str!("../templates/read-only.toml")),
    ("read-write", include_str!("../templates/read-write.toml")),
    ("network", include_str!("../templates/network.toml")),
    ("on-demand", include_str!("../templates/on-demand.toml")),
    ("preflight", include_str!("../templates/preflight.toml")),
    ("ceiling", include_str!("../templates/ceiling.toml")),
    ("gateway", include_str!("../templates/gateway.toml")),
    (
        "network-cidr",
        include_str!("../templates/network-cidr.toml"),
    ),
];
