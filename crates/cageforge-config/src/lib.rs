// SPDX-License-Identifier: Apache-2.0

//! Strict TOML profile resolution for Cageforge.
//!
//! [`Config`] turns named profiles into validated [`SandboxPolicy`], optional
//! [`CommandRequest`], and outbound [`GatewayConfig`] runtime settings.
//!
//! # Reading this crate
//!
//! Start with [`Config::from_toml`] or [`Config::from_file`], then choose
//! [`Config::resolve_default`] or [`Config::resolve`]. The resulting
//! [`ResolvedProfile`] exposes the policy, optional command, gateway settings,
//! description, system files and temporary storage. Use [`ConfigDiagnostic`] for
//! a stable machine-readable error and [`config_schema_json`] for editor
//! completion or structural preflight checks.
//!
//! The resolved values belong to the model crates: [`SandboxPolicy`] comes
//! from `cageforge-policy`, [`CommandRequest`] comes from `cageforge-command`,
//! and [`GatewayConfig`] comes from `cageforge-network-proxy`. The proxy
//! dependency is built without its runtime feature, so parsing configuration
//! does not pull in the asynchronous gateway stack.

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod build;
mod diagnostics;
mod error;
mod merge;
mod model;
mod resolve;
mod schema;

pub use diagnostics::{ConfigDiagnostic, DiagnosticSeverity};
pub use error::{ConfigError, ConfigErrorContext, ReportedConfigError, SourceLocation};
pub use resolve::{Config, LoadPolicyCeiling, NativePaths, ProfileSourceContext, ResolvedProfile};
pub use schema::config_schema_json;
/// An error that occurred while encoding the generated JSON Schema.
pub use serde_json::Error as ConfigSchemaError;

pub use cageforge_backend_api::{
    DiagnosticAuthority, DiagnosticCategory, DiagnosticCause, DiagnosticDecisionSource,
    DiagnosticLocation, DiagnosticReport, DiagnosticResource, DiagnosticResourceKind,
    DiagnosticSourceExcerpt, DiagnosticStage, DiagnosticWorkloadState, NativeDiagnosticFact,
};
pub use cageforge_command::{
    CommandDiagnosticMetadata, CommandError, CommandRequest, CommandSpec, CoreEnvironment,
    EnvironmentBase, EnvironmentFilterAction, EnvironmentInput, EnvironmentNameKey,
    EnvironmentOverride, EnvironmentPattern, EnvironmentSpec, StdioMode, StdioSpec, TimeoutPolicy,
};
pub use cageforge_network_proxy::{
    GatewayConfig, GatewayConfigDiagnosticMetadata, GatewayConfigError,
};
pub use cageforge_permissions::{
    ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, PermissionDiagnosticCategory,
    PermissionDiagnosticMetadata, PermissionError, PermissionMode, PlatformError, PlatformId,
};
pub use cageforge_policy::{
    AbsolutePath, Access, AuthorizedSocketAddr, ConnectionAuthorization, DomainAccess, DomainMode,
    DomainRule, FilesystemDecision, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LocalIpcEndpoint, LocalIpcRule, LocalNetworkAccess, MissingPathBehavior,
    NetworkDecision, NetworkLimits, NetworkMode, NetworkPolicy, PathPattern, PathResolutionContext,
    PathSelector, PolicyDiagnosticMetadata, PolicyError, ResolvedNetworkTarget, SandboxPolicy,
    SystemPaths, Temp, UnixSocketMode, UnixSocketRule, WindowsBackendMode, WindowsNamedPipeMode,
};
pub use cageforge_policy_compose::{
    CeilingSource, CompositionBoundary, CompositionDiagnosticMetadata, CompositionError,
    CompositionRequest, EffectiveEnvironment, EffectiveEnvironmentRequirements,
    EffectiveFilesystemLayer, EffectiveFilesystemLowering, EffectiveFilesystemPolicy,
    EffectiveFilesystemRequirements, EffectiveNetworkLayer, EffectiveNetworkLowering,
    EffectiveNetworkPolicy, EffectiveNetworkRequirements, EffectivePathContext, EffectiveSandbox,
    ExternalOwner, GlobScan, PolicyCeiling, PolicyCeilingBuilder, compose,
};

/// Maximum length of a profile description in Unicode scalar values.
pub const MAX_DESCRIPTION_CHARS: usize = 160;

/// Exportable example configurations. Each source is a complete TOML document.
pub const CONFIG_TEMPLATES: &[(&str, &str)] = &[
    ("read-only", include_str!("../examples/minimal-policy.toml")),
    (
        "development",
        include_str!("../examples/workspace-development.toml"),
    ),
    ("build", include_str!("../examples/build.toml")),
    ("direct", include_str!("../examples/direct-network.toml")),
    ("proxy", include_str!("../examples/network-gateway.toml")),
];
