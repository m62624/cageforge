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
pub use resolve::{Config, ProfileSourceContext, ResolvedProfile};
pub use schema::config_schema_json;

pub use cageforge_command::CommandRequest;
pub use cageforge_network_proxy::GatewayConfig;
pub use cageforge_policy::SandboxPolicy;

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
