// SPDX-License-Identifier: Apache-2.0

//! Typed failures raised by policy construction, normalization, and queries.
//!
//! [`crate::PolicyError`] is the boundary between invalid portable policy data
//! and the valid values consumed by composition or a native backend.

use crate::Access;
use std::net::SocketAddr;
use std::path::PathBuf;
use thiserror::Error;

/// Errors returned when a policy value cannot represent a safe request.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// A private Linux display cannot use direct or externally managed networking.
    #[error("platforms.linux.gui requires offline or proxy-routed networking")]
    LinuxGuiNetworkConflict,
    /// A private Linux display cannot be combined with external IPC.
    #[error("platforms.linux.gui cannot be combined with external local_ipc")]
    LinuxGuiIpcConflict,
    /// A path argument was empty.
    #[error("path cannot be empty")]
    EmptyPath,
    /// A path that must be absolute was relative.
    #[error("path must be absolute: {}", path.display())]
    ExpectedAbsolute {
        /// The path that was supplied by the caller.
        path: PathBuf,
    },
    /// A path that must be workspace-relative was absolute.
    #[error("path must be workspace-relative: {}", path.display())]
    ExpectedRelative {
        /// The path that was supplied by the caller.
        path: PathBuf,
    },
    /// A path contained a NUL character that an operating-system backend cannot use.
    #[error("path must not contain a NUL character: {}", path.display())]
    PathContainsNul {
        /// The path that was supplied by the caller.
        path: PathBuf,
    },
    /// A workspace-relative path attempts to escape its root.
    #[error(
        "workspace-relative path cannot contain parent traversal: {}",
        path.display()
    )]
    ParentTraversal {
        /// The workspace-relative path that attempted to escape its root.
        path: PathBuf,
    },
    /// A domain pattern is empty or malformed.
    #[error("invalid domain pattern: {pattern}")]
    InvalidDomainPattern {
        /// The domain pattern that failed validation.
        pattern: String,
    },
    /// A network prefix would silently include other hosts if rounded down.
    #[error(
        "CIDR has host bits set. Use an exact IP such as 192.168.0.104 or an aligned network such as 192.168.0.0/24."
    )]
    CidrHostBits,
    /// An IP-literal target claimed a resolved address for a different IP.
    #[error("resolved address {address} does not match IP literal {literal}")]
    ResolvedAddressMismatch {
        /// The normalized literal supplied as the target host.
        literal: String,
        /// The inconsistent address in the resolution snapshot.
        address: SocketAddr,
    },
    /// A filesystem glob is empty or malformed.
    #[error("invalid glob pattern {pattern:?}: {reason}")]
    InvalidGlobPattern {
        /// The glob pattern that failed validation.
        pattern: String,
        /// The reason the pattern is invalid.
        reason: String,
    },
    /// A glob requested an access mode that is not portable across backends.
    #[error("filesystem glob rules support only deny access; requested {access:?}")]
    UnsupportedGlobAccess {
        /// The access mode requested for the glob.
        access: Access,
    },
    /// A protected relative path is empty or unsafe.
    #[error("invalid protected relative path {path:?}: {reason}")]
    InvalidProtectedPath {
        /// The protected path that failed validation.
        path: PathBuf,
        /// The reason the path is invalid.
        reason: String,
    },
    /// A path resolution context contains an invalid value.
    #[error("{message}")]
    InvalidContext {
        /// A human-readable explanation of the invalid context.
        message: String,
    },
    /// A policy rule is internally inconsistent.
    #[error("{message}")]
    InvalidRule {
        /// A human-readable explanation of the inconsistent rule.
        message: String,
    },
    /// A local-IPC endpoint is malformed or cannot be represented safely.
    #[error("invalid local-IPC endpoint {endpoint:?}: {reason}")]
    InvalidLocalIpcEndpoint {
        /// The rejected endpoint spelling.
        endpoint: String,
        /// The validation rule that rejected it.
        reason: &'static str,
    },
}

/// Stable presentation metadata for a typed policy error.
/// The original typed error remains the failure contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyDiagnosticMetadata {
    /// Stable detailed code.
    pub code: &'static str,
    /// Known operation or validation step.
    pub operation: &'static str,
    /// Safe English explanation, without arbitrary input values.
    pub summary: &'static str,
    /// Whether the error identifies an unsupported portable operation.
    pub unsupported: bool,
}

impl PolicyError {
    /// Classifies the error without copying arbitrary input values.
    pub fn diagnostic_metadata(&self) -> PolicyDiagnosticMetadata {
        match self {
            Self::LinuxGuiNetworkConflict => PolicyDiagnosticMetadata {
                code: "linux_gui_network_conflict",
                operation: "validate_policy",
                summary: "A private Linux display requires offline or proxy-routed networking.",
                unsupported: false,
            },
            Self::LinuxGuiIpcConflict => PolicyDiagnosticMetadata {
                code: "linux_gui_ipc_conflict",
                operation: "validate_policy",
                summary: "A private Linux display cannot use external local IPC.",
                unsupported: false,
            },
            Self::EmptyPath => PolicyDiagnosticMetadata {
                code: "policy_empty_path",
                operation: "validate_path",
                summary: "The supplied policy path is empty.",
                unsupported: false,
            },
            Self::ExpectedAbsolute { .. } => PolicyDiagnosticMetadata {
                code: "policy_expected_absolute_path",
                operation: "validate_path",
                summary: "The supplied policy path must be absolute.",
                unsupported: false,
            },
            Self::ExpectedRelative { .. } => PolicyDiagnosticMetadata {
                code: "policy_expected_relative_path",
                operation: "validate_path",
                summary: "The supplied policy path must be workspace-relative.",
                unsupported: false,
            },
            Self::PathContainsNul { .. } => PolicyDiagnosticMetadata {
                code: "policy_path_contains_nul",
                operation: "validate_path",
                summary: "The supplied policy path contains an invalid NUL character.",
                unsupported: false,
            },
            Self::ParentTraversal { .. } => PolicyDiagnosticMetadata {
                code: "policy_parent_traversal",
                operation: "validate_path",
                summary: "The supplied policy path contains a disallowed parent traversal component.",
                unsupported: false,
            },
            Self::InvalidDomainPattern { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_domain_pattern",
                operation: "validate_policy",
                summary: "The supplied domain pattern is invalid.",
                unsupported: false,
            },
            Self::CidrHostBits => PolicyDiagnosticMetadata {
                code: "policy_cidr_host_bits",
                operation: "validate_policy",
                summary: "CIDR has host bits set. Use an exact IP such as 192.168.0.104 or an aligned network such as 192.168.0.0/24.",
                unsupported: false,
            },
            Self::ResolvedAddressMismatch { .. } => PolicyDiagnosticMetadata {
                code: "policy_resolved_address_mismatch",
                operation: "validate_resolved_target",
                summary: "The supplied resolved address does not match the target literal.",
                unsupported: false,
            },
            Self::InvalidGlobPattern { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_glob_pattern",
                operation: "validate_policy",
                summary: "The supplied filesystem glob is invalid.",
                unsupported: false,
            },
            Self::UnsupportedGlobAccess { .. } => PolicyDiagnosticMetadata {
                code: "policy_unsupported_glob_access",
                operation: "validate_policy",
                summary: "The requested access mode is unsupported for filesystem glob rules.",
                unsupported: true,
            },
            Self::InvalidProtectedPath { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_protected_path",
                operation: "validate_policy",
                summary: "The supplied protected relative path is invalid.",
                unsupported: false,
            },
            Self::InvalidContext { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_context",
                operation: "validate_context",
                summary: "The supplied path resolution context is invalid.",
                unsupported: false,
            },
            Self::InvalidRule { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_rule",
                operation: "validate_policy",
                summary: "The supplied policy rule is inconsistent.",
                unsupported: false,
            },
            Self::InvalidLocalIpcEndpoint { .. } => PolicyDiagnosticMetadata {
                code: "policy_invalid_local_ipc_endpoint",
                operation: "validate_policy",
                summary: "The supplied local IPC endpoint is invalid.",
                unsupported: false,
            },
        }
    }
}
