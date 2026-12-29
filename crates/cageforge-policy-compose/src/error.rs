// SPDX-License-Identifier: Apache-2.0

//! Typed failures raised while composing portable policy boundaries.

use std::path::PathBuf;

use cageforge_command::{CommandError, EnvironmentBase};
use cageforge_policy::PolicyError;
use thiserror::Error;

/// An error raised while narrowing a requested policy.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CompositionError {
    /// The host requires private storage but an owner explicitly disallows it.
    #[error("the policy ceiling prohibits private temporary storage")]
    PrivateTempDenied,
    /// An explicit environment override is outside an owner limit.
    #[error("the policy ceiling prohibits an environment override")]
    EnvironmentOverrideDenied,
    /// Direct traffic bypasses the proxy that accounts for session usage.
    #[error("network limits require Offline or Proxy throughout the session")]
    NetworkLimitsRequireProxy,
    /// The requested policy failed its own invariant checks.
    #[error("requested sandbox policy is invalid: {source}")]
    InvalidRequestedPolicy {
        /// The validation error from the policy crate.
        #[source]
        source: PolicyError,
    },
    /// The ceiling failed its own invariant checks.
    #[error("policy ceiling is invalid: {source}")]
    InvalidCeiling {
        /// The validation error from the policy crate.
        #[source]
        source: PolicyError,
    },
    /// A path could not be used as a workspace-root declaration.
    #[error("invalid workspace root {path:?}: {reason}")]
    InvalidWorkspaceRoot {
        /// The invalid root declaration.
        path: PathBuf,
        /// Why the declaration is unsafe or ambiguous.
        reason: &'static str,
    },
    /// A requested root is outside the roots permitted by the ceiling.
    #[error("requested workspace root {path:?} is outside the policy ceiling")]
    WorkspaceRootNotGranted {
        /// The root that could not be granted.
        path: PathBuf,
    },
    /// The effective runtime path context could not be rebuilt safely.
    #[error("effective path context is invalid: {source}")]
    InvalidPathContext {
        /// The underlying path-context validation error.
        #[source]
        source: PolicyError,
    },
    /// A filesystem context came from a different effective composition.
    #[error("effective path context belongs to a different composed sandbox")]
    PathContextMismatch,
    /// The caller supplied an environment base broader than the effective
    /// composition allows.
    #[error("environment input base {supplied:?} is broader than effective base {required:?}")]
    EnvironmentBaseTooPermissive {
        /// The narrowest base accepted by the effective policy.
        required: EnvironmentBase,
        /// The base supplied by the backend caller.
        supplied: EnvironmentBase,
    },
    /// Applying a validated environment transformation failed.
    #[error("environment transformation failed: {source}")]
    EnvironmentApplication {
        /// The command-layer error raised while applying the transformation.
        #[source]
        source: CommandError,
    },
    /// One side delegates enforcement while the other expects local enforcement.
    #[error("{boundary} enforcement ownership cannot be composed safely")]
    EnforcementOwnershipConflict {
        /// The boundary with incompatible ownership.
        boundary: CompositionBoundary,
    },
    /// External enforcement was requested without one shared owner proof.
    #[error("{boundary} external enforcement requires one shared owner proof")]
    ExternalOwnerMismatch {
        /// The boundary with unrelated or missing external owners.
        boundary: CompositionBoundary,
    },
    /// An external owner proof was attached to a locally enforced boundary.
    #[error("{boundary} external owner proof is only valid for external enforcement")]
    UnexpectedExternalOwner {
        /// The boundary with an unexpected owner proof.
        boundary: CompositionBoundary,
    },
    /// Evaluating one component policy failed after composition.
    #[error("{boundary} policy evaluation failed: {source}")]
    PolicyEvaluation {
        /// The boundary being evaluated.
        boundary: CompositionBoundary,
        /// The underlying policy error.
        #[source]
        source: PolicyError,
    },
}

/// The policy boundary involved in a composition error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionBoundary {
    /// The filesystem policy boundary.
    Filesystem,
    /// The network policy boundary.
    Network,
}

/// Stable presentation metadata for a typed policy compose error.
/// The original typed error remains the failure contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompositionDiagnosticMetadata {
    /// Stable detailed code.
    pub code: &'static str,
    /// Known operation or validation step.
    pub operation: &'static str,
    /// Safe English explanation, without arbitrary input values.
    pub summary: &'static str,
    /// Whether the typed composition error establishes a policy denial.
    pub policy_denied: bool,
}

impl CompositionError {
    /// Classifies the error without copying arbitrary input values.
    pub fn diagnostic_metadata(&self) -> CompositionDiagnosticMetadata {
        match self {
            Self::PrivateTempDenied => CompositionDiagnosticMetadata {
                code: "composition_private_temp_denied",
                operation: "compose",
                summary: "An owner ceiling prohibits private temporary storage.",
                policy_denied: true,
            },
            Self::EnvironmentOverrideDenied => CompositionDiagnosticMetadata {
                code: "composition_environment_override_denied",
                operation: "compose",
                summary: "An owner ceiling prohibits an explicit environment assignment.",
                policy_denied: true,
            },
            Self::NetworkLimitsRequireProxy => CompositionDiagnosticMetadata {
                code: "composition_network_limits_require_proxy",
                operation: "compose",
                summary: "Network limits require Offline or Proxy throughout the session.",
                policy_denied: false,
            },
            Self::InvalidRequestedPolicy { .. } => CompositionDiagnosticMetadata {
                code: "composition_invalid_requested_policy",
                operation: "compose",
                summary: "The requested policy is invalid.",
                policy_denied: false,
            },
            Self::InvalidCeiling { .. } => CompositionDiagnosticMetadata {
                code: "composition_invalid_ceiling",
                operation: "compose",
                summary: "The supplied policy ceiling is invalid.",
                policy_denied: false,
            },
            Self::InvalidWorkspaceRoot { .. } => CompositionDiagnosticMetadata {
                code: "composition_invalid_workspace_root",
                operation: "compose",
                summary: "A requested workspace-root declaration is invalid.",
                policy_denied: false,
            },
            Self::WorkspaceRootNotGranted { .. } => CompositionDiagnosticMetadata {
                code: "composition_workspace_root_not_granted",
                operation: "compose",
                summary: "The requested workspace root is not permitted by the policy ceiling.",
                policy_denied: true,
            },
            Self::InvalidPathContext { .. } => CompositionDiagnosticMetadata {
                code: "composition_invalid_path_context",
                operation: "compose",
                summary: "The effective path resolution context could not be constructed.",
                policy_denied: false,
            },
            Self::PathContextMismatch => CompositionDiagnosticMetadata {
                code: "composition_path_context_mismatch",
                operation: "validate_context",
                summary: "The effective path context belongs to a different composition.",
                policy_denied: false,
            },
            Self::EnvironmentBaseTooPermissive { .. } => CompositionDiagnosticMetadata {
                code: "composition_environment_base_too_permissive",
                operation: "prepare_environment",
                summary: "The supplied environment base exceeds the effective environment constraint.",
                policy_denied: false,
            },
            Self::EnvironmentApplication { .. } => CompositionDiagnosticMetadata {
                code: "composition_environment_application_failed",
                operation: "prepare_environment",
                summary: "The effective environment transformation failed.",
                policy_denied: false,
            },
            Self::EnforcementOwnershipConflict { .. } => CompositionDiagnosticMetadata {
                code: "composition_enforcement_ownership_conflict",
                operation: "compose",
                summary: "The supplied policy boundaries declare incompatible enforcement ownership.",
                policy_denied: false,
            },
            Self::ExternalOwnerMismatch { .. } => CompositionDiagnosticMetadata {
                code: "composition_external_owner_mismatch",
                operation: "compose",
                summary: "The requested external enforcement has no matching shared owner declaration.",
                policy_denied: false,
            },
            Self::UnexpectedExternalOwner { .. } => CompositionDiagnosticMetadata {
                code: "composition_unexpected_external_owner",
                operation: "compose",
                summary: "An external owner declaration is incompatible with the requested local enforcement.",
                policy_denied: false,
            },
            Self::PolicyEvaluation { .. } => CompositionDiagnosticMetadata {
                code: "composition_policy_evaluation_failed",
                operation: "evaluate_policy",
                summary: "A component policy could not be evaluated; a policy denial is not established by this error.",
                policy_denied: false,
            },
        }
    }
}

impl std::fmt::Display for CompositionBoundary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filesystem => formatter.write_str("filesystem"),
            Self::Network => formatter.write_str("network"),
        }
    }
}
