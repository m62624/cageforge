// SPDX-License-Identifier: Apache-2.0

//! Preparation, execution and process access failures.

use std::{error::Error, path::PathBuf};

use cageforge_policy_compose::CompositionError;
use thiserror::Error;

use crate::BackendCapability;

/// Failures while locating, authenticating or preparing native resources.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HelperError {
    /// The host has no local installation.
    #[error(
        "No native helpers in {0:?}. Enable embedded-helpers, download the matching release or build from source. {1}"
    )]
    Missing(PathBuf, String),
    /// This checkout has no release payload.
    #[error(
        "Native resources unavailable. Prepare the checkout with ci/dist/prepare-native-helpers.py or use a published build. {0}"
    )]
    Unavailable(String),
    /// No application data directory can be selected safely.
    #[error("Select an absolute helper directory")]
    Directory,
    /// The path is not suitable for trusted executable storage.
    #[error("Unsafe native helper path {0:?}")]
    Unsafe(PathBuf),
    /// Ownership or access to the selected native resource could not be verified.
    #[error("Unsafe native helper permissions at {0:?}: {1}")]
    Permissions(
        PathBuf,
        #[source] cageforge_permissions::OwnerDirectoryError,
    ),
    /// A file differs from the pinned bytes.
    #[error("Native helper integrity check failed for {0}")]
    Checksum(String),
    /// Existing resources have no independent proof of origin.
    #[error("Native helper set does not match trusted pins")]
    Untrusted,
    /// Unknown schema, wrong files, or malformed data.
    #[error("Invalid native helper manifest")]
    InvalidManifest,
    /// Malformed metadata.
    #[error("Cannot read native helper metadata: {0}")]
    Metadata(#[from] serde_json::Error),
    /// Incompatible release.
    #[error("Incompatible native helper version {0}")]
    Version(String),
    /// Incompatible architecture or executable format.
    #[error("Incompatible native helper target or executable {0}")]
    Target(String),
    /// Existing files require explicit repair.
    #[error(
        "Conflicting or incomplete helpers in {0:?}. Use --replace to repair a managed installation"
    )]
    Conflict(PathBuf),
    /// The component is needed for teardown.
    #[error("Keep a verified Windows setup source available for uninstall")]
    InUse,
    /// Filesystem or process error.
    #[error("Native helper I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Networking is not enabled in this build.
    #[error("Enable the download-helpers feature to download helpers")]
    DownloadDisabled,
    /// HTTPS failed.
    #[cfg(feature = "download-helpers")]
    #[error("Helper download failed: {0}")]
    Download(#[source] Box<ureq::Error>),
    /// Unexpected archive format, size or entries.
    #[error("Invalid native helper archive")]
    Archive,
    /// Cargo is required only for an explicit source build.
    #[error("Could not start Cargo: {0}")]
    Cargo(#[source] std::io::Error),
    /// Cargo failed to build the selected binaries.
    #[error("Native helper build failed with {0}")]
    Build(std::process::ExitStatus),
    /// Never run an arbitrary build script with elevated privileges.
    #[error("Build helpers from a trusted checkout as a regular user")]
    Elevated,
}

/// Common failures at the portable backend contract boundary.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BackendContractError {
    /// The backend cannot safely enforce one required capability.
    #[error("backend cannot safely enforce required capability: {capability}")]
    UnsupportedCapability {
        /// The missing capability.
        capability: BackendCapability,
    },
    /// The command and composed sandbox were built from different environment
    /// specifications.
    #[error("command environment does not match the composed requested environment")]
    CommandEnvironmentMismatch,
    /// The backend could not construct a safe runtime path context.
    #[error("invalid backend runtime context: {source}")]
    InvalidRuntimeContext {
        /// The composition failure raised while narrowing the runtime context.
        #[source]
        source: CompositionError,
    },
    /// The backend could not construct the selected environment base.
    #[error("environment preparation failed: {source}")]
    EnvironmentPreparation {
        /// The composition failure raised while applying the environment.
        #[source]
        source: CompositionError,
    },
    /// The effective filesystem policy rejected a backend query.
    #[error("filesystem policy evaluation failed: {source}")]
    FilesystemEvaluation {
        /// The composition failure raised while evaluating filesystem access.
        #[source]
        source: CompositionError,
    },
    /// The command's working directory is outside the effective filesystem
    /// policy.
    #[error("working directory {path:?} is denied by the effective filesystem policy")]
    WorkingDirectoryDenied {
        /// The denied working directory.
        path: PathBuf,
    },
    /// A relative working directory had no runtime current directory.
    #[error("relative working directory {path:?} requires a runtime current directory")]
    WorkingDirectoryResolution {
        /// The unresolved relative working directory.
        path: PathBuf,
    },
    /// The command omitted a working directory and the runtime did not supply
    /// the directory that would otherwise be inherited by the child.
    #[error("runtime current directory is required for backend preflight")]
    MissingRuntimeCurrentDirectory,
    /// The effective network policy rejected a backend query.
    #[error("network policy evaluation failed: {source}")]
    NetworkEvaluation {
        /// The composition failure raised while evaluating network access.
        #[source]
        source: CompositionError,
    },
    /// A prepared handoff was used with a different backend instance than the
    /// one whose capabilities were checked.
    #[error("prepared backend request belongs to a different backend instance")]
    BackendIdentityMismatch,
    /// A prepared handoff was used after its backend changed capabilities.
    #[error("backend capabilities changed after request preparation")]
    BackendCapabilitiesMismatch,
}

/// A failed dynamic execution operation, retaining its concrete native cause.
///
/// [`Error::source`] exposes the original backend error, including its nested
/// source chain and `downcast_ref` support. Errors do not consume or detach a
/// live child: its native lifecycle still controls termination and recovery.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SandboxExecutionError {
    /// The selected backend rejected preparation before starting a process.
    #[error("sandbox preparation failed: {source}")]
    Prepare {
        /// The original native preparation error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Native process or boundary creation failed.
    #[error("sandbox launch failed: {source}")]
    Spawn {
        /// The original native launch error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Checking command completion failed.
    #[error("sandbox status check failed: {source}")]
    TryWait {
        /// The original native status error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Waiting for command completion failed, including a native timeout.
    #[error("sandbox wait failed: {source}")]
    Wait {
        /// The original native wait error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Terminating or cleaning up the complete boundary failed.
    #[error("sandbox termination failed: {source}")]
    Kill {
        /// The original native termination error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// An original failure accompanied by independently reported failures.
    #[error("{primary}")]
    #[non_exhaustive]
    WithRelated {
        /// The failure that determines the operation's result and source chain.
        #[source]
        primary: Box<dyn Error + Send + Sync>,
        /// Separately observed typed failures, in their original order.
        related: Vec<Self>,
    },
}

/// Typed host-side access failures for process and standard-stream adapters.
/// These report failures of the requested API operation, not a native policy
/// decision or a change to the workload lifecycle.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessAccessError {
    /// The process handle has been closed.
    #[error("The sandbox process handle is closed.")]
    ProcessClosed,
    /// The adapter cannot access its runtime state.
    #[error("The sandbox runtime state is unavailable.")]
    RuntimeStateUnavailable,
    /// The adapter cannot access its process state.
    #[error("The sandbox process state is unavailable.")]
    ProcessStateUnavailable,
    /// The adapter cannot access its standard-stream state.
    #[error("The standard stream state is unavailable.")]
    StreamStateUnavailable,
    /// The requested standard stream is not currently available to this call.
    #[error("The requested standard stream is unavailable.")]
    StreamUnavailable,
    /// The requested direction is not a supported standard-stream operation.
    #[error("The requested standard stream does not support this operation.")]
    StreamDirectionUnsupported,
    /// The requested read size is outside the adapter's supported bounds.
    #[error("The requested read size is outside the supported bounds.")]
    InvalidReadSize,
    /// A standard-stream read returned an I/O failure.
    #[error("The standard stream read failed: {source}")]
    ReadFailed {
        /// Original typed I/O failure.
        #[source]
        source: std::io::Error,
    },
    /// A standard-stream write returned an I/O failure.
    #[error("The standard stream write failed: {source}")]
    WriteFailed {
        /// Original typed I/O failure.
        #[source]
        source: std::io::Error,
    },
}

impl HelperError {
    /// Stable code for command-line and host diagnostics.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Checksum(_) => "helper_checksum_mismatch",
            Self::Untrusted => "helper_untrusted",
            Self::Unsafe(_) | Self::Permissions(..) | Self::Directory => "helper_unsafe_path",
            Self::InvalidManifest | Self::Metadata(_) => "helper_invalid_manifest",
            Self::Missing(..) => "helper_not_found",
            Self::Version(_) => "helper_version_mismatch",
            Self::Target(_) => "helper_target_mismatch",
            Self::Conflict(_) => "helper_conflict",
            Self::InUse => "helper_in_use",
            Self::DownloadDisabled | Self::Unavailable(_) => "helper_unavailable",
            Self::Archive => "helper_invalid_archive",
            #[cfg(feature = "download-helpers")]
            Self::Download(_) => "helper_download_failed",
            Self::Build(_) | Self::Elevated => "helper_build_failed",
            Self::Cargo(_) => "helper_cargo_unavailable",
            Self::Io(_) => "helper_io",
        }
    }
}

impl SandboxExecutionError {
    /// Associates an independently returned failure with this primary error.
    /// This method does not execute or retry any operation. The caller must
    /// already have received both typed failures. Repeated codes remain
    /// separate, the primary display/source chain is unchanged, and the
    /// original secondary errors remain available even if a report is bounded.
    pub fn with_related(self, secondary: Self) -> Self {
        match self {
            Self::WithRelated {
                primary,
                mut related,
            } => {
                related.push(secondary);
                Self::WithRelated { primary, related }
            }
            primary => Self::WithRelated {
                primary: Box::new(primary),
                related: vec![secondary],
            },
        }
    }

    /// Returns the independently retained typed failures, excluding the primary.
    pub fn related_errors(&self) -> &[Self] {
        match self {
            Self::WithRelated { related, .. } => related,
            _ => &[],
        }
    }
}
