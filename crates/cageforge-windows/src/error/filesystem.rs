// SPDX-License-Identifier: Apache-2.0

//! Path and filesystem shape validation failures.

use std::path::PathBuf;
use thiserror::Error;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

/// A Windows filesystem policy shape that cannot be enforced without widening.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WindowsFilesystemShapeError {
    /// Another component claimed filesystem ownership.
    #[error("Windows backend does not accept external filesystem ownership")]
    ExternalOwnership,
    /// A restricted policy omitted every readable platform or root scope.
    #[error(
        "Windows elevated filesystem enforcement requires a readable root or platform-minimal scope"
    )]
    MissingReadablePlatformBase,
    /// Windows has no meaningful conventional Unix `/tmp` scope.
    #[error("Windows backend cannot enforce the conventional Unix /tmp selector")]
    SlashTmpScope,
    /// An unbounded root-level glob would require scanning the complete machine.
    #[error("Windows backend rejects an unbounded glob rooted at a complete system volume")]
    UnboundedRootGlob,
}

/// Exact failure while validating a Windows path before native enforcement.
#[derive(Debug, Error)]
pub enum ValidatedPathError {
    /// The requested path was not absolute.
    #[error("Windows filesystem enforcement requires an absolute path: {path:?}")]
    Relative {
        /// Rejected path.
        path: PathBuf,
    },
    /// The requested path contains parent traversal.
    #[error("Windows filesystem enforcement rejects parent traversal in {path:?}")]
    ParentTraversal {
        /// Rejected path.
        path: PathBuf,
    },
    /// The requested path contains an embedded NUL.
    #[error("Windows filesystem path contains NUL: {path:?}")]
    Nul {
        /// Rejected path.
        path: PathBuf,
    },
    /// Windows could not open the requested path.
    #[error("failed to open Windows filesystem path {path:?}: Windows error {code}")]
    Open {
        /// Rejected path.
        path: PathBuf,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows could not inspect reparse metadata.
    #[error("failed to inspect reparse metadata for {path:?}: Windows error {code}")]
    AttributeRead {
        /// Rejected path.
        path: PathBuf,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows could not read stable file identity.
    #[error("failed to read the stable filesystem identity for {path:?}: Windows error {code}")]
    ObjectIdentityRead {
        /// Rejected path.
        path: PathBuf,
        /// Native Windows error code.
        code: u32,
    },
    /// The requested path is a reparse point.
    #[error("Windows filesystem path is a reparse point and cannot anchor enforcement: {path:?}")]
    ReparsePoint {
        /// Rejected path.
        path: PathBuf,
    },
    /// Windows could not resolve the final path through the opened handle.
    #[error("failed to resolve the final handle path for {path:?}: Windows error {code}")]
    FinalPathRead {
        /// Requested path.
        path: PathBuf,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows returned an invalid final-path length.
    #[error("Windows returned an invalid final handle-path length for {path:?}")]
    FinalPathLength {
        /// Requested path.
        path: PathBuf,
    },
    /// Windows could not expand short-name components.
    #[error("failed to expand Windows short names in {path:?}: Windows error {code}")]
    LongPathRead {
        /// Requested path.
        path: PathBuf,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows returned an invalid expanded-path length.
    #[error("Windows returned an invalid expanded path length for {path:?}")]
    LongPathLength {
        /// Requested path.
        path: PathBuf,
    },
    /// The opened handle resolved to an object other than the requested path.
    #[error(
        "Windows final handle path differs from the requested enforcement path: requested {requested:?}, final {final_path:?}"
    )]
    FinalPathMismatch {
        /// Path supplied by the caller.
        requested: PathBuf,
        /// Path resolved through the opened handle.
        final_path: PathBuf,
    },
}

impl ValidatedPathError {
    pub(crate) const fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Open {
                code: ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND,
                ..
            }
        )
    }
}
