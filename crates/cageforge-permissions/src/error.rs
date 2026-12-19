// SPDX-License-Identifier: Apache-2.0

//! Failures from grant validation, persistence and directory checks.

use std::{io, path::PathBuf};

use thiserror::Error;

/// Errors returned when selecting a host platform.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    /// The target is not one of Cageforge's supported native families.
    #[error("unsupported host platform")]
    UnsupportedTarget,
}

/// Errors returned by request and grant validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PermissionError {
    /// A capability contains an unsafe or malformed value.
    #[error("invalid capability: {value}")]
    InvalidCapability {
        /// Explanation of the invalid value.
        value: String,
    },
    /// An identity field is empty or contains a forbidden character.
    #[error("invalid {field}")]
    InvalidIdentity {
        /// The identity field that failed validation.
        field: &'static str,
    },
    /// A digest is not a lowercase hexadecimal SHA-256 value.
    #[error("invalid {field}")]
    InvalidDigest {
        /// The digest field that failed validation.
        field: &'static str,
    },
    /// A grant identifier was not a 64-character hexadecimal digest.
    #[error("invalid grant id")]
    InvalidGrantId,
    /// A host supplied an unknown grant lifetime label.
    #[error("invalid permission scope: {value:?}")]
    InvalidScope {
        /// The unknown scope label.
        value: String,
    },
    /// An approved capability was not part of the request.
    #[error("permission grant exceeds the request")]
    GrantExceedsRequest,
    /// An expiration value cannot be zero.
    #[error("grant expiration must be a non-zero Unix timestamp")]
    InvalidExpiration,
    /// Approval timeout must be positive.
    #[error("approval timeout must be greater than zero")]
    InvalidTimeout,
    /// An escalation reason is empty or contains a forbidden NUL character.
    #[error("permission escalation reason must be non-empty and NUL-free")]
    InvalidEscalationReason,
    /// An escalation did not add a capability to the base request.
    #[error("permission escalation does not add a new capability")]
    EmptyEscalation,
}

/// Errors returned by the persistent grant store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The store path must identify an absolute host-owned location.
    #[error("permission store path must be absolute: {path:?}")]
    PathNotAbsolute {
        /// The rejected path.
        path: PathBuf,
    },
    /// The store could not be read.
    #[error("cannot read permission store: {message}")]
    Read {
        /// The underlying I/O message.
        message: String,
    },
    /// The store contained invalid JSON or an invalid document.
    #[error("invalid permission store: {message}")]
    Format {
        /// The parser or validation message.
        message: String,
    },
    /// The store schema is newer than this library understands.
    #[error("unsupported permission store schema version {0}")]
    UnsupportedSchema(u32),
    /// The current process cannot safely use the store lock.
    #[error("permission store lock is poisoned")]
    Poisoned,
    /// The supplied grant does not match the supplied request.
    #[error("permission grant does not match request")]
    GrantMismatch,
    /// Session and launch grants must not be written to persistent storage.
    #[error("only persistent grants may be written to the permission store")]
    NonPersistentGrant,
    /// The store could not be written atomically.
    #[error("cannot write permission store: {message}")]
    Write {
        /// The underlying I/O or serialization message.
        message: String,
    },
    /// The requested grant identifier is invalid.
    #[error("invalid grant id")]
    InvalidGrantId,
    /// The requested grant does not exist.
    #[error("permission grant was not found")]
    GrantNotFound,
    /// The store changed between two pages.
    #[error("permission grant listing snapshot expired")]
    ListingSnapshotExpired,
    /// The page size is zero or exceeds the safe maximum.
    #[error("invalid permission grant page size {requested}; maximum is {maximum}")]
    InvalidPageSize {
        /// The requested page size.
        requested: usize,
        /// The maximum supported page size.
        maximum: usize,
    },
    /// The cursor was not produced by this store API.
    #[error("invalid permission grant listing cursor")]
    InvalidCursor,
    /// The operating-system lock could not be acquired.
    #[error("permission store lock failed: {message}")]
    StoreLocked {
        /// The underlying lock error.
        message: String,
    },
}

/// Failure to verify a host-owned directory.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OwnerDirectoryError {
    /// Opening by path requires an absolute native path.
    #[error("an absolute directory path is required")]
    RelativePath,
    /// A path passed to the native opener contains a parent traversal.
    #[error("directory path contains parent traversal")]
    ParentTraversal,
    /// The open handle refers to a file or another kind of object.
    #[error("the handle does not refer to a directory")]
    NotDirectory,
    /// A Windows handle refers to a reparse point.
    #[error("the directory handle refers to a reparse point")]
    ReparsePoint,
    /// The directory belongs to another account.
    #[error("the directory owner differs from the effective user")]
    OwnerMismatch,
    /// Permissions allow another principal more access than the policy permits.
    #[error("directory permissions exceed the owner policy")]
    ExcessAccess,
    /// The platform cannot verify this permission representation.
    #[error("the directory permission model is unsupported")]
    Unsupported,
    /// Opening the directory or inspecting its native security metadata failed.
    #[error("cannot inspect directory: {0}")]
    Io(#[from] io::Error),
}
