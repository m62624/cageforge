// SPDX-License-Identifier: Apache-2.0

//! Classified permission-model, directory and persistent-store failures.
//! Presentation metadata does not change the request, grant or store state.

use crate::{OwnerDirectoryError, PermissionError, StoreError};

/// Permission-domain presentation metadata, independent of the backend API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PermissionDiagnosticMetadata {
    /// Stable detailed code.
    pub code: &'static str,
    /// Domain-owned category.
    pub category: PermissionDiagnosticCategory,
    /// Failed public operation or validation step.
    pub operation: &'static str,
    /// Safe English explanation, without raw inputs or parser text.
    pub summary: &'static str,
}

/// Categories produced by the permission domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDiagnosticCategory {
    /// Permission request, grant or store operation.
    Permission,
    /// The requested permission representation is unsupported.
    Unsupported,
    /// Failure to maintain an internal invariant.
    Internal,
}

impl PermissionError {
    /// Classifies a permission error without replacing its original value.
    pub fn diagnostic_metadata(&self) -> PermissionDiagnosticMetadata {
        use PermissionDiagnosticCategory::Permission;
        let (code, operation, summary) = match self {
            Self::InvalidCapability { .. } => (
                "permission_invalid_capability",
                "validate_permission_request",
                "The requested capability contains an invalid value.",
            ),
            Self::InvalidIdentity { .. } => (
                "permission_invalid_identity",
                "validate_permission_request",
                "A permission request identity field is invalid.",
            ),
            Self::InvalidDigest { .. } => (
                "permission_invalid_digest",
                "validate_permission_request",
                "A permission request digest is invalid.",
            ),
            Self::InvalidGrantId => (
                "permission_invalid_grant_id",
                "validate_grant_id",
                "The grant identifier must be a hexadecimal SHA-256 value.",
            ),
            Self::InvalidScope { .. } => (
                "permission_invalid_scope",
                "validate_grant",
                "The requested permission scope is invalid.",
            ),
            Self::GrantExceedsRequest => (
                "permission_grant_exceeds_request",
                "validate_grant",
                "The requested grant contains a capability that was not in the permission request.",
            ),
            Self::InvalidExpiration => (
                "permission_invalid_expiration",
                "validate_grant",
                "The grant expiration is invalid.",
            ),
            Self::InvalidTimeout => (
                "permission_invalid_timeout",
                "validate_permission_request",
                "The approval timeout must be positive.",
            ),
            Self::InvalidEscalationReason => (
                "permission_invalid_escalation_reason",
                "validate_permission_request",
                "A permission escalation reason must be non-empty and NUL-free.",
            ),
            Self::EmptyEscalation => (
                "permission_empty_escalation",
                "validate_permission_request",
                "The escalation adds no capability to the base request.",
            ),
        };
        PermissionDiagnosticMetadata {
            code,
            category: Permission,
            operation,
            summary,
        }
    }
}

impl StoreError {
    /// Classifies a persistent-store failure. The report does not copy the
    /// untrusted store document or localized operating-system error string.
    pub fn diagnostic_metadata(&self) -> PermissionDiagnosticMetadata {
        use PermissionDiagnosticCategory as Category;
        let (code, category, operation, summary) = match self {
            Self::PathNotAbsolute { .. } => (
                "permission_store_path_not_absolute",
                Category::Permission,
                "open_permission_store",
                "The persistent permission store path must be absolute.",
            ),
            Self::Read { .. } => (
                "permission_store_read_failed",
                Category::Permission,
                "read_permission_store",
                "The persistent permission store could not be read. A native status number is not available.",
            ),
            Self::Format { .. } => (
                "permission_store_invalid_format",
                Category::Permission,
                "read_permission_store",
                "The persistent permission store contains an invalid document.",
            ),
            Self::UnsupportedSchema(_) => (
                "permission_store_unsupported_schema",
                Category::Unsupported,
                "read_permission_store",
                "The permission-store schema is not supported by this version.",
            ),
            Self::Poisoned => (
                "permission_store_lock_poisoned",
                Category::Internal,
                "access_permission_store",
                "The local permission-store lock is poisoned.",
            ),
            Self::GrantMismatch => (
                "permission_store_grant_mismatch",
                Category::Permission,
                "validate_grant",
                "The grant does not match the supplied permission request.",
            ),
            Self::NonPersistentGrant => (
                "permission_store_non_persistent_grant",
                Category::Permission,
                "write_permission_store",
                "Only persistent grants can be stored by this operation.",
            ),
            Self::Write { .. } => (
                "permission_store_write_failed",
                Category::Permission,
                "write_permission_store",
                "The persistent permission store could not be written. A native status number is not available.",
            ),
            Self::InvalidGrantId => return PermissionError::InvalidGrantId.diagnostic_metadata(),
            Self::GrantNotFound => (
                "permission_store_grant_not_found",
                Category::Permission,
                "revoke_permission_grant",
                "The requested permission grant was not found.",
            ),
            Self::ListingSnapshotExpired => (
                "permission_store_listing_expired",
                Category::Permission,
                "list_permission_grants",
                "The permission-store listing snapshot has expired.",
            ),
            Self::InvalidPageSize { .. } => (
                "permission_store_invalid_page_size",
                Category::Permission,
                "list_permission_grants",
                "The requested page size is outside the supported range.",
            ),
            Self::InvalidCursor => (
                "permission_store_invalid_cursor",
                Category::Permission,
                "list_permission_grants",
                "The supplied permission-store listing cursor is invalid.",
            ),
            Self::StoreLocked { .. } => (
                "permission_store_lock_failed",
                Category::Permission,
                "access_permission_store",
                "The persistent permission-store lock could not be acquired. A native status number is not available.",
            ),
        };
        PermissionDiagnosticMetadata {
            code,
            category,
            operation,
            summary,
        }
    }
}

impl OwnerDirectoryError {
    /// Classifies a directory verification failure without exporting the
    /// inspected path, account information or localized native error text.
    pub fn diagnostic_metadata(&self) -> PermissionDiagnosticMetadata {
        use PermissionDiagnosticCategory as Category;
        let (code, category, summary) = match self {
            Self::RelativePath => (
                "owner_directory_path_not_absolute",
                Category::Permission,
                "The owner directory path must be absolute.",
            ),
            Self::ParentTraversal => (
                "owner_directory_parent_traversal",
                Category::Permission,
                "The owner directory path contains a parent traversal.",
            ),
            Self::NotDirectory => (
                "owner_directory_not_directory",
                Category::Permission,
                "The requested object is not a directory.",
            ),
            Self::ReparsePoint => (
                "owner_directory_reparse_point",
                Category::Permission,
                "The requested directory did not pass native path verification.",
            ),
            Self::OwnerMismatch => (
                "owner_directory_owner_mismatch",
                Category::Permission,
                "The directory ownership does not satisfy the requested owner policy.",
            ),
            Self::ExcessAccess => (
                "owner_directory_excess_access",
                Category::Permission,
                "The directory permissions do not satisfy the requested owner policy.",
            ),
            Self::Unsupported => (
                "owner_directory_unsupported",
                Category::Unsupported,
                "Verification of the directory permission representation is unsupported.",
            ),
            Self::Io(_) => (
                "owner_directory_inspection_failed",
                Category::Permission,
                "The directory could not be inspected. The exact authorization cause is not established.",
            ),
        };
        PermissionDiagnosticMetadata {
            code,
            category,
            operation: "verify_owner_directory",
            summary,
        }
    }
}
