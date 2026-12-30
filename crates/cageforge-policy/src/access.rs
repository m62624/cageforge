// SPDX-License-Identifier: Apache-2.0

//! Shared access results for the filesystem and network policy modules.
//!
//! [`crate::Access`] expresses a filesystem rule, while
//! [`crate::FilesystemDecision`] preserves whether a result is local or
//! externally enforced. The network module has its own [`crate::NetworkDecision`]
//! because connection authorization also carries an exact socket address.

/// Filesystem access requested or granted for a policy entry.
///
/// Both [`Self::Read`] and [`Self::ReadWrite`] allow programs and libraries
/// to load from the selected paths when the OS permits it. Grant access to
/// an individual file to keep its siblings outside the grant.
///
/// This type intentionally does not implement [`Ord`]. Use
/// [`Self::most_restrictive`] when combining access modes; declaration order
/// is not an authorization rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Permit reads but not modifications.
    Read,
    /// Permit reads and modifications.
    ReadWrite,
    /// Permit neither reads nor modifications.
    Deny,
}

/// The result of evaluating a filesystem request against a policy.
///
/// `ExternallyEnforced` is intentionally distinct from [`Access::Deny`].
/// It tells a backend that Cageforge does not make the local decision because
/// another trusted sandbox owns the filesystem boundary.
///
/// This type intentionally does not implement [`Ord`]. Local access decisions
/// and external ownership are not one total permission ordering; callers must
/// handle `ExternallyEnforced` explicitly instead of combining decisions with
/// `min` or `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilesystemDecision {
    /// Permit reads but not modifications.
    Read,
    /// Permit reads and modifications.
    Write,
    /// Permit neither reads nor modifications.
    Deny,
    /// Defer enforcement to the trusted external sandbox.
    ExternallyEnforced,
}

impl Access {
    /// Returns whether this mode permits a read.
    pub const fn can_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    /// Returns whether this mode permits a modification.
    pub const fn can_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns the more restrictive capability for two conflicting grants.
    ///
    /// The order is `Deny` over `Read` over `Write`. Explicit profile
    /// replacement is a separate operation owned by the config resolver.
    pub const fn most_restrictive(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Read, _) | (_, Self::Read) => Self::Read,
            (Self::ReadWrite, Self::ReadWrite) => Self::ReadWrite,
        }
    }

    /// Returns whether this grant satisfies a requested access mode.
    pub const fn permits(self, requested: Self) -> bool {
        matches!(
            (self, requested),
            (Self::ReadWrite, Self::Read | Self::ReadWrite)
                | (Self::Read, Self::Read)
                | (Self::Deny, Self::Deny)
        )
    }
}

impl FilesystemDecision {
    /// Returns the local access mode, or `None` when another sandbox enforces it.
    pub const fn as_access_mode(self) -> Option<Access> {
        match self {
            Self::Read => Some(Access::Read),
            Self::Write => Some(Access::ReadWrite),
            Self::Deny => Some(Access::Deny),
            Self::ExternallyEnforced => None,
        }
    }

    /// Returns whether local filesystem enforcement is delegated elsewhere.
    pub const fn is_externally_enforced(self) -> bool {
        matches!(self, Self::ExternallyEnforced)
    }
}

impl From<Access> for FilesystemDecision {
    fn from(access: Access) -> Self {
        match access {
            Access::Read => Self::Read,
            Access::ReadWrite => Self::Write,
            Access::Deny => Self::Deny,
        }
    }
}
