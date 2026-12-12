// SPDX-License-Identifier: Apache-2.0

//! Typed local-IPC endpoints shared by policy and platform backends.

use std::path::{Path, PathBuf};

use cageforge_path::contains_parent_traversal;

use crate::PolicyError;

/// A validated absolute filesystem path used as a local-IPC endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AbsolutePath(PathBuf);

/// A platform-neutral local-IPC endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LocalIpcEndpoint {
    /// A Unix-domain socket pathname.
    UnixSocket(AbsolutePath),
}

impl AbsolutePath {
    /// Creates a validated absolute path.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let path = path.into();
        let value = path.to_string_lossy();
        if value.is_empty() {
            return Err(PolicyError::EmptyPath);
        }
        if value.contains('\0') {
            return Err(PolicyError::PathContainsNul { path });
        }
        if !value.starts_with('/') {
            return Err(PolicyError::ExpectedAbsolute { path });
        }
        if contains_parent_traversal(Path::new(value.as_ref())) {
            return Err(PolicyError::ParentTraversal { path });
        }
        Ok(Self(path))
    }

    /// Returns the validated path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes the wrapper and returns its path.
    pub fn into_path(self) -> PathBuf {
        self.0
    }
}

impl LocalIpcEndpoint {
    /// Creates a Unix-socket endpoint.
    pub fn unix_socket(path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        Ok(Self::UnixSocket(AbsolutePath::new(path)?))
    }

    /// Returns the Unix path, if this is a Unix-socket endpoint.
    pub fn unix_path(&self) -> Option<&Path> {
        match self {
            Self::UnixSocket(path) => Some(path.as_path()),
        }
    }

    /// Validates endpoint-specific invariants again at a policy boundary.
    pub fn validate(&self) -> Result<(), PolicyError> {
        match self {
            Self::UnixSocket(path) => {
                if contains_parent_traversal(path.as_path()) {
                    return Err(PolicyError::InvalidLocalIpcEndpoint {
                        endpoint: path.as_path().display().to_string(),
                        reason: "parent traversal is not allowed",
                    });
                }
                Ok(())
            }
        }
    }
}
