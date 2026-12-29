// SPDX-License-Identifier: Apache-2.0

//! The combined [`crate::SandboxPolicy`] value built from filesystem and
//! network boundaries.
//!
//! This module provides convenient presets and validation; detailed decisions
//! remain in [`crate::FilesystemPolicy`] and [`crate::NetworkPolicy`].

use crate::Access;
use crate::FilesystemPolicy;
use crate::FilesystemRule;
use crate::NetworkPolicy;
use crate::PathSelector;
use crate::PolicyError;

/// The complete platform-independent sandbox request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    filesystem: FilesystemPolicy,
    network: NetworkPolicy,
}

impl SandboxPolicy {
    /// Creates a policy from explicit filesystem and network boundaries.
    pub const fn new(filesystem: FilesystemPolicy, network: NetworkPolicy) -> Self {
        Self {
            filesystem,
            network,
        }
    }

    /// Allows reading all workspace roots, runtime paths and temporary
    /// directories supplied by the context. Disables outbound networking.
    ///
    /// This also allows reading every [system root](crate::PathResolutionContext::with_root)
    /// the caller supplies, which can include the entire filesystem.
    pub fn read_only() -> Self {
        Self::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::root(), Access::Read),
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
                FilesystemRule::new(PathSelector::tmpdir(), Access::Read),
                FilesystemRule::new(PathSelector::slash_tmp(), Access::Read),
            ]),
            NetworkPolicy::disabled(),
        )
    }

    /// Allows reading and writing every workspace root and temporary directory
    /// supplied by the context. Disables outbound networking.
    ///
    /// Like [`Self::read_only`], this also allows reading runtime paths and
    /// every system root the caller supplies.
    pub fn workspace() -> Self {
        Self::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::root(), Access::Read),
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
                FilesystemRule::new(PathSelector::tmpdir(), Access::ReadWrite),
                FilesystemRule::new(PathSelector::slash_tmp(), Access::ReadWrite),
            ]),
            NetworkPolicy::disabled(),
        )
    }

    /// Creates a fully unrestricted policy.
    pub const fn full_access() -> Self {
        Self::new(
            FilesystemPolicy::unrestricted(),
            NetworkPolicy::unrestricted(),
        )
    }

    /// Selects the Windows named-pipe contract independently of TCP networking.
    pub fn with_windows_named_pipe_mode(
        mut self,
        mode: crate::WindowsNamedPipeMode,
    ) -> Result<Self, PolicyError> {
        self.network = self.network.with_windows_named_pipe_mode(mode)?;
        Ok(self)
    }

    /// Returns the filesystem boundary.
    pub const fn filesystem(&self) -> &FilesystemPolicy {
        &self.filesystem
    }

    /// Returns the network boundary.
    pub const fn network(&self) -> &NetworkPolicy {
        &self.network
    }

    /// Validates both policy boundaries before backend selection.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.filesystem.validate()?;
        self.network.validate()?;
        Ok(())
    }

    /// Returns a backend-ready policy with duplicate filesystem and network
    /// targets collapsed conservatively.
    ///
    /// A backend should consume this value, or an effective sandbox created by
    /// the composition crate, instead of compiling raw filesystem entries with
    /// its own ordering rules.
    pub fn normalized(&self) -> Result<Self, PolicyError> {
        Ok(Self::new(
            self.filesystem.normalized()?,
            self.network.normalized()?,
        ))
    }
}
