// SPDX-License-Identifier: Apache-2.0

//! The combined [`crate::SandboxPolicy`] value built from filesystem and
//! network boundaries.
//!
//! This module provides convenient presets and validation; detailed decisions
//! remain in [`crate::FilesystemPolicy`] and [`crate::NetworkPolicy`].

use crate::{
    Access, DomainMode, FilesystemPolicy, FilesystemRule, LocalNetworkAccess, NetworkMode,
    NetworkPolicy, PathSelector, PolicyError,
};

/// The complete platform-independent sandbox request.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    filesystem: FilesystemPolicy,
    network: NetworkPolicy,
    linux_gui: LinuxGuiMode,
}

/// Private display protocols selected by the owner for a Linux command.
/// The [Linux display boundary](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#private-display-boundary)
/// applies independently to each command and its descendants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LinuxGuiMode {
    /// Preserve the ordinary launch without a private display.
    #[default]
    Disabled,
    /// Offer all available private protocols to the client.
    Auto,
    /// Require only the private X11 server.
    X11,
    /// Require only the private Wayland compositor.
    Wayland,
}

impl LinuxGuiMode {
    /// Returns the stable spelling used by portable configuration.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Auto => "auto",
            Self::X11 => "x11",
            Self::Wayland => "wayland",
        }
    }
}

impl SandboxPolicy {
    /// Creates a policy from explicit filesystem and network boundaries.
    pub const fn new(filesystem: FilesystemPolicy, network: NetworkPolicy) -> Self {
        Self {
            filesystem,
            network,
            linux_gui: LinuxGuiMode::Disabled,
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

    /// Selects a private display for each Linux command. Keep the command
    /// offline or use proxy-routed networking. External local IPC is unavailable.
    #[must_use]
    pub const fn with_linux_gui(mut self, mode: LinuxGuiMode) -> Self {
        self.linux_gui = mode;
        self
    }

    /// Returns the owner's display choice. It never contains a socket name or cookie.
    pub const fn linux_gui(&self) -> LinuxGuiMode {
        self.linux_gui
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
        if self.linux_gui != LinuxGuiMode::Disabled {
            // The request itself must require destination checks when online.
            // A ceiling may tighten it further, but cannot enable direct access.
            let network = &self.network;
            let compatible = match network.mode() {
                NetworkMode::Disabled => true,
                NetworkMode::Enabled => {
                    network.domain_mode() != DomainMode::Enabled
                        || !network.domains().is_empty()
                        || network.local_network_access() == LocalNetworkAccess::Deny
                }
                NetworkMode::External => false,
            };
            if !compatible {
                return Err(PolicyError::LinuxGuiNetworkConflict);
            }
            if network.unix_socket_mode() != crate::UnixSocketMode::Disabled
                || !network.unix_sockets().is_empty()
                || !network.local_ipc().is_empty()
                || network.windows_named_pipe_mode() != crate::WindowsNamedPipeMode::Strict
            {
                return Err(PolicyError::LinuxGuiIpcConflict);
            }
        }
        Ok(())
    }

    /// Returns a backend-ready policy with duplicate filesystem and network
    /// targets collapsed conservatively.
    ///
    /// A backend should consume this value, or an effective sandbox created by
    /// the composition crate, instead of compiling raw filesystem entries with
    /// its own ordering rules.
    pub fn normalized(&self) -> Result<Self, PolicyError> {
        self.validate()?;
        Ok(
            Self::new(self.filesystem.normalized()?, self.network.normalized()?)
                .with_linux_gui(self.linux_gui),
        )
    }
}

// Stored preflight approvals include the debug form of the policy. Preserve
// the historical representation of an ordinary, non-graphical command.
impl std::fmt::Debug for SandboxPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut policy = f.debug_struct("SandboxPolicy");
        policy
            .field("filesystem", &self.filesystem)
            .field("network", &self.network);
        if self.linux_gui != LinuxGuiMode::Disabled {
            policy.field("linux_gui", &self.linux_gui);
        }
        policy.finish()
    }
}
