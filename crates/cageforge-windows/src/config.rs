// SPDX-License-Identifier: Apache-2.0

//! Windows backend and provisioning configuration.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::WindowsBackendConfigError;
use cageforge_network_proxy::GatewayConfig;

/// Immutable settings for one Windows backend instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsBackendConfig {
    backend: cageforge_policy::WindowsBackendMode,
    setup: WindowsSetupConfig,
    default_timeout: Duration,
    network_gateway: GatewayConfig,
}

/// Settings used to locate and provision the elevated Windows boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSetupConfig {
    pub(crate) digests: Option<[[u8; 32]; 2]>,
    pub(crate) helpers: Option<crate::NativeHelpers>,
    pub(crate) automatic: bool,
    state_directory: WindowsStateDirectorySource,
    setup_helper: SetupHelperSource,
    command_runner: CommandRunnerSource,
}

/// How Cageforge locates its protected Windows setup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsStateDirectorySource {
    /// Use the system ProgramData directory and a Cageforge-owned child.
    ProgramData,
    /// Use an application-selected absolute directory.
    Explicit(PathBuf),
}

/// How Cageforge locates the administrator setup helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupHelperSource {
    /// Use a release-packaged helper next to the application or in
    /// `cageforge-resources`.
    Bundled,
    /// Use `cageforge-windows-setup.exe` next to the current executable.
    Sibling,
    /// Use this explicitly selected helper executable.
    Explicit(PathBuf),
}

/// How Cageforge locates the authenticated sandbox command runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandRunnerSource {
    /// Use a release-packaged command runner next to the application or in
    /// `cageforge-resources`.
    Bundled,
    /// Use `cageforge-windows-command-runner.exe` next to the current executable.
    Sibling,
    /// Use this explicitly selected command-runner executable.
    Explicit(PathBuf),
}

impl WindowsBackendConfig {
    /// Require the installed setup to match this verified pair.
    pub fn with_helpers(mut self, set: &crate::NativeHelpers) -> Result<Self, crate::HelperError> {
        self.setup = self.setup.with_helpers(set)?;
        Ok(self)
    }

    /// Creates the secure default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Choose an engine before validating the command policy.
    /// Only the launched process can use the MXC proxy. Use ACL for child clients.
    /// **Warning:** ACL can start large projects more slowly than MXC.
    /// See [Windows backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) and [ACL warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).
    pub fn with_backend(mut self, mode: cageforge_policy::WindowsBackendMode) -> Self {
        self.backend = mode;
        self
    }

    /// Return the configured engine preference.
    pub const fn backend(&self) -> cageforge_policy::WindowsBackendMode {
        self.backend
    }

    /// Replaces the setup and state-location configuration.
    pub fn with_setup(mut self, setup: WindowsSetupConfig) -> Self {
        self.setup = setup;
        self
    }

    /// Sets the timeout used by backend-default timeout requests.
    pub fn with_default_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, WindowsBackendConfigError> {
        if timeout.is_zero() {
            return Err(WindowsBackendConfigError::ZeroDefaultTimeout);
        }
        self.default_timeout = timeout;
        Ok(self)
    }

    /// Sets resource limits used by restricted-network gateways.
    pub fn with_network_gateway(mut self, config: GatewayConfig) -> Self {
        self.network_gateway = config;
        self
    }

    /// Returns the setup configuration.
    pub const fn setup(&self) -> &WindowsSetupConfig {
        &self.setup
    }

    /// Returns the non-zero backend-default timeout.
    pub const fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// Returns the resource limits used by restricted-network gateways.
    pub const fn network_gateway_config(&self) -> &GatewayConfig {
        &self.network_gateway
    }
}

impl Default for WindowsBackendConfig {
    fn default() -> Self {
        Self {
            backend: cageforge_policy::WindowsBackendMode::Auto,
            setup: WindowsSetupConfig::default(),
            default_timeout: Duration::from_secs(300),
            network_gateway: GatewayConfig::new(),
        }
    }
}

impl WindowsSetupConfig {
    /// Pin both SHA-256 values from the host's trusted build or package.
    /// Never calculate these pins from the installation being verified.
    pub fn with_helper_digests(mut self, setup: [u8; 32], runner: [u8; 32]) -> Self {
        self.automatic = false;
        self.digests = Some([setup, runner]);
        self
    }

    /// Select and pin a verified source pair for this configuration.
    ///
    /// This does not provision protected copies. Install the selected pair
    /// explicitly and use the same trust configuration for later checks.
    /// A different source directory does not create a second setup root.
    pub fn with_helpers(mut self, set: &crate::NativeHelpers) -> Result<Self, crate::HelperError> {
        crate::helpers().validate(set)?;
        self.digests = None;
        self.setup_helper =
            SetupHelperSource::Explicit(set.directory().join("cageforge-windows-setup.exe"));
        self.command_runner = CommandRunnerSource::Explicit(
            set.directory().join("cageforge-windows-command-runner.exe"),
        );
        self.automatic = false;
        self.helpers = Some(set.clone());
        Ok(self)
    }

    /// Creates the secure default setup configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses an explicit protected state directory.
    pub fn with_state_directory(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, WindowsBackendConfigError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(WindowsBackendConfigError::RelativeStateDirectory { path });
        }
        self.state_directory = WindowsStateDirectorySource::Explicit(path);
        Ok(self)
    }

    /// Uses the setup helper next to the current executable.
    pub fn with_sibling_setup_helper(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.setup_helper = SetupHelperSource::Sibling;
        self
    }

    /// Uses a release-packaged helper resolved by the `bundled-helpers`
    /// resource layout.
    pub fn with_bundled_setup_helper(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.setup_helper = SetupHelperSource::Bundled;
        self
    }

    /// Uses an explicitly selected setup helper.
    pub fn with_setup_helper_path(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, WindowsBackendConfigError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(WindowsBackendConfigError::RelativeSetupHelper { path });
        }
        self.automatic = false;
        self.helpers = None;
        self.setup_helper = SetupHelperSource::Explicit(path);
        Ok(self)
    }

    /// Returns how the protected setup directory is selected.
    pub const fn state_directory_source(&self) -> &WindowsStateDirectorySource {
        &self.state_directory
    }

    /// Returns an explicit state directory, if configured.
    pub fn state_directory(&self) -> Option<&Path> {
        match &self.state_directory {
            WindowsStateDirectorySource::ProgramData => None,
            WindowsStateDirectorySource::Explicit(path) => Some(path),
        }
    }

    /// Returns how the setup helper is selected.
    pub const fn setup_helper_source(&self) -> &SetupHelperSource {
        &self.setup_helper
    }

    /// Returns an explicit setup-helper path, if configured.
    pub fn setup_helper_path(&self) -> Option<&Path> {
        match &self.setup_helper {
            SetupHelperSource::Bundled | SetupHelperSource::Sibling => None,
            SetupHelperSource::Explicit(path) => Some(path),
        }
    }

    /// Uses the command runner next to the current executable.
    pub fn with_sibling_command_runner(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.command_runner = CommandRunnerSource::Sibling;
        self
    }

    /// Uses a release-packaged command runner resolved by the
    /// `bundled-helpers` resource layout.
    pub fn with_bundled_command_runner(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.command_runner = CommandRunnerSource::Bundled;
        self
    }

    /// Uses an explicitly selected command runner.
    pub fn with_command_runner_path(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, WindowsBackendConfigError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(WindowsBackendConfigError::RelativeCommandRunner { path });
        }
        self.automatic = false;
        self.helpers = None;
        self.command_runner = CommandRunnerSource::Explicit(path);
        Ok(self)
    }

    /// Returns how the command runner is selected.
    pub const fn command_runner_source(&self) -> &CommandRunnerSource {
        &self.command_runner
    }

    /// Returns an explicit command-runner path, if configured.
    pub fn command_runner_path(&self) -> Option<&Path> {
        match &self.command_runner {
            CommandRunnerSource::Bundled | CommandRunnerSource::Sibling => None,
            CommandRunnerSource::Explicit(path) => Some(path),
        }
    }
}

impl Default for WindowsSetupConfig {
    fn default() -> Self {
        Self {
            helpers: None,
            automatic: true,
            digests: None,
            state_directory: WindowsStateDirectorySource::ProgramData,
            setup_helper: default_setup_helper_source(),
            command_runner: default_command_runner_source(),
        }
    }
}

fn default_setup_helper_source() -> SetupHelperSource {
    #[cfg(feature = "bundled-helpers")]
    {
        SetupHelperSource::Bundled
    }
    #[cfg(not(feature = "bundled-helpers"))]
    {
        SetupHelperSource::Sibling
    }
}

fn default_command_runner_source() -> CommandRunnerSource {
    #[cfg(feature = "bundled-helpers")]
    {
        CommandRunnerSource::Bundled
    }
    #[cfg(not(feature = "bundled-helpers"))]
    {
        CommandRunnerSource::Sibling
    }
}

#[cfg(test)]
mod tests {
    use super::{CommandRunnerSource, SetupHelperSource, WindowsSetupConfig};

    #[test]
    fn default_helper_sources_follow_the_bundled_feature() {
        let config = WindowsSetupConfig::new();

        #[cfg(feature = "bundled-helpers")]
        {
            assert_eq!(config.setup_helper_source(), &SetupHelperSource::Bundled);
            assert_eq!(
                config.command_runner_source(),
                &CommandRunnerSource::Bundled
            );
        }
        #[cfg(not(feature = "bundled-helpers"))]
        {
            assert_eq!(config.setup_helper_source(), &SetupHelperSource::Sibling);
            assert_eq!(
                config.command_runner_source(),
                &CommandRunnerSource::Sibling
            );
        }
    }
}
