// SPDX-License-Identifier: Apache-2.0

//! Typed macOS backend construction settings.

use std::path::PathBuf;
use std::time::Duration;

use crate::error::MacosBackendConfigError;
use cageforge_network_proxy::GatewayConfig;

/// The fixed native executable used to enter a macOS Seatbelt boundary.
pub(crate) const DEFAULT_SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";

/// Configuration for one reusable macOS enforcement backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosBackendConfig {
    pub(crate) helpers: Option<crate::NativeHelpers>,
    pub(crate) automatic: bool,
    helper_executable: Option<PathBuf>,
    seatbelt_executable: PathBuf,
    default_timeout: Duration,
    network_gateway: GatewayConfig,
}

impl MacosBackendConfig {
    /// Bind the verified native files before creating a backend.
    ///
    /// Each launch checks the selected manifest again and stages a private
    /// executable for launchd. The source directory can be read-only.
    pub fn with_helpers(mut self, set: &crate::NativeHelpers) -> Result<Self, crate::HelperError> {
        crate::helpers().validate(set)?;
        self.helper_executable = None;
        self.automatic = false;
        self.helpers = Some(set.clone());
        Ok(self)
    }

    /// Selects a standalone helper or an application embedding the helper entry point.
    pub fn with_helper_executable(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, MacosBackendConfigError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(MacosBackendConfigError::HelperNotAbsolute { path });
        }
        self.automatic = false;
        self.helpers = None;
        self.helper_executable = Some(path);
        Ok(self)
    }

    pub(crate) fn helper_executable(&self) -> std::io::Result<PathBuf> {
        if let Some(path) = &self.helper_executable {
            return Ok(path.clone());
        }
        let executable = std::env::current_exe()?;
        let parent = executable.parent().ok_or(std::io::ErrorKind::NotFound)?;
        let adjacent = parent.join(crate::process::launchd::HELPER_NAME);
        if adjacent.is_file() {
            return Ok(adjacent);
        }
        // Cargo integration-test executables reside in target/<profile>/deps;
        // Cargo builds their companion binary in target/<profile>.
        if parent.file_name().is_some_and(|name| name == "deps")
            && let Some(profile) = parent.parent()
        {
            return Ok(profile.join(crate::process::launchd::HELPER_NAME));
        }
        Ok(adjacent)
    }

    /// Creates the secure default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses an explicitly selected absolute Seatbelt executable.
    pub fn with_seatbelt_executable(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, MacosBackendConfigError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(MacosBackendConfigError::SeatbeltExecutableNotAbsolute { path });
        }
        self.seatbelt_executable = path;
        Ok(self)
    }

    /// Sets the timeout used by `TimeoutPolicy::BackendDefault`.
    pub fn with_default_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, MacosBackendConfigError> {
        if timeout.is_zero() {
            return Err(MacosBackendConfigError::ZeroDefaultTimeout);
        }
        self.default_timeout = timeout;
        Ok(self)
    }

    /// Replaces the bounds used by restricted-network gateway instances.
    pub fn with_network_gateway(mut self, config: GatewayConfig) -> Self {
        self.network_gateway = config;
        self
    }

    pub(crate) fn seatbelt_executable(&self) -> &std::path::Path {
        &self.seatbelt_executable
    }

    pub(crate) const fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// Return the resource limits used for restricted networking.
    pub const fn network_gateway_config(&self) -> &GatewayConfig {
        &self.network_gateway
    }
}

impl Default for MacosBackendConfig {
    fn default() -> Self {
        Self {
            helpers: None,
            automatic: true,
            helper_executable: None,
            seatbelt_executable: PathBuf::from(DEFAULT_SEATBELT_EXECUTABLE),
            default_timeout: Duration::from_secs(300),
            network_gateway: GatewayConfig::new(),
        }
    }
}
