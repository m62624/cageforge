// SPDX-License-Identifier: Apache-2.0

//! Typed Linux backend construction settings.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::LinuxBackendConfigError;
use cageforge_network_proxy::GatewayConfig;

/// Configuration for one Linux enforcement instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxBackendConfig {
    pub(crate) helpers: Option<crate::NativeHelpers>,
    pub(crate) automatic: bool,
    bubblewrap: BubblewrapSource,
    resource_directory: ResourceDirectorySource,
    hardening_helper: HardeningHelperSource,
    proc_mount: ProcMountPolicy,
    default_timeout: Duration,
    network_gateway: GatewayConfig,
}

/// How the backend obtains Bubblewrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BubblewrapSource {
    /// Discover `bwrap` on the construction process's `PATH`.
    System,
    /// Use the validated `bwrap` in the configured Cageforge resource directory.
    Bundled,
    /// Prefer a compatible system executable and fall back to the bundled resource.
    SystemThenBundled,
    /// Use this explicitly selected executable after validation and probing.
    Explicit(PathBuf),
}

/// How the backend locates its packaged resource directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceDirectorySource {
    /// Use `cageforge-resources` next to the current application executable.
    Sibling,
    /// Use this explicitly selected resource directory.
    Explicit(PathBuf),
}

/// How the backend obtains the in-sandbox hardening helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardeningHelperSource {
    /// Use `cageforge-linux-helper` next to the current executable.
    Sibling,
    /// Use `cageforge-linux-helper` from the resource directory.
    Resource,
    /// Prefer the helper next to the executable and then the resource directory.
    SiblingThenResource,
    /// Use this explicitly selected helper executable.
    Explicit(PathBuf),
}

/// Whether Bubblewrap must create a fresh `/proc` mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcMountPolicy {
    /// Require a fresh process namespace and `/proc` mount.
    Required,
    /// Replace `/proc` with an empty read-only mount instead of exposing host procfs.
    Disabled,
}

impl LinuxBackendConfig {
    /// Bind the verified native files before creating a backend.
    pub fn with_helpers(mut self, set: &crate::NativeHelpers) -> Result<Self, crate::HelperError> {
        crate::helpers().validate(set)?;
        self.hardening_helper =
            HardeningHelperSource::Explicit(set.directory().join("cageforge-linux-helper"));
        if set.files().iter().any(|f| f.name() == "bwrap") {
            self.resource_directory = ResourceDirectorySource::Explicit(set.directory().to_owned());
        }
        self.automatic = false;
        self.helpers = Some(set.clone());
        Ok(self)
    }

    /// Creates the secure default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses system Bubblewrap discovered from `PATH`.
    pub fn with_system_bubblewrap(mut self) -> Self {
        self.bubblewrap = BubblewrapSource::System;
        self
    }

    /// Uses the bundled Bubblewrap resource without consulting `PATH`.
    pub fn with_bundled_bubblewrap(mut self) -> Self {
        self.bubblewrap = BubblewrapSource::Bundled;
        self
    }

    /// Prefers a compatible system Bubblewrap and falls back to the bundled resource.
    pub fn with_system_then_bundled_bubblewrap(mut self) -> Self {
        self.bubblewrap = BubblewrapSource::SystemThenBundled;
        self
    }

    /// Uses the hardening helper next to the current executable.
    pub fn with_sibling_hardening_helper(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.hardening_helper = HardeningHelperSource::Sibling;
        self
    }

    /// Uses the hardening helper from the resource directory.
    pub fn with_resource_hardening_helper(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.hardening_helper = HardeningHelperSource::Resource;
        self
    }

    /// Prefers the sibling hardening helper and then the resource directory.
    pub fn with_sibling_then_resource_hardening_helper(mut self) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.hardening_helper = HardeningHelperSource::SiblingThenResource;
        self
    }

    /// Uses a specific resource directory for bundled executables.
    pub fn with_resource_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.resource_directory = ResourceDirectorySource::Explicit(path.into());
        self
    }

    /// Uses an explicitly selected Bubblewrap executable.
    pub fn with_bubblewrap_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.bubblewrap = BubblewrapSource::Explicit(path.into());
        self
    }

    /// Uses an explicitly selected in-sandbox hardening helper.
    pub fn with_hardening_helper_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.automatic = false;
        self.helpers = None;
        self.hardening_helper = HardeningHelperSource::Explicit(path.into());
        self
    }

    /// Sets the proc-mount policy.
    pub fn with_proc_mount(mut self, policy: ProcMountPolicy) -> Self {
        self.proc_mount = policy;
        self
    }

    /// Sets the timeout used by `TimeoutPolicy::BackendDefault`.
    pub fn with_default_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, LinuxBackendConfigError> {
        if timeout.is_zero() {
            return Err(LinuxBackendConfigError::ZeroDefaultTimeout);
        }
        self.default_timeout = timeout;
        Ok(self)
    }

    /// Sets the resource and timeout limits used by restricted-network gateways.
    pub fn with_network_gateway(mut self, config: GatewayConfig) -> Self {
        self.network_gateway = config;
        self
    }

    /// Returns the Bubblewrap source.
    pub(crate) fn bubblewrap(&self) -> &BubblewrapSource {
        &self.bubblewrap
    }

    pub(crate) fn hardening_helper(&self) -> &HardeningHelperSource {
        &self.hardening_helper
    }

    /// Returns the proc-mount policy.
    pub(crate) const fn proc_mount(&self) -> ProcMountPolicy {
        self.proc_mount
    }

    /// Returns the non-zero timeout used for backend-default command limits.
    pub const fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// Returns an explicit Bubblewrap path, if configured.
    pub fn bubblewrap_path(&self) -> Option<&Path> {
        match &self.bubblewrap {
            BubblewrapSource::System
            | BubblewrapSource::Bundled
            | BubblewrapSource::SystemThenBundled => None,
            BubblewrapSource::Explicit(path) => Some(path),
        }
    }

    /// Returns how Bubblewrap is selected.
    pub const fn bubblewrap_source(&self) -> &BubblewrapSource {
        &self.bubblewrap
    }

    /// Returns how the bundled resource directory is located.
    pub const fn resource_directory_source(&self) -> &ResourceDirectorySource {
        &self.resource_directory
    }

    /// Returns an explicit hardening-helper path, if configured.
    pub fn hardening_helper_path(&self) -> Option<&Path> {
        match &self.hardening_helper {
            HardeningHelperSource::Sibling
            | HardeningHelperSource::Resource
            | HardeningHelperSource::SiblingThenResource => None,
            HardeningHelperSource::Explicit(path) => Some(path),
        }
    }

    /// Returns how the hardening helper is selected.
    pub const fn hardening_helper_source(&self) -> &HardeningHelperSource {
        &self.hardening_helper
    }

    /// Returns the configured `/proc` isolation strategy.
    pub const fn proc_mount_policy(&self) -> ProcMountPolicy {
        self.proc_mount
    }

    /// Returns the restricted-network gateway settings.
    pub fn network_gateway_config(&self) -> &GatewayConfig {
        &self.network_gateway
    }
}

impl Default for LinuxBackendConfig {
    fn default() -> Self {
        Self {
            helpers: None,
            automatic: true,
            bubblewrap: BubblewrapSource::SystemThenBundled,
            resource_directory: ResourceDirectorySource::Sibling,
            hardening_helper: HardeningHelperSource::SiblingThenResource,
            proc_mount: ProcMountPolicy::Required,
            default_timeout: Duration::from_secs(300),
            network_gateway: GatewayConfig::new(),
        }
    }
}

/// System runtime paths used alongside the caller's primary `minimal` root (normally `/usr`).
/// Linux installations without a `/lib64` entry use only `/bin` and `/lib`.
pub fn linux_minimal_runtime_aliases() -> impl Iterator<Item = &'static Path> {
    minimal_runtime_aliases(Path::new("/lib64"))
}

fn minimal_runtime_aliases(lib64: &Path) -> impl Iterator<Item = &Path> {
    // Keep dangling links and lookup errors for the backend's normal path validation.
    let absent = matches!(lib64.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    [Path::new("/bin"), Path::new("/lib")]
        .into_iter()
        .chain((!absent).then_some(lib64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lib64_alias_is_included_only_if_its_directory_entry_exists() {
        let root = tempfile::tempdir().unwrap();
        let alias = root.path().join("lib64");
        let required = [Path::new("/bin"), Path::new("/lib")];
        assert_eq!(
            minimal_runtime_aliases(&alias).collect::<Vec<_>>(),
            required
        );
        std::os::unix::fs::symlink("usr/lib64", &alias).unwrap();
        assert_eq!(
            minimal_runtime_aliases(&alias).collect::<Vec<_>>(),
            [required[0], required[1], alias.as_path()]
        );
    }
}
