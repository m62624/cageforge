// SPDX-License-Identifier: Apache-2.0

//! Independent owner documents and mandatory limits from the profile graph.
//! Keep unbound filesystem declarations until the caller supplies a path base.

use std::path::Path;

use cageforge_command::EnvironmentSpec;
use cageforge_permissions::PlatformId;
use cageforge_policy::{FilesystemTarget, NetworkPolicy, PathSelector, Temp};
use cageforge_policy_compose::PolicyCeiling;

use super::validation::{
    path_dialect, validate_environment, validate_network_limits, validate_policy_duplicates,
};
use super::{Config, ResolvedProfile};
use crate::build;
use crate::error::{ConfigError, ConfigErrorContext, invalid_value};
use crate::model::{
    CeilingEnvironment, CeilingFilesystem, CeilingIpc, CeilingNetwork, CeilingSection, RawCeiling,
    RawDomainMode, RawEnvironment, RawEnvironmentBase, RawFilesystem, RawFilesystemMode,
    RawLocalIpc, RawLocalNetworkAccess, RawNetwork, RawNetworkMode, RawUnixSocketMode,
    RawWindowsNamedPipeMode,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnerLimits {
    name: String,
    sections: Vec<Limits>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Limits {
    source: String,
    filesystem: Option<RawFilesystem>,
    network: Option<NetworkPolicy>,
    network_declared: bool,
    ipc_declared: bool,
    environment: Option<EnvironmentSpec>,
}

/// Select a reusable owner policy from a trusted document. Import this trait
/// alongside [PolicyCeiling] to use the associated loaders.
pub trait LoadPolicyCeiling: Sized {
    /// Uses the file's parent directory captured at load time.
    fn from_file(path: impl AsRef<Path>, name: &str) -> Result<Self, ConfigError>;

    /// Loads an owner policy relative to a trusted absolute host directory.
    fn from_toml(source: &str, name: &str, base: &Path) -> Result<Self, ConfigError>;
}

impl LoadPolicyCeiling for PolicyCeiling {
    fn from_file(path: impl AsRef<Path>, name: &str) -> Result<Self, ConfigError> {
        Config::from_file(path)?.resolve_ceiling(name, None)
    }

    fn from_toml(source: &str, name: &str, base: &Path) -> Result<Self, ConfigError> {
        Config::from_toml(source)?.resolve_ceiling(name, Some(base))
    }
}

impl Config {
    /// Absolute parent of the selected file. In-memory sources have no implicit base.
    pub fn base_directory(&self) -> Option<&Path> {
        self.source.path.as_deref().and_then(Path::parent)
    }

    /// Lists all owner definitions, including those selected by no profile.
    pub fn ceiling_names(&self) -> impl Iterator<Item = &str> {
        self.raw.ceilings.keys().map(String::as_str)
    }

    /// Select one independent owner policy for the current platform.
    /// An explicit base replaces the file's directory for this source only.
    pub fn resolve_ceiling(
        &self,
        name: &str,
        base: Option<&Path>,
    ) -> Result<PolicyCeiling, ConfigError> {
        let platform = PlatformId::current()
            .map_err(|_| invalid_value(name, "platform", "unsupported platform"))?;
        self.owner_limits(name, Some(platform))
            .and_then(|owner| owner.bind(base.or_else(|| self.base_directory())))
            .map_err(|error| self.decorate(error, Some(platform)))
    }

    pub(super) fn owner_limits(
        &self,
        name: &str,
        platform: Option<PlatformId>,
    ) -> Result<OwnerLimits, ConfigError> {
        let raw =
            self.raw.ceilings.get(name).ok_or_else(|| {
                invalid_value(name, "ceiling", "unknown ceiling in this document")
            })?;
        let mut sections = Vec::new();
        let mut common = raw.common();
        let overlay = platform.and_then(|platform| raw.platforms.get(&platform));
        // An explicit platform socket mode can fill in an omitted mode on
        // the common IP policy. An explicit common mode remains mandatory.
        if let Some(network) = &mut common.network
            && network.unix_socket_mode.is_none()
            && network.unix_sockets.is_none()
            && common
                .local_ipc
                .as_ref()
                .is_none_or(|ipc| ipc.unix_sockets.is_none())
            && overlay.is_some_and(CeilingSection::has_socket_limit)
        {
            network.unix_socket_mode = Some(RawUnixSocketMode::Enabled);
        }
        if !common.is_empty() {
            sections.push(common.resolve(name, None)?);
        }
        if let Some(selected) = overlay {
            sections.push(selected.resolve(name, platform)?);
        }
        if sections.is_empty() {
            return Err(invalid_value(
                &format!("ceilings.{name}"),
                "platforms",
                "no owner limits for this platform",
            ));
        }
        Ok(OwnerLimits {
            name: name.to_owned(),
            sections,
        })
    }
}

impl ResolvedProfile {
    /// All distinct mandatory definitions in inheritance order.
    pub fn ceiling_names(&self) -> impl Iterator<Item = &str> {
        self.ceilings.iter().map(|owner| owner.name.as_str())
    }

    /// Does this profile or any selected owner need a base to interpret a relative path?
    pub fn requires_base(&self) -> bool {
        self.working_directory().is_some_and(Path::is_relative)
            || self.policy().filesystem().entries().iter().any(|rule| {
                (match rule.target() {
                    FilesystemTarget::Scope(selector) => selector.is_workspace_scope(),
                    FilesystemTarget::Glob(pattern) => !pattern.is_absolute(),
                }) || rule
                    .read_only_subpaths()
                    .iter()
                    .any(PathSelector::is_workspace_scope)
            })
            || self
                .ceilings
                .iter()
                .any(|owner| owner.sections.iter().any(Limits::requires_base))
    }

    /// Bind every inherited owner to this document's base before applying
    /// any independently supplied host limits.
    pub fn ceiling(&self, base: &Path) -> Result<Option<PolicyCeiling>, ConfigError> {
        let sources = self
            .ceilings
            .iter()
            .map(|owner| owner.bind(Some(base)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                error.with_context(ConfigErrorContext {
                    config_path: self.source_context.config_path.clone(),
                    platform: self.source_context.platform,
                    location: self.source_context.field_location("ceiling"),
                })
            })?;
        Ok(PolicyCeiling::intersection(sources))
    }
}

impl OwnerLimits {
    fn bind(&self, base: Option<&Path>) -> Result<PolicyCeiling, ConfigError> {
        if let Some(base) = base {
            PathSelector::absolute(base).map_err(|_| {
                invalid_value(
                    &format!("ceilings.{}", self.name),
                    "filesystem.paths",
                    "use a checked absolute owner directory",
                )
            })?;
        }
        let layers = self
            .sections
            .iter()
            .map(|section| section.bind(base))
            .collect::<Result<Vec<_>, _>>()?;
        PolicyCeiling::intersection(layers)
            .ok_or_else(|| invalid_value(&self.name, "ceiling", "no applicable owner limits"))
    }
}

impl Limits {
    fn requires_base(&self) -> bool {
        self.filesystem.as_ref().is_some_and(|fs| {
            fs.paths.iter().any(|rule| {
                rule.path
                    .iter()
                    .chain(&rule.read_only_subpaths)
                    .any(|path| path.is_relative())
                    || rule
                        .glob
                        .as_ref()
                        .is_some_and(|p| Path::new(p).is_relative())
            })
        })
    }

    fn bind(&self, base: Option<&Path>) -> Result<PolicyCeiling, ConfigError> {
        if base.is_none() && self.requires_base() {
            return Err(invalid_value(
                &self.source,
                "filesystem.paths",
                "relative owner paths require a host base",
            ));
        }
        let fs = self.filesystem.as_ref();
        let policy = fs
            .map(|raw| build::build_ceiling_filesystem(raw, &self.source, base))
            .transpose()?;
        if let Some(policy) = &policy
            && policy.entries().iter().any(|rule| {
                rule.access().can_read()
                    && matches!(rule.target(), FilesystemTarget::Scope(selector)
                if selector.path().is_some_and(|path| path.parent().is_none()))
            })
        {
            return Err(invalid_value(
                &self.source,
                "filesystem.paths",
                "cannot grant the filesystem root",
            ));
        }
        let system = fs.and_then(|raw| raw.system.as_ref()).map(Into::into);
        let temp = fs.map(|raw| raw.temp.map(Temp::from).unwrap_or_default());
        PolicyCeiling::from_limits(
            policy,
            self.network.clone(),
            self.environment.clone(),
            system,
            temp,
        )
        .and_then(|limit| {
            limit.with_source(
                self.source
                    .strip_prefix("ceilings.")
                    .unwrap_or(&self.source),
                base,
                self.network_declared,
                self.ipc_declared,
            )
        })
        .map_err(|error| invalid_value(&self.source, "filesystem", error.to_string()))
    }
}

impl RawCeiling {
    fn common(&self) -> CeilingSection {
        CeilingSection {
            filesystem: self.filesystem.clone(),
            network: self.network.clone(),
            network_limits: self.network_limits,
            local_ipc: self.local_ipc.clone(),
            environment: self.environment.clone(),
        }
    }

    pub(super) fn validate(&self, name: &str) -> Result<(), ConfigError> {
        let common = self.common();
        if common.is_empty() && self.platforms.is_empty() {
            return Err(invalid_value(
                &format!("ceilings.{name}"),
                "",
                "empty ceiling",
            ));
        }
        if !common.is_empty() {
            common.validate(name, None)?;
        }
        for (platform, section) in &self.platforms {
            section.validate(name, Some(*platform))?;
        }
        Ok(())
    }
}

impl CeilingSection {
    fn has_socket_limit(&self) -> bool {
        self.network.as_ref().is_some_and(|network| {
            network.unix_socket_mode.is_some() || network.unix_sockets.is_some()
        }) || self
            .local_ipc
            .as_ref()
            .is_some_and(|ipc| ipc.unix_sockets.is_some())
    }

    fn is_empty(&self) -> bool {
        self.filesystem.is_none()
            && self.network.is_none()
            && self.network_limits.is_none()
            && self.local_ipc.is_none()
            && self.environment.is_none()
    }

    fn validate(&self, name: &str, platform: Option<PlatformId>) -> Result<(), ConfigError> {
        let source = source_name(name, platform);
        if self.is_empty() {
            return Err(invalid_value(&source, "", "empty ceiling section"));
        }
        validate_network_limits(&source, self.network_limits)?;
        let fs = self
            .filesystem
            .as_ref()
            .map(|raw| raw.declaration(&source))
            .transpose()?;
        let network = self
            .network
            .as_ref()
            .map(|raw| raw.declaration(&source))
            .transpose()?;
        if let Some(ipc) = &self.local_ipc {
            ipc.declaration(&source)?;
        }
        validate_policy_duplicates(
            &source,
            fs.as_ref(),
            network.as_ref(),
            path_dialect(platform),
        )?;
        if let Some(raw) = &self.environment {
            let environment = raw.declaration(&source)?;
            validate_environment(&source, &environment)?;
        }
        Ok(())
    }

    fn resolve(&self, name: &str, platform: Option<PlatformId>) -> Result<Limits, ConfigError> {
        let source = source_name(name, platform);
        let filesystem = self
            .filesystem
            .as_ref()
            .map(|raw| raw.declaration(&source))
            .transpose()?;
        if let Some(raw) = &filesystem {
            build::build_ceiling_filesystem(raw, &source, None)?;
        }
        let environment = self
            .environment
            .as_ref()
            .map(|raw| build::build_environment(&raw.declaration(&source)?, &source))
            .transpose()?;
        let network = if self.network.is_none()
            && self.local_ipc.is_none()
            && self.network_limits.is_none()
        {
            None
        } else {
            let mut network = self
                .network
                .as_ref()
                .map(|raw| raw.declaration(&source))
                .transpose()?
                .unwrap_or_else(|| RawNetwork {
                    mode: Some(RawNetworkMode::Enabled),
                    local_network_access: Some(RawLocalNetworkAccess::Allow),
                    unix_socket_mode: Some(RawUnixSocketMode::Enabled),
                    ..Default::default()
                });
            let mut ipc = self
                .local_ipc
                .as_ref()
                .map(|raw| raw.declaration(&source))
                .transpose()?
                .unwrap_or_default();
            if self
                .local_ipc
                .as_ref()
                .is_some_and(|ipc| ipc.unix_sockets.is_some())
            {
                if self.network.as_ref().is_some_and(|network| {
                    network.unix_sockets.is_some()
                        || network
                            .unix_socket_mode
                            .is_some_and(|mode| mode != RawUnixSocketMode::Restricted)
                }) {
                    return Err(invalid_value(
                        &source,
                        "local_ipc.unix_sockets",
                        "choose one Unix socket list",
                    ));
                }
                network.unix_socket_mode = Some(RawUnixSocketMode::Restricted);
            }
            if ipc.windows_named_pipe_mode.is_none() {
                ipc.windows_named_pipe_mode = Some(RawWindowsNamedPipeMode::OsPolicy);
            }
            let policy = build::build_network(Some(&network), Some(&ipc), &source)?;
            Some(policy.with_network_limits(self.network_limits.unwrap_or_default().into()))
        };
        Ok(Limits {
            source,
            filesystem,
            network,
            network_declared: self.network_limits.is_some()
                || self
                    .network
                    .as_ref()
                    .is_some_and(CeilingNetwork::has_ip_limit),
            ipc_declared: self.local_ipc.is_some()
                || self.network.as_ref().is_some_and(|network| {
                    network.unix_socket_mode.is_some() || network.unix_sockets.is_some()
                }),
            environment,
        })
    }
}

impl CeilingFilesystem {
    fn declaration(&self, source: &str) -> Result<RawFilesystem, ConfigError> {
        if self.mode.is_none()
            && self.paths.is_none()
            && self.system.is_none()
            && self.temp.is_none()
            && self.security.is_none()
            && self.additional_protected_paths.is_none()
            && self.glob_scan_max_depth.is_none()
        {
            return Err(invalid_value(
                source,
                "filesystem",
                "empty filesystem limit",
            ));
        }
        if matches!(
            self.mode,
            Some(RawFilesystemMode::Unrestricted | RawFilesystemMode::External)
        ) {
            return Err(invalid_value(
                source,
                "filesystem.mode",
                "an owner filesystem list must be restricted",
            ));
        }
        if self
            .security
            .as_ref()
            .is_some_and(|security| security.dangerously_allow_git_write.is_none())
        {
            return Err(invalid_value(
                source,
                "filesystem.security",
                "empty security limit",
            ));
        }
        Ok(RawFilesystem {
            paths: self.paths.clone().unwrap_or_default(),
            system: self.system.clone(),
            temp: self.temp,
            mode: self.mode,
            additional_protected_paths: self.additional_protected_paths.clone().unwrap_or_default(),
            security: self.security.clone(),
            glob_scan_max_depth: self.glob_scan_max_depth,
        })
    }
}

impl CeilingNetwork {
    fn has_ip_limit(&self) -> bool {
        self.mode.is_some()
            || self.domain_mode.is_some()
            || self.domains.is_some()
            || self.local_network_access.is_some()
    }

    fn declaration(&self, source: &str) -> Result<RawNetwork, ConfigError> {
        if self.mode.is_none()
            && self.domain_mode.is_none()
            && self.local_network_access.is_none()
            && self.domains.is_none()
            && self.unix_socket_mode.is_none()
            && self.unix_sockets.is_none()
        {
            return Err(invalid_value(source, "network", "empty network limit"));
        }
        if self.mode == Some(RawNetworkMode::External) {
            return Err(invalid_value(
                source,
                "network.mode",
                "an owner limit cannot delegate network enforcement",
            ));
        }
        if self.mode == Some(RawNetworkMode::Disabled)
            && (self.domains.is_some()
                || self.domain_mode.is_some()
                || self.local_network_access.is_some())
        {
            return Err(invalid_value(
                source,
                "network.mode",
                "disabled networking conflicts with IP settings",
            ));
        }
        if self.unix_socket_mode == Some(RawUnixSocketMode::Disabled) && self.unix_sockets.is_some()
        {
            return Err(invalid_value(
                source,
                "network.unix_sockets",
                "disabled sockets conflict with a list",
            ));
        }
        if self.domain_mode == Some(RawDomainMode::Disabled) && self.domains.is_some() {
            return Err(invalid_value(
                source,
                "network.domains",
                "disabled domains conflict with a list",
            ));
        }
        Ok(RawNetwork {
            mode: self.mode.or(Some(RawNetworkMode::Enabled)),
            domain_mode: self
                .domain_mode
                .or_else(|| self.domains.as_ref().map(|_| RawDomainMode::Restricted)),
            unix_socket_mode: self.unix_socket_mode.or_else(|| {
                self.unix_sockets
                    .as_ref()
                    .map(|_| RawUnixSocketMode::Restricted)
            }),
            local_network_access: if self.has_ip_limit() {
                self.local_network_access
            } else {
                Some(RawLocalNetworkAccess::Allow)
            },
            domains: self.domains.clone().unwrap_or_default(),
            unix_sockets: self.unix_sockets.clone().unwrap_or_default(),
            gateway: None,
        })
    }
}

impl CeilingIpc {
    fn declaration(&self, source: &str) -> Result<RawLocalIpc, ConfigError> {
        if self.windows_named_pipe_mode.is_none() && self.unix_sockets.is_none() {
            return Err(invalid_value(source, "local_ipc", "empty IPC limit"));
        }
        Ok(RawLocalIpc {
            windows_named_pipe_mode: self.windows_named_pipe_mode,
            unix_sockets: self.unix_sockets.clone().unwrap_or_default(),
            named_pipes: None,
        })
    }
}

impl CeilingEnvironment {
    fn declaration(&self, source: &str) -> Result<RawEnvironment, ConfigError> {
        if self.inherit.is_none()
            && self
                .filters
                .as_ref()
                .is_none_or(|filters| filters.is_empty())
            && self.remove.as_ref().is_none_or(|remove| remove.is_empty())
        {
            return Err(invalid_value(
                source,
                "environment",
                "empty environment limit",
            ));
        }
        Ok(RawEnvironment {
            inherit: self.inherit.or(Some(RawEnvironmentBase::All)),
            filters: self.filters.clone().unwrap_or_default(),
            remove: self.remove.clone().unwrap_or_default(),
            set: Default::default(),
        })
    }
}

fn source_name(name: &str, platform: Option<PlatformId>) -> String {
    match platform {
        Some(id) => format!("ceilings.{name}.platforms.{}", id.as_str()),
        None => format!("ceilings.{name}"),
    }
}
