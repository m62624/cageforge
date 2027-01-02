// SPDX-License-Identifier: Apache-2.0

//! Private serde and schemars representation of the Cageforge TOML document.
//!
//! Applications use [`crate::Config`] and [`crate::ResolvedProfile`] rather
//! than depending on raw deserialization details. Keeping this model private
//! lets the TOML syntax evolve without exposing unvalidated fields as library
//! state.

use cageforge_permissions::{
    ApprovalPersistence, ApprovalTimeoutAction, PermissionMode, PlatformId,
};
use cageforge_policy::{DomainAccess, DomainRule, PolicyError};
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawConfig {
    #[serde(default)]
    /// Select this profile when the caller omits the name. Order has no effect.
    pub(crate) default_profile: Option<String>,
    #[serde(default)]
    pub(crate) profiles: BTreeMap<String, RawProfile>,
    /// Owner limits selected by a profile or independently by the host.
    #[serde(default)]
    pub(crate) ceilings: BTreeMap<String, RawCeiling>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawProfile {
    /// Additional owner limit from this document. Inherited limits remain mandatory.
    #[schemars(length(min = 1))]
    pub(crate) ceiling: Option<String>,
    /// One line of text. Use up to 160 Unicode characters.
    #[serde(default)]
    #[schemars(length(max = 160))]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) inherits: Vec<String>,
    pub(crate) filesystem: Option<RawFilesystem>,
    pub(crate) network: Option<RawNetwork>,
    pub(crate) network_limits: Option<RawNetworkLimits>,
    pub(crate) local_ipc: Option<RawLocalIpc>,
    pub(crate) command: Option<RawCommand>,
    pub(crate) approval: Option<RawApproval>,
    #[serde(default)]
    #[schemars(extend("propertyNames" = {"enum": ["linux", "macos", "windows"]}))]
    #[schemars(extend("allOf" = [{"properties": {
        "windows": {"not": {"required": ["gui"]}},
        "macos": {"not": {"required": ["gui"]}}
    }}]))]
    pub(crate) platforms: BTreeMap<PlatformId, RawPlatformProfile>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawPlatformProfile {
    /// Private display for a Linux command and its descendants. Supports offline or proxy networking.
    pub(crate) gui: Option<RawLinuxGui>,
    pub(crate) backend: Option<RawWindowsBackend>,
    /// One line of text. Use up to 160 Unicode characters.
    #[serde(default)]
    #[schemars(length(max = 160))]
    pub(crate) description: Option<String>,
    pub(crate) filesystem: Option<RawFilesystem>,
    pub(crate) network: Option<RawNetwork>,
    pub(crate) network_limits: Option<RawNetworkLimits>,
    pub(crate) local_ipc: Option<RawLocalIpc>,
    pub(crate) command: Option<RawCommand>,
    pub(crate) approval: Option<RawApproval>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct RawCeiling {
    pub(crate) filesystem: Option<CeilingFilesystem>,
    pub(crate) network: Option<CeilingNetwork>,
    pub(crate) network_limits: Option<RawNetworkLimits>,
    pub(crate) local_ipc: Option<CeilingIpc>,
    pub(crate) environment: Option<CeilingEnvironment>,
    #[serde(default)]
    pub(crate) platforms: BTreeMap<PlatformId, CeilingSection>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct CeilingSection {
    pub(crate) filesystem: Option<CeilingFilesystem>,
    pub(crate) network: Option<CeilingNetwork>,
    pub(crate) network_limits: Option<RawNetworkLimits>,
    pub(crate) local_ipc: Option<CeilingIpc>,
    pub(crate) environment: Option<CeilingEnvironment>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct CeilingFilesystem {
    #[schemars(extend("enum" = ["restricted"]))]
    pub(crate) mode: Option<RawFilesystemMode>,
    #[schemars(range(min = 1))]
    pub(crate) glob_scan_max_depth: Option<usize>,
    pub(crate) additional_protected_paths: Option<Vec<PathBuf>>,
    pub(crate) security: Option<RawFilesystemSecurity>,
    /// A closed list. An empty list grants no project paths.
    pub(crate) paths: Option<Vec<RawFilesystemRule>>,
    pub(crate) system: Option<RawSystemPaths>,
    pub(crate) temp: Option<RawTemp>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct CeilingNetwork {
    #[schemars(extend("enum" = ["enabled", "disabled"]))]
    pub(crate) mode: Option<RawNetworkMode>,
    pub(crate) domain_mode: Option<RawDomainMode>,
    pub(crate) unix_socket_mode: Option<RawUnixSocketMode>,
    pub(crate) local_network_access: Option<RawLocalNetworkAccess>,
    #[schemars(with = "Option<Vec<RawDomainRule>>")]
    pub(crate) domains: Option<Vec<ParsedDomainRule>>,
    pub(crate) unix_sockets: Option<Vec<RawUnixSocketRule>>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct CeilingIpc {
    pub(crate) windows_named_pipe_mode: Option<RawWindowsNamedPipeMode>,
    pub(crate) unix_sockets: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct CeilingEnvironment {
    pub(crate) inherit: Option<RawEnvironmentBase>,
    pub(crate) filters: Option<BTreeMap<String, RawEnvironmentFilterAction>>,
    pub(crate) remove: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawNetwork {
    pub(crate) mode: Option<RawNetworkMode>,
    pub(crate) domain_mode: Option<RawDomainMode>,
    pub(crate) unix_socket_mode: Option<RawUnixSocketMode>,
    pub(crate) local_network_access: Option<RawLocalNetworkAccess>,
    pub(crate) gateway: Option<RawGatewayConfig>,
    #[serde(default)]
    #[schemars(with = "Vec<RawDomainRule>")]
    pub(crate) domains: Vec<ParsedDomainRule>,
    #[serde(default)]
    pub(crate) unix_sockets: Vec<RawUnixSocketRule>,
}

/// Session limits on proxy traffic. These limits never grant network access.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("minProperties" = 1))]
pub(crate) struct RawNetworkLimits {
    /// Total payload bytes in both directions across the session.
    #[schemars(range(max = u64::MAX))]
    pub(crate) bytes: Option<NonZeroU64>,
    /// Maximum number of simultaneous client connections across the session.
    #[schemars(range(max = u32::MAX))]
    pub(crate) connections: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawFilesystem {
    pub(crate) mode: Option<RawFilesystemMode>,
    #[schemars(range(min = 1))]
    pub(crate) glob_scan_max_depth: Option<usize>,
    #[serde(default)]
    pub(crate) additional_protected_paths: Vec<PathBuf>,
    pub(crate) security: Option<RawFilesystemSecurity>,
    #[serde(default)]
    pub(crate) paths: Vec<RawFilesystemRule>,
    pub(crate) system: Option<RawSystemPaths>,
    pub(crate) temp: Option<RawTemp>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawGatewayConfig {
    #[schemars(range(min = 1))]
    pub(crate) handshake_timeout_ms: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) dns_timeout_ms: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) connect_timeout_ms: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) response_header_timeout_ms: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) relay_idle_timeout_ms: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) max_concurrent_connections: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) max_requests_per_connection: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) max_resolved_addresses: Option<u64>,
    #[schemars(range(min = 1))]
    pub(crate) http_header_bytes: Option<u64>,
    pub(crate) relay_byte_limit: Option<RawRelayByteLimit>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawCommand {
    pub(crate) program: Option<PathBuf>,
    pub(crate) args: Option<Vec<String>>,
    pub(crate) working_directory: Option<PathBuf>,
    pub(crate) environment: Option<RawEnvironment>,
    pub(crate) stdio: Option<RawStdio>,
    pub(crate) timeout: Option<RawTimeout>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawFilesystemRule {
    pub(crate) path: Option<PathBuf>,
    pub(crate) glob: Option<String>,
    #[serde(default)]
    pub(crate) access: RawAccessMode,
    pub(crate) missing_path: Option<RawMissingPathBehavior>,
    #[serde(default)]
    pub(crate) read_only_subpaths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawLocalIpc {
    pub(crate) windows_named_pipe_mode: Option<RawWindowsNamedPipeMode>,
    #[serde(default)]
    pub(crate) unix_sockets: Vec<PathBuf>,
    // Recognize the retired field for a targeted error after platform selection.
    #[serde(default)]
    #[schemars(skip)]
    pub(crate) named_pipes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(untagged)]
pub(crate) enum RawRelayByteLimit {
    Bytes(u64),
    Mode(RawRelayByteLimitMode),
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawDomainRule {
    /// Host pattern, IP address or CIDR prefix with an optional port or inclusive port range.
    /// Use a network address such as 192.168.0.0/24:443 or [fd12:3456::/48]:8000-8099.
    pub(crate) pattern: String,
    pub(crate) access: RawDomainAccess,
}

// Resolve each selector once. Keep parse errors until validation can add the
// profile and field location. Inheritance and platform overlays share the result.
#[derive(Debug, Clone, Deserialize)]
#[serde(from = "RawDomainRule")]
pub(crate) struct ParsedDomainRule(Arc<Result<DomainRule, PolicyError>>);

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawUnixSocketRule {
    pub(crate) path: PathBuf,
    pub(crate) access: RawDomainAccess,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawEnvironment {
    pub(crate) inherit: Option<RawEnvironmentBase>,
    #[serde(default)]
    pub(crate) filters: BTreeMap<String, RawEnvironmentFilterAction>,
    #[serde(default)]
    pub(crate) set: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) remove: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawStdio {
    pub(crate) stdin: Option<RawStdioMode>,
    pub(crate) stdout: Option<RawStdioMode>,
    pub(crate) stderr: Option<RawStdioMode>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawTimeout {
    pub(crate) mode: Option<RawTimeoutMode>,
    #[schemars(range(min = 1))]
    pub(crate) milliseconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawSystemPaths {
    Builtin(RawSystemSet),
    Custom(Vec<PathBuf>),
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawFilesystemMode {
    Restricted,
    Unrestricted,
    External,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawAccessMode {
    Read,
    ReadWrite,
    #[default]
    Deny,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawNetworkMode {
    Disabled,
    Enabled,
    External,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawDomainMode {
    Disabled,
    Enabled,
    Restricted,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawUnixSocketMode {
    Disabled,
    Enabled,
    Restricted,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RawWindowsNamedPipeMode {
    Strict,
    OsPolicy,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawLocalNetworkAccess {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawDomainAccess {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawEnvironmentBase {
    All,
    Core,
    None,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawEnvironmentFilterAction {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawStdioMode {
    Inherit,
    Null,
    Pipe,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RawTimeoutMode {
    BackendDefault,
    Limit,
    Disabled,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawMissingPathBehavior {
    Error,
    Skip,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLinuxGui {
    /// Choose the private display protocols to offer to the client.
    pub(crate) mode: RawLinuxGuiMode,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawLinuxGuiMode {
    Disabled,
    Auto,
    X11,
    Wayland,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawWindowsBackend {
    Auto,
    Mxc,
    Acl,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawSystemSet {
    Minimal,
    Standard,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawTemp {
    Disabled,
    Private,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawApproval {
    pub(crate) mode: Option<PermissionMode>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) on_timeout: Option<ApprovalTimeoutAction>,
    pub(crate) persistence: Option<ApprovalPersistence>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub(crate) struct RawFilesystemSecurity {
    #[serde(default)]
    pub(crate) dangerously_allow_git_write: Option<bool>,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawRelayByteLimitMode {
    Unlimited,
}

impl ParsedDomainRule {
    pub(crate) fn parsed(&self) -> Result<&DomainRule, PolicyError> {
        self.0.as_ref().as_ref().map_err(Clone::clone)
    }
}

impl From<RawDomainRule> for ParsedDomainRule {
    fn from(raw: RawDomainRule) -> Self {
        Self(Arc::new(DomainRule::new(raw.pattern, raw.access.into())))
    }
}

impl From<RawDomainAccess> for DomainAccess {
    fn from(access: RawDomainAccess) -> Self {
        match access {
            RawDomainAccess::Allow => Self::Allow,
            RawDomainAccess::Deny => Self::Deny,
        }
    }
}

impl RawProfile {
    pub(crate) fn description_for(&self, platform: Option<PlatformId>) -> Option<&str> {
        platform
            .and_then(|id| self.platforms.get(&id))
            .and_then(|overlay| overlay.description.as_deref())
            .or(self.description.as_deref())
    }
}

impl From<&RawSystemPaths> for cageforge_policy::SystemPaths {
    fn from(value: &RawSystemPaths) -> Self {
        match value {
            RawSystemPaths::Builtin(RawSystemSet::Minimal) => Self::Minimal,
            RawSystemPaths::Builtin(RawSystemSet::Standard) => Self::Standard,
            RawSystemPaths::Custom(paths) => Self::custom(paths),
        }
    }
}

impl From<RawTemp> for cageforge_policy::Temp {
    fn from(value: RawTemp) -> Self {
        match value {
            RawTemp::Private => Self::Private,
            RawTemp::Disabled => Self::Disabled,
        }
    }
}

impl From<RawNetworkLimits> for cageforge_policy::NetworkLimits {
    fn from(value: RawNetworkLimits) -> Self {
        Self {
            bytes: value.bytes,
            connections: value.connections,
        }
    }
}
