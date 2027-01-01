// SPDX-License-Identifier: Apache-2.0

//! Public request, ceiling, and effective-result models for composition.
//!
//! [`crate::PolicyCeiling`] describes the outer limit,
//! [`crate::CompositionRequest`] supplies the requested values, and
//! [`crate::EffectiveSandbox`] is the only result that should cross into a
//! native execution layer.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use cageforge_command::EnvironmentSpec;
use cageforge_path::{NativePathKey, contains_parent_traversal, is_within};
use cageforge_policy::{
    DomainAccess, DomainMode, LocalNetworkAccess, NetworkMode, NetworkPolicy,
    PathResolutionContext, SandboxPolicy, UnixSocketMode,
};

use crate::context::EffectivePathContext;
use crate::environment::EffectiveEnvironment;
use crate::filesystem::EffectiveFilesystemPolicy;
use crate::lowering::EffectiveNetworkLowering;
use crate::ownership::ExternalOwner;
use crate::{CompositionError, PolicyCeiling};

/// Inputs to a pure policy composition operation.
#[derive(Debug, Clone)]
pub struct CompositionRequest<'a> {
    pub(crate) requested_policy: &'a SandboxPolicy,
    pub(crate) requested_environment: &'a EnvironmentSpec,
    pub(crate) requested_workspace_roots: Option<Vec<PathBuf>>,
    pub(crate) ceiling: &'a PolicyCeiling,
    pub(crate) external_owner: Option<ExternalOwner>,
}

/// The effective policy constraints after composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSandbox {
    linux_gui: cageforge_policy::LinuxGuiMode,
    filesystem: EffectiveFilesystemPolicy,
    network: EffectiveNetworkPolicy,
    environment: EffectiveEnvironment,
    workspace_roots: Option<Vec<PathBuf>>,
    workspace_root_limit: Option<Vec<PathBuf>>,
    private_temp_allowed: bool,
}

/// Network decisions constrained by all input policies.
///
/// The component policies remain private. Use the decision methods and
/// [`EffectiveNetworkRequirements`] for preflight, and [`Self::lowering`] for
/// native lowering. The lowering view contains all layers as mandatory
/// constraints rather than selecting one side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveNetworkPolicy {
    pub(crate) meter: Option<crate::NetworkMeter>,
    pub(crate) layers: std::sync::Arc<[NetworkPolicy]>,
}

/// The network features a backend must be able to enforce for one effective
/// composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveNetworkRequirements {
    mode: NetworkMode,
    domain_rules: bool,
    local_address_restrictions: bool,
    resolved_targets: bool,
    local_ipc_isolation: bool,
    local_ipc_rules: bool,
    local_ipc_deny_rules: bool,
}

impl<'a> CompositionRequest<'a> {
    /// Creates a composition request from portable policy declarations.
    pub fn new(
        requested_policy: &'a SandboxPolicy,
        requested_environment: &'a EnvironmentSpec,
        ceiling: &'a PolicyCeiling,
    ) -> Self {
        Self {
            requested_policy,
            requested_environment,
            requested_workspace_roots: None,
            ceiling,
            external_owner: None,
        }
    }

    /// The original requested policy, before applying any limits.
    pub fn policy(&self) -> &'a SandboxPolicy {
        self.requested_policy
    }

    /// The requested transformation, before owner filters.
    pub fn environment(&self) -> &'a EnvironmentSpec {
        self.requested_environment
    }

    /// Every mandatory owner limit retained with this request.
    pub fn ceiling(&self) -> &'a PolicyCeiling {
        self.ceiling
    }

    /// Requested workspace roots. An empty slice excludes every root.
    pub fn workspace_roots(&self) -> Option<&[PathBuf]> {
        self.requested_workspace_roots.as_deref()
    }

    /// External owner identity, when the caller supplied one.
    pub fn external_owner(&self) -> Option<&ExternalOwner> {
        self.external_owner.as_ref()
    }

    /// Sets the absolute bases for workspace selectors. This grants no access.
    /// [`crate::compose`] rejects a requested root outside the owner's limit.
    pub fn with_workspace_roots<I, P>(mut self, roots: I) -> Result<Self, CompositionError>
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.requested_workspace_roots = Some(normalize_roots(roots)?);
        Ok(self)
    }

    /// Associates an external-enforcement owner proof with this request.
    pub fn with_external_owner(mut self, owner: ExternalOwner) -> Self {
        self.external_owner = Some(owner);
        self
    }
}

impl EffectiveSandbox {
    /// Returns the owner's immutable private display choice for each command.
    pub const fn linux_gui(&self) -> cageforge_policy::LinuxGuiMode {
        self.linux_gui
    }

    /// Bind a shared counter for all gateways of a session. A command keeps
    /// its original limits even if the controller later raises the total.
    /// An already bound policy always retains its original accounting.
    #[must_use]
    pub fn with_network_meter(mut self, meter: crate::NetworkMeter) -> Self {
        if self.network.meter.is_none() {
            self.network.meter = Some(meter.capped(self.network.network_limits()));
        }
        self
    }

    pub(crate) fn new(
        filesystem: EffectiveFilesystemPolicy,
        network: EffectiveNetworkPolicy,
        environment: EffectiveEnvironment,
        workspace_roots: Option<Vec<PathBuf>>,
        workspace_root_limit: Option<Vec<PathBuf>>,
        private_temp_allowed: bool,
        linux_gui: cageforge_policy::LinuxGuiMode,
    ) -> Self {
        Self {
            linux_gui,
            filesystem,
            network,
            environment,
            workspace_roots,
            workspace_root_limit,
            private_temp_allowed,
        }
    }

    /// Apply an updated command environment under the same immutable owner
    /// limits. The filesystem, network and bound path identity are unchanged.
    #[must_use]
    pub fn with_environment(&self, requested: &EnvironmentSpec) -> Self {
        Self {
            environment: self.environment.with_request(requested),
            ..self.clone()
        }
    }

    /// Returns the composed filesystem constraint.
    pub fn filesystem(&self) -> &EffectiveFilesystemPolicy {
        &self.filesystem
    }

    /// Returns the composed network constraint.
    pub fn network(&self) -> &EffectiveNetworkPolicy {
        &self.network
    }

    /// Returns the composed environment constraint.
    pub fn environment(&self) -> &EffectiveEnvironment {
        &self.environment
    }

    /// Returns the workspace roots explicitly selected by the request.
    ///
    /// With `None`, [`Self::path_context`] uses the runtime roots within the
    /// owner's limit. With `Some(&[])`, it uses no workspace roots.
    pub fn workspace_roots(&self) -> Option<&[PathBuf]> {
        self.workspace_roots.as_deref()
    }

    /// Returns the outer workspace-root ceiling, if one was configured.
    ///
    /// A ceiling limits explicit request roots and runtime roots but never
    /// creates a workspace root by itself.
    pub fn workspace_root_limit(&self) -> Option<&[PathBuf]> {
        self.workspace_root_limit.as_deref()
    }

    /// Creates a runtime path context constrained by the effective roots.
    ///
    /// Explicit workspace roots replace those in `base`. Otherwise, only
    /// roots from `base` within [`Self::workspace_root_limit`] are retained.
    /// Other runtime paths are copied from `base`.
    pub fn path_context(
        &self,
        base: &PathResolutionContext,
    ) -> Result<EffectivePathContext, CompositionError> {
        if !self.private_temp_allowed && base.temp() == cageforge_policy::Temp::Private {
            return Err(CompositionError::PrivateTempDenied);
        }
        let mut context = PathResolutionContext::new().with_temp(base.temp());
        for path in base.root_paths() {
            context = context
                .with_root(path.clone())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        let workspace_roots = self
            .workspace_roots()
            .unwrap_or_else(|| base.workspace_roots());
        for path in workspace_roots.iter().filter(|path| {
            self.workspace_root_limit()
                .is_none_or(|limit| root_is_within(path, limit))
        }) {
            context = context
                .with_workspace_root(path.clone())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        for path in base.minimal_paths() {
            context = context
                .with_minimal_path(path.clone())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        if let Some(path) = base.tmpdir() {
            context = context
                .with_tmpdir(path.to_path_buf())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        if let Some(path) = base.slash_tmp() {
            context = context
                .with_slash_tmp(path.to_path_buf())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        if let Some(path) = base.current_directory() {
            context = context
                .with_current_directory(path.to_path_buf())
                .map_err(|source| CompositionError::InvalidPathContext { source })?;
        }
        Ok(EffectivePathContext::new(
            context,
            self.filesystem.context_identity(),
        ))
    }
}

impl EffectiveNetworkPolicy {
    /// Aggregate maxima after intersecting the request with every owner.
    pub fn network_limits(&self) -> cageforge_policy::NetworkLimits {
        self.layers.iter().fold(
            cageforge_policy::NetworkLimits::UNLIMITED,
            |limits, policy| limits.intersect(policy.network_limits()),
        )
    }

    /// Acquire accounting once when constructing a gateway. Independent
    /// launches receive a fresh meter only if an aggregate limit is set.
    pub fn meter(&self) -> Option<crate::NetworkMeter> {
        self.meter.clone().or_else(|| {
            let limits = self.network_limits();
            (limits != cageforge_policy::NetworkLimits::UNLIMITED)
                .then(|| crate::SessionBudget::new(limits).meter())
        })
    }

    /// OS-managed Windows pipes require consent in the request and its ceiling.
    pub fn windows_named_pipe_mode(&self) -> cageforge_policy::WindowsNamedPipeMode {
        use cageforge_policy::WindowsNamedPipeMode;
        if self
            .layers
            .iter()
            .all(|policy| policy.windows_named_pipe_mode() == WindowsNamedPipeMode::OsPolicy)
        {
            WindowsNamedPipeMode::OsPolicy
        } else {
            WindowsNamedPipeMode::Strict
        }
    }

    /// Returns the aggregate network requirements for backend preflight.
    pub fn requirements(&self) -> EffectiveNetworkRequirements {
        let policies = &self.layers;
        let mode = policies
            .iter()
            .map(NetworkPolicy::mode)
            .reduce(effective_network_mode)
            .unwrap_or(NetworkMode::Disabled);
        let enabled = mode == NetworkMode::Enabled;
        let domain_rules = enabled
            && policies.iter().any(|policy| {
                !policy.domains().is_empty() || policy.domain_mode() != DomainMode::Enabled
            });
        let local_address_restrictions = enabled
            && policies
                .iter()
                .any(|policy| policy.local_network_access() == LocalNetworkAccess::Deny);
        let deny_all_sockets = policies.iter().any(denies_all_unix_sockets);
        let local_ipc_isolation = enabled && deny_all_sockets;
        let local_ipc_rules = mode != NetworkMode::External
            && !deny_all_sockets
            && policies
                .iter()
                .any(|policy| policy.unix_socket_mode() == UnixSocketMode::Restricted);
        let local_ipc_deny_rules = enabled
            && !local_ipc_isolation
            && policies
                .iter()
                .all(|policy| policy.unix_socket_mode() == UnixSocketMode::Enabled)
            && policies.iter().any(|policy| {
                policy
                    .unix_sockets()
                    .iter()
                    .any(|rule| rule.access() == DomainAccess::Deny)
            });
        EffectiveNetworkRequirements {
            mode,
            domain_rules,
            local_address_restrictions,
            resolved_targets: domain_rules || local_address_restrictions,
            local_ipc_isolation,
            local_ipc_rules,
            local_ipc_deny_rules,
        }
    }

    /// Returns every immutable network constraint needed by a native backend
    /// to lower this effective result.
    ///
    /// The returned view contains all mandatory layers. A backend must
    /// enforce their conjunction; the view is not a permission to select one
    /// layer and discard the other.
    pub fn lowering(&self) -> EffectiveNetworkLowering<'_> {
        EffectiveNetworkLowering::new(&self.layers)
    }
}

impl EffectiveNetworkRequirements {
    /// Returns the effective network ownership mode.
    pub const fn mode(self) -> NetworkMode {
        self.mode
    }

    /// Returns whether domain rules or a non-default domain mode are present.
    pub const fn domain_rules(self) -> bool {
        self.domain_rules
    }

    /// Returns whether non-public and special-purpose address restrictions are present.
    pub const fn local_address_restrictions(self) -> bool {
        self.local_address_restrictions
    }

    /// Returns whether exact resolved-target authorization is required.
    pub const fn resolved_targets(self) -> bool {
        self.resolved_targets
    }

    /// Whether enabled IP traffic must pass through the gateway on this
    /// target. Seatbelt also routes IP through the gateway when a policy
    /// restricts Unix sockets. Other backends enforce IPC independently.
    pub const fn requires_proxy(self) -> bool {
        matches!(self.mode, NetworkMode::Enabled)
            && (self.resolved_targets
                || (cfg!(target_os = "macos")
                    && (self.local_ipc_isolation
                        || self.local_ipc_rules
                        || self.local_ipc_deny_rules)))
    }

    /// Returns whether pathname local-IPC endpoints must be fully
    /// unavailable.
    pub const fn local_ipc_isolation(self) -> bool {
        self.local_ipc_isolation
    }

    /// Returns whether per-path local-IPC endpoint rules must be enforced.
    pub const fn local_ipc_rules(self) -> bool {
        self.local_ipc_rules
    }

    /// Returns whether explicit pathname local-IPC deny rules must be
    /// enforced in an otherwise allow-all socket mode.
    pub const fn local_ipc_deny_rules(self) -> bool {
        self.local_ipc_deny_rules
    }
}

fn denies_all_unix_sockets(policy: &NetworkPolicy) -> bool {
    policy.unix_socket_mode() == UnixSocketMode::Disabled
        || (policy.mode() == NetworkMode::Disabled
            && policy.unix_socket_mode() != UnixSocketMode::Restricted)
        || (policy.unix_socket_mode() == UnixSocketMode::Restricted
            && !policy
                .unix_sockets()
                .iter()
                .any(|rule| rule.access() == DomainAccess::Allow))
}

fn effective_network_mode(left: NetworkMode, right: NetworkMode) -> NetworkMode {
    match (left, right) {
        (NetworkMode::External, NetworkMode::External) => NetworkMode::External,
        (NetworkMode::Disabled, _) | (_, NetworkMode::Disabled) => NetworkMode::Disabled,
        (NetworkMode::Enabled, NetworkMode::Enabled) => NetworkMode::Enabled,
        (NetworkMode::External, _) | (_, NetworkMode::External) => {
            // `compose` rejects mixed ownership before constructing this
            // model. If that invariant changes, fail closed rather than
            // turning an external boundary into a local permission.
            NetworkMode::Disabled
        }
    }
}

pub(crate) fn normalize_roots<I, P>(roots: I) -> Result<Vec<PathBuf>, CompositionError>
where
    I: IntoIterator<Item = P>,
    P: Into<PathBuf>,
{
    let mut normalized: Vec<PathBuf> = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        let root = root.into();
        validate_root(&root)?;
        if seen.insert(NativePathKey::new(&root)) {
            normalized.push(root);
        }
    }
    Ok(normalized)
}

pub(crate) fn validate_root(path: &Path) -> Result<(), CompositionError> {
    if path.as_os_str().is_empty() {
        return Err(CompositionError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
            reason: "root must not be empty",
        });
    }
    if path.to_string_lossy().contains('\0') {
        return Err(CompositionError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
            reason: "root must not contain NUL",
        });
    }
    if contains_parent_traversal(path) {
        return Err(CompositionError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
            reason: "parent traversal is not allowed",
        });
    }
    if !path.is_absolute() {
        return Err(CompositionError::InvalidWorkspaceRoot {
            path: path.to_path_buf(),
            reason: "root must be absolute at composition time",
        });
    }
    Ok(())
}

pub(crate) fn root_is_within(root: &Path, ceiling_roots: &[PathBuf]) -> bool {
    ceiling_roots
        .iter()
        .any(|ceiling_root| is_within(root, ceiling_root))
}
