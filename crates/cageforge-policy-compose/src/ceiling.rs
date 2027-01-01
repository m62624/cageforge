// SPDX-License-Identifier: Apache-2.0

//! Owner declarations. Keep each layer intact until a decision is made.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cageforge_command::{
    EnvironmentInput, EnvironmentNameKey, EnvironmentOverride, EnvironmentSpec,
};
use cageforge_path::{NativePathKey, NativeRootIndex, is_within};
use cageforge_policy::{
    Access, DomainAccess, DomainMode, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, NetworkLimits, NetworkPolicy, PathSelector, PolicyError, SandboxPolicy,
    SystemPaths, Temp, UnixSocketMode, WindowsNamedPipeMode,
};

use crate::model::{normalize_roots, validate_root};
use crate::{CompositionError, ExternalOwner};

/// The maximum access the sandbox owner allows.
///
/// A ceiling grants no access by itself. It limits both the initial policy
/// and [what the host can approve later](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change).
/// Every layer must cover the entire [requested network range](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#requesting-a-network-range).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCeiling {
    pub(crate) layers: Vec<Arc<CeilingLayer>>,
    workspace_roots: Option<Vec<PathBuf>>,
}

/// Build a [`PolicyCeiling`] for the areas the owner wants to restrict.
///
/// A ceiling that lists only paths leaves network access unchanged.
/// Use [`Self::offline`] to rule out IP access even after approval.
/// See [which permissions can change](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change).
#[derive(Debug, Default)]
#[must_use]
pub struct PolicyCeilingBuilder {
    paths: Option<Vec<(PathBuf, Access)>>,
    domains: Vec<(String, DomainAccess)>,
    system: Option<SystemPaths>,
    temp: Option<Temp>,
    limits: NetworkLimits,
    offline: bool,
    windows_os_pipes: bool,
    windows_os_sockets: bool,
}

/// One immutable owner declaration. Inspect [Self::source] before interpreting
/// the normalized defaults for areas the owner did not specify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingLayer {
    source: CeilingSource,
    pub(crate) policy: SandboxPolicy,
    pub(crate) environment: EnvironmentSpec,
    pub(crate) external_owner: Option<ExternalOwner>,
    system: Option<SystemPaths>,
    temp: Option<Temp>,
}

/// Describes which areas one mandatory source explicitly controls.
/// Source labels are for review only. Enforcement uses the typed policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingSource {
    name: Option<String>,
    base_directory: Option<PathBuf>,
    filesystem: bool,
    network: bool,
    local_ipc: bool,
    environment: bool,
}

impl PolicyCeiling {
    /// The strictest aggregate limits across all owners. Missing dimensions
    /// impose no additional maximum.
    pub fn network_limits(&self) -> NetworkLimits {
        self.layers
            .iter()
            .fold(NetworkLimits::UNLIMITED, |limits, layer| {
                limits.intersect(layer.policy.network().network_limits())
            })
    }

    /// Creates a complete policy ceiling with no workspace-root limit.
    pub fn new(policy: SandboxPolicy, environment: EnvironmentSpec) -> Self {
        Self {
            layers: vec![Arc::new(CeilingLayer {
                source: CeilingSource {
                    name: None,
                    base_directory: None,
                    filesystem: true,
                    network: true,
                    local_ipc: true,
                    environment: true,
                },
                policy,
                environment,
                external_owner: None,
                system: None,
                temp: None,
            })],
            workspace_roots: None,
        }
    }

    /// Starts a compact builder. A path list includes standard read-only
    /// runtime files unless the host explicitly selects another system set.
    pub fn builder() -> PolicyCeilingBuilder {
        PolicyCeilingBuilder::default()
    }

    /// Constructs an owner layer from independently selected areas.
    /// A missing network section leaves the request's own IPC controls intact.
    pub fn from_limits(
        filesystem: Option<FilesystemPolicy>,
        network: Option<NetworkPolicy>,
        environment: Option<EnvironmentSpec>,
        system: Option<SystemPaths>,
        temp: Option<Temp>,
    ) -> Result<Self, CompositionError> {
        if filesystem.is_none() && network.is_none() && environment.is_none() {
            return Err(invalid_rule("an owner ceiling needs at least one limit"));
        }
        if environment.as_ref().is_some_and(|spec| {
            spec.overrides()
                .values()
                .any(|value| matches!(value, EnvironmentOverride::Set(_)))
        }) {
            return Err(invalid_rule(
                "owner limits cannot assign environment values",
            ));
        }
        let source = CeilingSource {
            name: None,
            base_directory: None,
            filesystem: filesystem.is_some(),
            network: network.is_some(),
            local_ipc: network.is_some(),
            environment: environment.is_some(),
        };
        let mut filesystem = filesystem.unwrap_or_else(FilesystemPolicy::unrestricted);
        if (system.is_some() || temp.is_some()) && filesystem.mode() != FilesystemMode::Restricted {
            return Err(invalid_rule(
                "system and temp limits require restricted filesystem access",
            ));
        }
        let system = match system {
            Some(SystemPaths::Custom(paths)) => {
                filesystem = add_system_paths(filesystem, paths)?;
                None
            }
            builtin => builtin,
        };
        if temp == Some(Temp::Private) {
            filesystem = filesystem
                .with_rule(FilesystemRule::new(
                    PathSelector::tmpdir(),
                    Access::ReadWrite,
                ))
                .map_err(invalid_ceiling)?;
        }
        let network = match network {
            Some(network) => network,
            None => NetworkPolicy::unrestricted()
                .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                .map_err(invalid_ceiling)?,
        };
        let policy = SandboxPolicy::new(filesystem, network)
            .normalized()
            .map_err(invalid_ceiling)?;
        Ok(Self {
            layers: vec![Arc::new(CeilingLayer {
                policy,
                source,
                environment: environment.unwrap_or_else(EnvironmentSpec::inherit_all),
                external_owner: None,
                system,
                temp,
            })],
            workspace_roots: None,
        })
    }

    /// Labels a single validated owner declaration for inspection. The
    /// shared network model can encode IP settings, local IPC or both.
    pub fn with_source(
        mut self,
        name: &str,
        base: Option<&Path>,
        network: bool,
        local_ipc: bool,
    ) -> Result<Self, CompositionError> {
        let [layer] = self.layers.as_mut_slice() else {
            return Err(invalid_rule("an intersection has more than one source"));
        };
        if name.is_empty()
            || name.chars().any(char::is_control)
            || (network || local_ipc) != layer.source.network
        {
            return Err(invalid_rule("invalid owner source metadata"));
        }
        if let Some(base) = base {
            validate_root(base)?;
        }
        let layer = Arc::make_mut(layer);
        layer.source.name = Some(name.to_owned());
        layer.source.base_directory = base.map(Path::to_path_buf);
        layer.source.network = network;
        layer.source.local_ipc = local_ipc;
        Ok(self)
    }

    /// Borrow each mandatory declaration in composition order.
    /// Intersections keep each owner's limits separate.
    pub fn layers(&self) -> impl ExactSizeIterator<Item = &CeilingLayer> {
        self.layers.iter().map(Arc::as_ref)
    }

    /// Lists mandatory sources without exposing mutable policy inputs.
    pub fn sources(&self) -> impl ExactSizeIterator<Item = &CeilingSource> {
        self.layers.iter().map(|layer| &layer.source)
    }

    /// Keeps every mandatory source. The result cannot grant a root, path,
    /// destination or environment variable excluded by either source.
    pub fn intersect(&self, other: &Self) -> Self {
        let mut combined = self.clone();
        combined.append(other.clone());
        combined
    }

    /// Combines sources without copying a growing prefix on every iteration.
    pub fn intersection(sources: impl IntoIterator<Item = Self>) -> Option<Self> {
        sources.into_iter().reduce(|mut combined, source| {
            combined.append(source);
            combined
        })
    }

    fn append(&mut self, other: Self) {
        self.layers.extend(other.layers);
        self.workspace_roots = match (self.workspace_roots.take(), other.workspace_roots) {
            (Some(left), Some(right)) => Some(intersect_roots(left, right)),
            (left, right) => left.or(right),
        };
    }

    /// Freezes each built-in system set using trusted host paths. A profile
    /// cannot redefine the owner's set through its own runtime selectors.
    /// Until resolution, a built-in set contributes no readable paths.
    pub fn resolve_system(
        mut self,
        mut resolve: impl FnMut(&SystemPaths) -> Result<Vec<PathBuf>, PolicyError>,
    ) -> Result<Self, CompositionError> {
        for layer in &mut self.layers {
            if let Some(system) = layer.system.as_ref() {
                let paths = resolve(system).map_err(invalid_ceiling)?;
                let layer = Arc::make_mut(layer);
                layer.system = None;
                let filesystem = add_system_paths(layer.policy.filesystem().clone(), paths)?;
                layer.policy = SandboxPolicy::new(filesystem, layer.policy.network().clone())
                    .with_linux_gui(layer.policy.linux_gui());
            }
        }
        Ok(self)
    }

    /// Reject a private directory if a mandatory owner has disabled it.
    pub fn check_temp(&self, requested: Temp) -> Result<(), CompositionError> {
        if requested == Temp::Private
            && self
                .layers
                .iter()
                .any(|layer| layer.temp == Some(Temp::Disabled))
        {
            return Err(CompositionError::PrivateTempDenied);
        }
        Ok(())
    }

    /// Check explicit command assignments against every owner. The check uses
    /// an empty inherited base and never reads the host environment.
    pub fn check_environment(&self, changes: &EnvironmentSpec) -> Result<(), CompositionError> {
        if changes.overrides().is_empty()
            || self.layers().all(|layer| {
                let limit = layer.environment();
                limit.filters().is_empty() && limit.overrides().is_empty()
            })
        {
            return Ok(());
        }
        let requested = changes
            .apply_to(EnvironmentInput::empty())
            .map_err(|source| CompositionError::EnvironmentApplication { source })?;
        for layer in &self.layers {
            let filtered = layer
                .environment
                .apply_to(requested.clone())
                .map_err(|source| CompositionError::EnvironmentApplication { source })?;
            let names = filtered
                .variables()
                .iter()
                .map(|(name, value)| (EnvironmentNameKey::new(name), value))
                .collect::<std::collections::HashMap<_, _>>();
            for (name, value) in changes.overrides() {
                if let EnvironmentOverride::Set(value) = value
                    && names.get(&EnvironmentNameKey::new(name)).copied() != Some(value)
                {
                    return Err(CompositionError::EnvironmentOverrideDenied);
                }
            }
        }
        Ok(())
    }

    /// Limit workspace roots to these absolute directories and their descendants.
    /// This sets no filesystem permissions and does not constrain absolute selectors.
    pub fn with_workspace_roots<I, P>(mut self, roots: I) -> Result<Self, CompositionError>
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.workspace_roots = Some(normalize_roots(roots)?);
        Ok(self)
    }

    /// Removes the workspace-root limit explicitly.
    pub fn without_workspace_root_limit(mut self) -> Self {
        self.workspace_roots = None;
        self
    }

    /// Associates an external-enforcement identity with the supplied limits.
    pub fn with_external_owner(mut self, owner: ExternalOwner) -> Self {
        for layer in &mut self.layers {
            Arc::make_mut(layer).external_owner = Some(owner.clone());
        }
        self
    }

    /// Returns the intersection of all configured workspace limits.
    pub fn workspace_roots(&self) -> Option<&[PathBuf]> {
        self.workspace_roots.as_deref()
    }
}

impl PolicyCeilingBuilder {
    /// Add one file or directory to the closed list. A relative name uses
    /// the host working directory captured once by [Self::build].
    pub fn path(mut self, path: impl AsRef<Path>, access: Access) -> Self {
        self.paths
            .get_or_insert_with(Vec::new)
            .push((path.as_ref().to_owned(), access));
        self
    }

    /// Add files or directories to the closed list.
    pub fn paths(
        mut self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
        access: Access,
    ) -> Self {
        self.paths.get_or_insert_with(Vec::new).extend(
            paths
                .into_iter()
                .map(|path| (path.as_ref().to_owned(), access)),
        );
        self
    }

    /// Specify the read-only system runtime limit.
    pub fn system(mut self, system: SystemPaths) -> Self {
        self.system = Some(system);
        self
    }

    /// Specify the maximum private temporary storage mode.
    pub fn temp(mut self, temp: Temp) -> Self {
        self.temp = Some(temp);
        self
    }

    /// Limit connections by hostname, IP or CIDR, optionally with a port
    /// or range such as `[fd12:3456::/48]:8000-8099`. Explicit denies take precedence.
    pub fn net(mut self, pattern: impl Into<String>, access: DomainAccess) -> Self {
        self.domains.push((pattern.into(), access));
        self
    }

    /// Cap the total proxy traffic and simultaneous connections without
    /// granting access to any destination.
    pub fn network_limits(mut self, limits: NetworkLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Disable IP access. Combining this with domain rules is invalid.
    pub fn offline(mut self) -> Self {
        self.offline = true;
        self
    }

    /// Permit the request to rely on Windows token and pipe ACL checks.
    pub fn windows_os_pipes(mut self) -> Self {
        self.windows_os_pipes = true;
        self
    }

    /// Permit OS-managed Unix sockets on Windows when the request also opts in.
    pub fn windows_os_sockets(mut self) -> Self {
        self.windows_os_sockets = true;
        self
    }

    /// Validate the complete owner policy without granting any access.
    pub fn build(self) -> Result<PolicyCeiling, CompositionError> {
        if self.offline && !self.domains.is_empty() {
            return Err(invalid_rule("offline conflicts with domain rules"));
        }
        let has_filesystem = self.paths.is_some() || self.system.is_some() || self.temp.is_some();
        let has_network =
            self.offline || !self.domains.is_empty() || self.limits != NetworkLimits::UNLIMITED;
        let paths = self.paths.unwrap_or_default();
        let base = paths
            .iter()
            .any(|(path, _)| path.is_relative())
            .then(std::env::current_dir)
            .transpose()
            .map_err(|_| invalid_rule("cannot resolve relative owner paths"))?;
        let mut rules = Vec::with_capacity(paths.len());
        for (path, access) in paths {
            let path = if path.is_absolute() {
                path
            } else {
                PathSelector::workspace(&path).map_err(invalid_ceiling)?;
                base.as_ref()
                    .ok_or_else(|| invalid_rule("missing owner path base"))?
                    .join(path)
            };
            validate_root(&path)?;
            if access.can_read() && path.parent().is_none() {
                return Err(invalid_rule("owner paths cannot grant the filesystem root"));
            }
            rules.push(FilesystemRule::new(
                PathSelector::absolute(path).map_err(invalid_ceiling)?,
                access,
            ));
        }
        let mut network = if self.offline {
            Some(NetworkPolicy::disabled())
        } else if !self.domains.is_empty() {
            let mut policy = NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted);
            for (pattern, access) in self.domains {
                policy = policy
                    .with_domain(pattern, access)
                    .map_err(invalid_ceiling)?;
            }
            Some(policy)
        } else {
            None
        };
        if self.windows_os_pipes || self.windows_os_sockets {
            let mut policy = network.unwrap_or_else(NetworkPolicy::unrestricted);
            if self.windows_os_pipes {
                policy = policy
                    .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                    .map_err(invalid_ceiling)?;
            }
            if self.windows_os_sockets {
                policy = policy.with_unix_socket_mode(UnixSocketMode::Enabled);
            }
            network = Some(policy);
        }
        if self.limits != NetworkLimits::UNLIMITED {
            let policy = match network {
                Some(policy) => policy,
                None => NetworkPolicy::unrestricted()
                    .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                    .map_err(invalid_ceiling)?,
            };
            network = Some(policy.with_network_limits(self.limits));
        }
        if !has_filesystem && network.is_none() {
            return Err(invalid_rule("an owner ceiling needs at least one limit"));
        }
        let mut limits = PolicyCeiling::from_limits(
            has_filesystem.then(|| FilesystemPolicy::restricted(rules)),
            network,
            None,
            has_filesystem.then(|| self.system.unwrap_or_default()),
            has_filesystem.then(|| self.temp.unwrap_or_default()),
        )?;
        for layer in &mut limits.layers {
            let layer = Arc::make_mut(layer);
            layer.source.base_directory.clone_from(&base);
            layer.source.network = has_network;
            layer.source.local_ipc = self.windows_os_pipes || self.windows_os_sockets;
        }
        Ok(limits)
    }
}

impl CeilingLayer {
    /// Which areas were supplied and where they came from.
    pub fn source(&self) -> &CeilingSource {
        &self.source
    }

    /// Normalized rules. An omitted area adds no restriction to the request.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// An omitted environment inherits all, leaving the request unchanged.
    pub fn environment(&self) -> &EnvironmentSpec {
        &self.environment
    }

    /// Built-in system set before resolution. Custom and resolved paths
    /// appear as read rules in [Self::policy].
    pub fn system(&self) -> Option<&SystemPaths> {
        self.system.as_ref()
    }

    /// The owner's private temp limit, if specified.
    pub fn temp(&self) -> Option<Temp> {
        self.temp
    }
}

impl CeilingSource {
    /// Document-local name, including the platform suffix where applicable.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The absolute directory used for relative paths in this source.
    pub fn base_directory(&self) -> Option<&Path> {
        self.base_directory.as_deref()
    }

    /// Whether this source specifies filesystem limits.
    pub fn filesystem(&self) -> bool {
        self.filesystem
    }

    /// Whether this source specifies network limits.
    pub fn network(&self) -> bool {
        self.network
    }

    /// Whether this source specifies local IPC settings.
    pub fn local_ipc(&self) -> bool {
        self.local_ipc
    }

    /// Whether this source specifies environment limits.
    pub fn environment(&self) -> bool {
        self.environment
    }
}

// A root in the intersection must already occur verbatim in one input.
// Index both directions to avoid comparing every pair of workspace roots.
fn intersect_roots(left: Vec<PathBuf>, right: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut roots = Vec::new();
    for (candidates, limits) in [(&left, &right), (&right, &left)] {
        let index = NativeRootIndex::new(
            limits
                .iter()
                .map(|path| (NativePathKey::new(path), path))
                .collect(),
            candidates.len(),
        );
        for path in candidates {
            let key = NativePathKey::new(path);
            if index
                .nearest(&key)
                .is_some_and(|root| is_within(path, root))
                && seen.insert(key)
            {
                roots.push(path.clone());
            }
        }
    }
    roots
}

fn add_system_paths(
    mut filesystem: FilesystemPolicy,
    paths: Vec<PathBuf>,
) -> Result<FilesystemPolicy, CompositionError> {
    for path in normalize_roots(paths)? {
        if path.parent().is_none() || filesystem.entries().iter().any(|rule| {
            rule.access().can_write() && matches!(rule.target(), FilesystemTarget::Scope(scope)
                if scope.path().is_some_and(|other| is_within(other, &path) || is_within(&path, other)))
        }) {
            return Err(invalid_rule("system paths must be read-only and cannot include a filesystem root"));
        }
        filesystem = filesystem
            .with_rule(FilesystemRule::new(
                PathSelector::absolute(path).map_err(invalid_ceiling)?,
                Access::Read,
            ))
            .map_err(invalid_ceiling)?;
    }
    Ok(filesystem)
}

fn invalid_rule(message: &str) -> CompositionError {
    invalid_ceiling(PolicyError::InvalidRule {
        message: message.to_owned(),
    })
}

fn invalid_ceiling(source: PolicyError) -> CompositionError {
    CompositionError::InvalidCeiling { source }
}
