// SPDX-License-Identifier: Apache-2.0

//! Preflight preparation shared by the facade and language adapters.

mod permissions;

use crate::PreflightError;
use cageforge_command::EnvironmentSpec;
use cageforge_permissions::{
    FilesystemCapability, FilesystemOperation, NetworkCapability, PermissionEscalationRequest,
    PermissionGrant, PermissionRequest, PermissionSet, PlatformId, ProcessCapability,
};
use cageforge_policy::{
    Access, DomainAccess, DomainMode, DomainRule, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LocalIpcEndpoint, LocalNetworkAccess, NetworkMode, NetworkPolicy,
    PathSelector, SandboxPolicy, UnixSocketMode,
};
use cageforge_policy_compose::{CompositionRequest, EffectiveSandbox, PolicyCeiling, compose};
pub(crate) use permissions::resolved_permissions;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOWS_PIPE_OS_POLICY: &str = "windows-pipes://os_policy";

/// A validated policy expansion that must be approved before relaunch.
#[derive(Debug, Clone)]
pub struct PermissionEscalationPlan {
    request: PermissionEscalationRequest,
    plan: PreflightPlan,
}

/// A prepared launch that has not yet received a trusted approval.
#[derive(Debug, Clone)]
pub struct PreflightPlan {
    request: PermissionRequest,
    effective: EffectiveSandbox,
    narrowing: Option<NarrowingInputs>,
}

#[derive(Debug, Clone)]
struct NarrowingInputs {
    requested: SandboxPolicy,
    context: cageforge_policy::PathResolutionContext,
    environment: EnvironmentSpec,
    ceiling: PolicyCeiling,
    workspace_roots: Option<Vec<std::path::PathBuf>>,
}

/// Immutable identity metadata bound to one preflight request.
#[derive(Debug, Clone)]
pub struct PreflightIdentity {
    tool_id: String,
    tool_version: String,
    manifest_digest: String,
    config_digest: String,
    platform: PlatformId,
    architecture: String,
}

/// An immutable effective sandbox paired with its approved grant.
#[derive(Debug, Clone)]
pub struct AuthorizedPlan {
    effective: EffectiveSandbox,
    grant: PermissionGrant,
    context: Option<cageforge_policy::PathResolutionContext>,
}

impl PermissionEscalationPlan {
    /// Returns the complete escalation request sent to the trusted host.
    pub fn request(&self) -> &PermissionEscalationRequest {
        &self.request
    }

    /// Returns the capabilities added by this escalation.
    pub fn additional(&self) -> &PermissionSet {
        self.request.additional()
    }

    /// Returns the host-visible reason for this escalation.
    pub fn reason(&self) -> Option<&str> {
        self.request.reason()
    }

    /// Authorizes the expanded plan with a trusted grant.
    pub fn authorize(&self, grant: PermissionGrant) -> Result<AuthorizedPlan, PreflightError> {
        self.plan.authorize(grant)
    }
}

// Display access is fixed by the owner. Keep it outside the set of
// permissions a caller can add or revoke during review.
pub(crate) fn display_capability(mode: crate::LinuxGuiMode) -> Option<crate::DisplayCapability> {
    use crate::{DisplayCapability as Display, LinuxGuiMode as Mode};
    match mode {
        Mode::Disabled => None,
        Mode::Wayland => Some(Display::Wayland),
        Mode::X11 => Some(Display::X11),
        Mode::Auto => Some(Display::WaylandOrX11),
    }
}

impl PreflightPlan {
    /// Creates a plan from a fully composed immutable sandbox and typed request.
    /// The effective policy determines the allowed private display protocols.
    /// Approve [Self::request] after binding, even when reusing host digests.
    pub fn new(request: PermissionRequest, effective: EffectiveSandbox) -> Self {
        Self {
            request: request.with_private_display(display_capability(effective.linux_gui())),
            effective,
            narrowing: None,
        }
    }

    /// Builds a request from a resolved policy and runtime context.
    pub fn from_policy(
        policy: &SandboxPolicy,
        context: &cageforge_policy::PathResolutionContext,
        effective: EffectiveSandbox,
        identity: PreflightIdentity,
    ) -> Result<Self, PreflightError> {
        if policy.linux_gui() != effective.linux_gui() {
            return Err(PreflightError::GrantMismatch);
        }
        let capabilities = resolved_permissions(policy, context, &effective)?;
        let request = PermissionRequest::new(
            identity.tool_id,
            identity.tool_version,
            identity.manifest_digest,
            identity.config_digest,
            identity.platform,
            identity.architecture,
            capabilities,
        )?;
        Ok(Self::new(request, effective))
    }

    /// Builds a plan that can lower partial grants against the same ceiling
    /// used to create the composed effective sandbox.
    pub fn from_policy_with_ceiling(
        policy: &SandboxPolicy,
        context: &cageforge_policy::PathResolutionContext,
        effective: EffectiveSandbox,
        environment: &EnvironmentSpec,
        ceiling: &PolicyCeiling,
        identity: PreflightIdentity,
    ) -> Result<Self, PreflightError> {
        let mut plan = Self::from_policy(policy, context, effective.clone(), identity)?;
        plan.narrowing = Some(NarrowingInputs {
            requested: policy.clone(),
            context: context.clone(),
            environment: environment.clone(),
            ceiling: ceiling.clone(),
            workspace_roots: effective.workspace_roots().map(<[_]>::to_vec),
        });
        Ok(plan)
    }

    /// Builds a request using the current target platform and architecture.
    pub fn from_policy_current(
        policy: &SandboxPolicy,
        context: &cageforge_policy::PathResolutionContext,
        effective: EffectiveSandbox,
        tool_id: impl Into<String>,
        tool_version: impl Into<String>,
        manifest_digest: impl Into<String>,
        config_digest: impl Into<String>,
    ) -> Result<Self, PreflightError> {
        let identity = PreflightIdentity::new(
            tool_id,
            tool_version,
            manifest_digest,
            config_digest,
            PlatformId::current()?,
            std::env::consts::ARCH,
        );
        Self::from_policy(policy, context, effective, identity)
    }

    /// Returns the descriptive request shown to a trusted host or user.
    pub fn request(&self) -> &PermissionRequest {
        &self.request
    }

    /// Adds the executable selected for this launch to the request.
    pub fn with_process_program(
        mut self,
        program: impl Into<String>,
    ) -> Result<Self, PreflightError> {
        let capabilities = self
            .request
            .capabilities()
            .clone()
            .with_child_process(ProcessCapability::new(program)?);
        self.request = PermissionRequest::new(
            self.request.tool_id(),
            self.request.tool_version(),
            self.request.manifest_digest(),
            self.request.config_digest(),
            self.request.platform(),
            self.request.architecture(),
            capabilities,
        )?
        .with_private_display(display_capability(self.effective.linux_gui()));
        Ok(self)
    }

    /// Creates a validated escalation plan for an approved relaunch.
    ///
    /// Additional filesystem and network capabilities are translated back to
    /// the same portable policy model used for the original launch. The
    /// existing policy ceiling remains in force; the trusted grant never
    /// widens that outer boundary.
    pub fn request_escalation(
        &self,
        additional: PermissionSet,
        reason: Option<&str>,
    ) -> Result<PermissionEscalationPlan, PreflightError> {
        let inputs = self
            .narrowing
            .as_ref()
            .ok_or(PreflightError::EscalationUnsupported)?;
        if !additional.child_processes().is_empty() {
            return Err(PreflightError::UnsupportedEscalationCapability(
                "child-process",
            ));
        }
        let (policy, context) = expanded_policy(&inputs.requested, &inputs.context, &additional)?;
        let mut composition =
            CompositionRequest::new(&policy, &inputs.environment, &inputs.ceiling);
        if let Some(roots) = &inputs.workspace_roots {
            composition = composition
                .with_workspace_roots(roots.clone())
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        }
        let effective =
            compose(composition).map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        let mut expanded = Self::from_policy_with_ceiling(
            &policy,
            &context,
            effective,
            &inputs.environment,
            &inputs.ceiling,
            PreflightIdentity::new(
                self.request.tool_id(),
                self.request.tool_version(),
                self.request.manifest_digest(),
                self.request.config_digest(),
                self.request.platform(),
                self.request.architecture(),
            ),
        )?;
        for process in self.request.capabilities().child_processes() {
            expanded = expanded.with_process_program(process.program())?;
        }
        let request = PermissionEscalationRequest::new(self.request.clone(), additional, reason)?;
        if expanded.request != *request.request() {
            return Err(PreflightError::Narrowing(
                "expanded policy and permission request disagree".to_owned(),
            ));
        }
        Ok(PermissionEscalationPlan {
            request,
            plan: expanded,
        })
    }

    /// Check a one-command escalation against the receiving host and its ceiling.
    pub fn authorize_expansion(
        &self,
        expansion: &PermissionEscalationPlan,
        grant: PermissionGrant,
    ) -> Result<AuthorizedPlan, PreflightError> {
        if expansion.request().base_request() != self.request() {
            return Err(PreflightError::GrantMismatch);
        }
        let checked =
            self.request_escalation(expansion.additional().clone(), expansion.reason())?;
        if checked.request() != expansion.request() {
            return Err(PreflightError::GrantMismatch);
        }
        checked.authorize(grant)
    }

    /// Authorizes the plan with a trusted grant.
    pub fn authorize(&self, grant: PermissionGrant) -> Result<AuthorizedPlan, PreflightError> {
        if !grant.matches(&self.request) {
            return Err(PreflightError::GrantMismatch);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        if !grant.is_valid_at(now) {
            return Err(PreflightError::GrantExpired);
        }
        if grant.approved().child_processes() != self.request.capabilities().child_processes() {
            return Err(PreflightError::PartialGrantUnsupported);
        }
        let effective = if grant.approved() == self.request.capabilities() {
            self.effective.clone()
        } else if let Some(inputs) = &self.narrowing {
            let policy = narrow_policy(&inputs.requested, &inputs.context, grant.approved())?;
            let mut composition =
                CompositionRequest::new(&policy, &inputs.environment, &inputs.ceiling);
            if let Some(roots) = &inputs.workspace_roots {
                composition = composition
                    .with_workspace_roots(roots.clone())
                    .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            }
            compose(composition).map_err(|error| PreflightError::Narrowing(error.to_string()))?
        } else {
            return Err(PreflightError::PartialGrantUnsupported);
        };
        Ok(AuthorizedPlan {
            effective,
            grant,
            context: self.narrowing.as_ref().map(|inputs| inputs.context.clone()),
        })
    }
}

impl PreflightIdentity {
    /// Describes the immutable host identity bound to a launch request.
    pub fn new(
        tool_id: impl Into<String>,
        tool_version: impl Into<String>,
        manifest_digest: impl Into<String>,
        config_digest: impl Into<String>,
        platform: PlatformId,
        architecture: impl Into<String>,
    ) -> Self {
        Self {
            tool_id: tool_id.into(),
            tool_version: tool_version.into(),
            manifest_digest: manifest_digest.into(),
            config_digest: config_digest.into(),
            platform,
            architecture: architecture.into(),
        }
    }
}

impl AuthorizedPlan {
    /// Returns the immutable effective sandbox for backend launch.
    pub fn effective(&self) -> &EffectiveSandbox {
        &self.effective
    }

    /// Returns the grant that authorized this plan.
    pub fn grant(&self) -> &PermissionGrant {
        &self.grant
    }

    /// Returns the runtime context used to compose this authorized plan.
    pub fn context(&self) -> Option<&cageforge_policy::PathResolutionContext> {
        self.context.as_ref()
    }
}

/// Computes the canonical SHA-256 digest used for configuration identity.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Domain selectors need all owner layers. The preflight projection adds
// them in a single batch after resolving the independent capabilities.
fn non_domain_permissions(
    policy: &SandboxPolicy,
    context: &cageforge_policy::PathResolutionContext,
) -> Result<PermissionSet, PreflightError> {
    let mut capabilities = PermissionSet::new();
    for rule in policy.filesystem().entries() {
        let operation = filesystem_operation(rule.access());
        match rule.target() {
            FilesystemTarget::Scope(selector) => {
                let paths = selector.resolve(context);
                if paths.is_empty() {
                    capabilities = capabilities.with_filesystem(FilesystemCapability::new(
                        operation,
                        format!("selector:{selector:?}"),
                    )?);
                } else {
                    for path in paths {
                        capabilities = capabilities.with_filesystem(FilesystemCapability::new(
                            operation,
                            permission_path(&path)?,
                        )?);
                    }
                }
            }
            FilesystemTarget::Glob(pattern) => {
                capabilities = capabilities.with_filesystem(FilesystemCapability::new(
                    operation,
                    format!("glob:{}", pattern.as_str()),
                )?);
            }
        }
        for selector in rule.read_only_subpaths() {
            for path in selector.resolve(context) {
                capabilities = capabilities.with_filesystem(FilesystemCapability::new(
                    FilesystemOperation::Read,
                    permission_path(&path)?,
                )?);
            }
        }
    }
    if policy.filesystem().mode() == cageforge_policy::FilesystemMode::Unrestricted {
        capabilities = capabilities.with_filesystem(FilesystemCapability::new(
            FilesystemOperation::Read,
            "filesystem://unrestricted",
        )?);
        capabilities = capabilities.with_filesystem(FilesystemCapability::new(
            FilesystemOperation::Write,
            "filesystem://unrestricted",
        )?);
    }
    for socket in policy.network().unix_sockets() {
        if socket.access() == DomainAccess::Allow {
            capabilities = capabilities.with_network(NetworkCapability::new(format!(
                "unix:{}",
                permission_path(socket.path())?
            ))?);
        }
    }
    for rule in policy.network().local_ipc() {
        if rule.access() == DomainAccess::Allow {
            let endpoint = match rule.endpoint() {
                cageforge_policy::LocalIpcEndpoint::UnixSocket(path) => {
                    format!("unix:{}", permission_path(path.as_path())?)
                }
            };
            capabilities = capabilities.with_network(NetworkCapability::new(endpoint)?);
        }
    }
    if policy.network().mode() == NetworkMode::Enabled
        && policy.network().domain_mode() == cageforge_policy::DomainMode::Enabled
    {
        capabilities = capabilities.with_network(NetworkCapability::new("network://enabled")?);
    }
    if policy.network().mode() == NetworkMode::Enabled
        && policy.network().unix_socket_mode() == cageforge_policy::UnixSocketMode::Enabled
    {
        capabilities = capabilities.with_network(NetworkCapability::new("unix://enabled")?);
    }
    if policy.network().local_network_access() == cageforge_policy::LocalNetworkAccess::Allow {
        capabilities = capabilities.with_network(NetworkCapability::new("network://local")?);
    }
    if policy.network().windows_named_pipe_mode()
        == cageforge_policy::WindowsNamedPipeMode::OsPolicy
    {
        capabilities = capabilities.with_network(NetworkCapability::new(WINDOWS_PIPE_OS_POLICY)?);
    }
    Ok(capabilities)
}

pub(crate) fn expanded_policy(
    policy: &SandboxPolicy,
    context: &cageforge_policy::PathResolutionContext,
    additional: &PermissionSet,
) -> Result<(SandboxPolicy, cageforge_policy::PathResolutionContext), PreflightError> {
    let mut filesystem = policy.filesystem().clone();
    let mut network = policy.network().clone();

    for capability in additional.filesystem() {
        match capability.operation() {
            FilesystemOperation::Read | FilesystemOperation::Write => {
                let selector = PathSelector::absolute(capability.path())
                    .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
                filesystem = filesystem
                    .with_rule(FilesystemRule::new(
                        selector,
                        match capability.operation() {
                            FilesystemOperation::Read => Access::Read,
                            FilesystemOperation::Write => Access::ReadWrite,
                            _ => {
                                return Err(PreflightError::UnsupportedEscalationCapability(
                                    "invalid filesystem operation",
                                ));
                            }
                        },
                    ))
                    .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            }
            FilesystemOperation::Deny => {
                return Err(PreflightError::UnsupportedEscalationCapability(
                    "deny-only filesystem rule",
                ));
            }
        }
    }

    let mut additions = Vec::new();
    for capability in additional.network() {
        let endpoint = capability.endpoint();
        if endpoint.starts_with("pipe:") {
            return Err(PreflightError::UnsupportedEscalationCapability(
                "Windows named-pipe endpoint",
            ));
        }
        if endpoint == WINDOWS_PIPE_OS_POLICY
            || endpoint.starts_with("network://")
            || endpoint.starts_with("unix://")
        {
            return Err(PreflightError::UnsupportedEscalationCapability(
                "unrestricted network sentinel",
            ));
        }
        if let Some(path) = endpoint.strip_prefix("unix:") {
            let endpoint = LocalIpcEndpoint::unix_socket(path)
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            network = network
                .with_local_ipc(endpoint, DomainAccess::Allow)
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        } else {
            if network.mode() == NetworkMode::External {
                return Err(PreflightError::UnsupportedEscalationCapability(
                    "network on externally enforced policy",
                ));
            }
            let rule = DomainRule::new(endpoint, DomainAccess::Allow)
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            if rule.ip_prefix().is_none() {
                NetworkPolicy::disabled()
                    .decision_for_domain(rule.host())
                    .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            }
            additions.push(rule);
        }
    }
    if !additions.is_empty() {
        let opening = network.mode() == NetworkMode::Disabled
            || network.domain_mode() == DomainMode::Disabled;
        let mut rules: Vec<_> = network
            .domains()
            .iter()
            .filter(|r| !opening || r.access() == DomainAccess::Deny)
            .cloned()
            .collect();
        rules.extend(additions);
        network = if opening {
            crate::network_ranges::switch_ip_mode(&network, rules, false)
        } else {
            network.with_domain_rules(rules)
        }
        .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
    }

    let policy = SandboxPolicy::new(filesystem, network).with_linux_gui(policy.linux_gui());
    // An approval can add project paths, but it must preserve the same
    // read-only system roots and volume boundary as the initial request.
    let context = crate::runtime::checked_context(&policy, context.clone(), true)
        .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
    Ok((policy, context))
}

pub(crate) fn narrow_policy(
    policy: &SandboxPolicy,
    context: &cageforge_policy::PathResolutionContext,
    approved: &PermissionSet,
) -> Result<SandboxPolicy, PreflightError> {
    Ok(SandboxPolicy::new(
        narrow_filesystem(policy, context, approved)?,
        narrow_network(policy, approved)?,
    )
    .with_linux_gui(policy.linux_gui()))
}

fn narrow_filesystem(
    policy: &SandboxPolicy,
    context: &cageforge_policy::PathResolutionContext,
    approved: &PermissionSet,
) -> Result<FilesystemPolicy, PreflightError> {
    let original = policy.filesystem();
    match original.mode() {
        FilesystemMode::External => Ok(FilesystemPolicy::external()),
        FilesystemMode::Unrestricted => {
            let read =
                FilesystemCapability::new(FilesystemOperation::Read, "filesystem://unrestricted")?;
            let write =
                FilesystemCapability::new(FilesystemOperation::Write, "filesystem://unrestricted")?;
            if approved.filesystem().contains(&read) && approved.filesystem().contains(&write) {
                Ok(FilesystemPolicy::unrestricted())
            } else {
                Err(PreflightError::Narrowing(
                    "unrestricted filesystem access requires an explicit full grant".to_owned(),
                ))
            }
        }
        FilesystemMode::Restricted => {
            let mut entries = Vec::new();
            for rule in original.entries() {
                match rule.target() {
                    FilesystemTarget::Glob(_) => {
                        if rule.access() == Access::Deny {
                            entries.push(rule.clone());
                        }
                    }
                    FilesystemTarget::Scope(selector) => {
                        // A private directory gets its name after approval. Keep the
                        // original selector only if the host approved this capability.
                        if selector.is_tmpdir_scope()
                            && context.temp() == crate::Temp::Private
                            && context.tmpdir().is_none()
                        {
                            let operation = filesystem_operation(rule.access());
                            let capability = FilesystemCapability::new(
                                operation,
                                format!("selector:{selector:?}"),
                            )?;
                            if operation == FilesystemOperation::Deny
                                || approved.filesystem().contains(&capability)
                            {
                                entries.push(rule.clone());
                            }
                            continue;
                        }
                        for path in selector.resolve(context) {
                            let operation = filesystem_operation(rule.access());
                            let capability =
                                FilesystemCapability::new(operation, permission_path(&path)?)?;
                            if operation != FilesystemOperation::Deny
                                && !approved.filesystem().contains(&capability)
                            {
                                continue;
                            }
                            let mut narrowed = FilesystemRule::new(
                                cageforge_policy::PathSelector::absolute(path).map_err(
                                    |error| PreflightError::Narrowing(error.to_string()),
                                )?,
                                rule.access(),
                            )
                            .with_missing_path_behavior(rule.missing_path_behavior());
                            for subpath in rule.read_only_subpaths() {
                                for subpath in subpath.resolve(context) {
                                    narrowed = narrowed
                                        .with_read_only_subpath(
                                            cageforge_policy::PathSelector::absolute(subpath)
                                                .map_err(|error| {
                                                    PreflightError::Narrowing(error.to_string())
                                                })?,
                                        )
                                        .map_err(|error| {
                                            PreflightError::Narrowing(error.to_string())
                                        })?;
                                }
                            }
                            entries.push(narrowed);
                        }
                    }
                }
            }
            let mut narrowed = FilesystemPolicy::restricted(entries);
            if let Some(max_depth) = original.glob_scan_max_depth() {
                narrowed = narrowed
                    .with_glob_scan_max_depth(max_depth)
                    .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
            }
            if !original
                .protected_relative_paths()
                .iter()
                .any(|path| path == Path::new(".git"))
            {
                narrowed = narrowed.dangerously_allow_git_write();
            }
            for path in original.protected_relative_paths() {
                if path != Path::new(".git") {
                    narrowed = narrowed
                        .with_additional_protected_relative_path(path.clone())
                        .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
                }
            }
            // Removing a read rule under a writable parent could reveal
            // the broader rule. Verify every boundary of the original policy.
            for rule in original.entries() {
                let FilesystemTarget::Scope(selector) = rule.target() else {
                    continue;
                };
                for boundary in std::iter::once(selector).chain(rule.read_only_subpaths()) {
                    for path in boundary.resolve(context) {
                        let decision = |policy: &FilesystemPolicy| {
                            policy
                                .access_for_path(&path, context)
                                .map_err(|error| PreflightError::Narrowing(error.to_string()))
                        };
                        if decision(&narrowed)? == crate::FilesystemDecision::Write
                            && decision(original)? != crate::FilesystemDecision::Write
                        {
                            return Err(PreflightError::Narrowing(
                                "keep read-only exclusions below writable paths".to_owned(),
                            ));
                        }
                    }
                }
            }
            Ok(narrowed)
        }
    }
}

fn narrow_network(
    policy: &SandboxPolicy,
    approved: &PermissionSet,
) -> Result<NetworkPolicy, PreflightError> {
    let original = policy.network();
    let mut narrowed = match original.mode() {
        NetworkMode::Disabled => NetworkPolicy::disabled(),
        NetworkMode::External => NetworkPolicy::external(),
        NetworkMode::Enabled => {
            let full_network = network_approved(approved, "network://enabled")?;
            let full_unix = network_approved(approved, "unix://enabled")?;
            let full_local = network_approved(approved, "network://local")?;
            let narrowed = NetworkPolicy::enabled()
                .with_domain_mode(if full_network {
                    original.domain_mode()
                } else if original.domain_mode() == DomainMode::Enabled {
                    DomainMode::Restricted
                } else {
                    original.domain_mode()
                })
                .with_unix_socket_mode(if full_unix {
                    original.unix_socket_mode()
                } else if original.unix_socket_mode() == UnixSocketMode::Enabled {
                    UnixSocketMode::Restricted
                } else {
                    original.unix_socket_mode()
                })
                .with_local_network_access(if full_local {
                    original.local_network_access()
                } else {
                    LocalNetworkAccess::Deny
                });
            let rules = permissions::narrow_domains(
                original,
                approved,
                full_network,
                narrowed.local_network_access(),
            )?;
            narrowed
                .with_domain_rules(rules)
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?
        }
    };
    let full_unix =
        original.mode() == NetworkMode::Enabled && network_approved(approved, "unix://enabled")?;
    if original.mode() == NetworkMode::Disabled
        && original.unix_socket_mode() == UnixSocketMode::Restricted
    {
        narrowed = narrowed.with_unix_socket_mode(UnixSocketMode::Restricted);
    }
    for rule in original.unix_sockets() {
        let endpoint = format!("unix:{}", permission_path(rule.path())?);
        let approved_rule = network_approved(approved, &endpoint)?;
        if rule.access() == DomainAccess::Deny || full_unix || approved_rule {
            narrowed = narrowed
                .with_unix_socket(rule.path().to_path_buf(), rule.access())
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        }
    }
    for rule in original.local_ipc() {
        let endpoint = match rule.endpoint() {
            cageforge_policy::LocalIpcEndpoint::UnixSocket(path) => {
                format!("unix:{}", permission_path(path.as_path())?)
            }
        };
        if rule.access() == DomainAccess::Deny || network_approved(approved, &endpoint)? {
            narrowed = narrowed
                .with_local_ipc(rule.endpoint().clone(), rule.access())
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        }
    }
    if network_approved(approved, WINDOWS_PIPE_OS_POLICY)? {
        narrowed = narrowed
            .with_windows_named_pipe_mode(original.windows_named_pipe_mode())
            .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
    }
    Ok(narrowed.with_network_limits(original.network_limits()))
}

fn network_approved(approved: &PermissionSet, endpoint: &str) -> Result<bool, PreflightError> {
    Ok(approved
        .network()
        .binary_search_by(|capability| capability.endpoint().cmp(endpoint))
        .is_ok())
}

fn filesystem_operation(access: Access) -> FilesystemOperation {
    match access {
        Access::Read => FilesystemOperation::Read,
        Access::ReadWrite => FilesystemOperation::Write,
        Access::Deny => FilesystemOperation::Deny,
    }
}

fn permission_path(path: &Path) -> Result<&str, PreflightError> {
    path.to_str().ok_or(PreflightError::PathEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cageforge_permissions::{FilesystemCapability, FilesystemOperation};
    use cageforge_permissions::{GrantAuthority, PermissionScope};
    use cageforge_policy::{
        FilesystemDecision, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathSelector,
    };
    use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
    use std::path::PathBuf;

    fn test_absolute_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cageforge-preflight-{name}"))
    }

    #[test]
    fn approved_expansion_keeps_system_paths_read_only_and_rejects_volume_roots() {
        let system = test_absolute_path("runtime");
        let root = system.ancestors().last().unwrap().to_owned();
        let context = cageforge_policy::PathResolutionContext::new()
            .with_minimal_path(&system)
            .unwrap();
        for (operation, path) in [
            (FilesystemOperation::Write, system.join("bin")),
            (
                FilesystemOperation::Write,
                system.parent().unwrap().to_owned(),
            ),
            (FilesystemOperation::Read, root),
        ] {
            let additional = PermissionSet::new().with_filesystem(
                FilesystemCapability::new(operation, path.to_string_lossy().into_owned()).unwrap(),
            );
            assert!(expanded_policy(&SandboxPolicy::workspace(), &context, &additional).is_err());
        }
    }

    #[test]
    fn authorization_requires_the_exact_request() {
        let tool_path = test_absolute_path("tool");
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([FilesystemRule::new(
                PathSelector::absolute(tool_path).unwrap(),
                Access::Read,
            )]),
            NetworkPolicy::disabled(),
        );
        let context = cageforge_policy::PathResolutionContext::new();
        let ceiling = PolicyCeiling::new(policy.clone(), Default::default());
        let effective = compose(CompositionRequest::new(
            &policy,
            &Default::default(),
            &ceiling,
        ))
        .unwrap();
        let plan = PreflightPlan::from_policy(
            &policy,
            &context,
            effective,
            PreflightIdentity::new(
                "tool",
                "1",
                "a".repeat(64),
                "b".repeat(64),
                PlatformId::Linux,
                "x86_64",
            ),
        )
        .unwrap();
        let grant = GrantAuthority::new()
            .approve(plan.request(), PermissionScope::Session)
            .unwrap();
        assert!(plan.authorize(grant).is_ok());
    }

    #[test]
    fn macos_runtime_access_uses_the_same_read_grant_as_other_files() {
        let runtime_root = test_absolute_path("runtime-root");
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([FilesystemRule::new(
                PathSelector::absolute(runtime_root.clone()).unwrap(),
                Access::Read,
            )]),
            NetworkPolicy::disabled(),
        );
        let context = cageforge_policy::PathResolutionContext::new();
        let environment = EnvironmentSpec::default();
        let ceiling = PolicyCeiling::new(policy.clone(), environment.clone());
        let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling)).unwrap();
        let plan = PreflightPlan::from_policy_with_ceiling(
            &policy,
            &context,
            effective,
            &environment,
            &ceiling,
            PreflightIdentity::new(
                "tool",
                "1",
                "a".repeat(64),
                "b".repeat(64),
                PlatformId::Macos,
                "arm64",
            ),
        )
        .unwrap();
        let read = FilesystemCapability::new(
            FilesystemOperation::Read,
            runtime_root.to_string_lossy().into_owned(),
        )
        .unwrap();
        assert_eq!(plan.request().capabilities().filesystem().len(), 1);
        assert!(plan.request().capabilities().filesystem().contains(&read));
        let grant = GrantAuthority::new()
            .approve(plan.request(), PermissionScope::Session)
            .unwrap();
        plan.authorize(grant).unwrap();
    }

    #[test]
    fn binding_a_raw_preflight_uses_the_effective_display_even_for_identical_host_digests() {
        use crate::{DisplayCapability as Display, LinuxGuiMode as Mode};
        let path = test_absolute_path("read");
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([FilesystemRule::new(
                PathSelector::absolute(&path).unwrap(),
                Access::Read,
            )]),
            NetworkPolicy::disabled(),
        );
        let env = EnvironmentSpec::default();
        let limit = PolicyCeiling::new(SandboxPolicy::full_access(), env.clone());
        let ctx = crate::PathResolutionContext::new();
        let build = |mode| {
            let policy = policy.clone().with_linux_gui(mode);
            let effective = compose(CompositionRequest::new(&policy, &env, &limit)).unwrap();
            PreflightPlan::from_policy_with_ceiling(
                &policy,
                &ctx,
                effective,
                &env,
                &limit,
                PreflightIdentity::new(
                    "tool",
                    "1",
                    "a".repeat(64),
                    "b".repeat(64),
                    PlatformId::Linux,
                    "x86_64",
                ),
            )
            .unwrap()
        };
        let host = GrantAuthority::new();
        let original = build(Mode::Disabled);
        let old = host
            .approve(original.request(), PermissionScope::Launch)
            .unwrap();
        for mode in [Mode::Wayland, Mode::X11, Mode::Auto] {
            let plan = build(mode);
            let raw = PreflightPlan::new(
                original
                    .request()
                    .clone()
                    .with_private_display(Some(Display::X11)),
                plan.effective.clone(),
            );
            assert_eq!(raw.request(), plan.request());
            assert!(matches!(
                raw.authorize(old.clone()),
                Err(PreflightError::GrantMismatch)
            ));
            let reviewed = plan.with_process_program("app").unwrap();
            assert_eq!(
                reviewed.request().private_display(),
                display_capability(mode)
            );
            let selected =
                PermissionSet::new().with_child_process(ProcessCapability::new("app").unwrap());
            let grant = host
                .approve(
                    reviewed.request().narrow(selected).unwrap(),
                    PermissionScope::Launch,
                )
                .unwrap();
            let approved = reviewed.authorize(grant).unwrap();
            assert_eq!(approved.effective().linux_gui(), mode);
            // Escalation checks the local runtime even for a Linux preflight identity.
            let escalation = reviewed.request_escalation(
                PermissionSet::new()
                    .with_network(NetworkCapability::new("example.org:443").unwrap()),
                None,
            );
            #[cfg(not(target_os = "linux"))]
            assert!(matches!(
                escalation,
                Err(PreflightError::Narrowing(message))
                    if message == crate::RuntimeInputError::UnsupportedLinuxGui.to_string()
            ));
            #[cfg(target_os = "linux")]
            {
                let escalation = escalation.unwrap();
                let expanded = escalation.request().request();
                assert_eq!(expanded.private_display(), display_capability(mode));
                assert!(escalation.authorize(approved.grant().clone()).is_err());
                let grant = host.approve(expanded, PermissionScope::Launch).unwrap();
                let network = escalation.authorize(grant).unwrap();
                assert_eq!(network.effective().linux_gui(), mode);
            }
        }
    }

    #[test]
    fn a_partial_grant_narrows_the_effective_filesystem_policy() {
        let approved_path = test_absolute_path("approved");
        let denied_path = test_absolute_path("denied");
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(
                    PathSelector::absolute(approved_path.clone()).unwrap(),
                    Access::Read,
                ),
                FilesystemRule::new(
                    PathSelector::absolute(denied_path.clone()).unwrap(),
                    Access::Read,
                ),
            ]),
            NetworkPolicy::disabled(),
        );
        let context = cageforge_policy::PathResolutionContext::new();
        let environment = EnvironmentSpec::default();
        let ceiling = PolicyCeiling::new(policy.clone(), environment.clone());
        let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling)).unwrap();
        let plan = PreflightPlan::from_policy_with_ceiling(
            &policy,
            &context,
            effective,
            &environment,
            &ceiling,
            PreflightIdentity::new(
                "tool",
                "1",
                "a".repeat(64),
                "b".repeat(64),
                PlatformId::Linux,
                "x86_64",
            ),
        )
        .unwrap();
        let approved = PermissionSet::new().with_filesystem(
            FilesystemCapability::new(
                FilesystemOperation::Read,
                approved_path.to_string_lossy().into_owned(),
            )
            .unwrap(),
        );
        let grant = GrantAuthority::new()
            .approve(
                plan.request().narrow(approved).unwrap(),
                PermissionScope::Session,
            )
            .unwrap();
        let authorized = plan.authorize(grant).unwrap();
        let context = authorized.effective().path_context(&context).unwrap();
        assert_eq!(
            authorized
                .effective()
                .filesystem()
                .access_for_path(&approved_path, &context)
                .unwrap(),
            FilesystemDecision::Read
        );
        assert_eq!(
            authorized
                .effective()
                .filesystem()
                .access_for_path(&denied_path, &context)
                .unwrap(),
            FilesystemDecision::Deny
        );
    }

    #[test]
    fn escalation_composes_an_additional_filesystem_capability_for_relaunch() {
        let base_path = test_absolute_path("escalation-base");
        let additional_path = test_absolute_path("escalation-additional");
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([FilesystemRule::new(
                PathSelector::absolute(base_path.clone()).unwrap(),
                Access::Read,
            )]),
            NetworkPolicy::disabled(),
        );
        let context = cageforge_policy::PathResolutionContext::new();
        let environment = EnvironmentSpec::default();
        let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), environment.clone());
        let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling)).unwrap();
        let plan = PreflightPlan::from_policy_with_ceiling(
            &policy,
            &context,
            effective,
            &environment,
            &ceiling,
            PreflightIdentity::new(
                "tool",
                "1",
                "a".repeat(64),
                "b".repeat(64),
                PlatformId::Linux,
                "x86_64",
            ),
        )
        .unwrap();
        let additional = PermissionSet::new().with_filesystem(
            FilesystemCapability::new(
                FilesystemOperation::Read,
                additional_path.to_string_lossy().into_owned(),
            )
            .unwrap(),
        );
        let escalation = plan
            .request_escalation(additional.clone(), Some("read an approved input"))
            .unwrap();
        let grant = GrantAuthority::new()
            .approve(
                escalation.request().narrow(additional).unwrap(),
                PermissionScope::Launch,
            )
            .unwrap();
        let authorized = escalation.authorize(grant).unwrap();
        let context = authorized.effective().path_context(&context).unwrap();
        assert_eq!(
            authorized
                .effective()
                .filesystem()
                .access_for_path(&additional_path, &context)
                .unwrap(),
            FilesystemDecision::Read
        );
        assert_eq!(
            authorized
                .effective()
                .filesystem()
                .access_for_path(&base_path, &context)
                .unwrap(),
            FilesystemDecision::Read
        );
    }

    #[test]
    fn windows_pipe_authority_is_bound_to_the_approved_permission_set() {
        use cageforge_policy::WindowsNamedPipeMode::{OsPolicy, Strict};
        let context = cageforge_policy::PathResolutionContext::new();
        let policy = SandboxPolicy::workspace()
            .with_windows_named_pipe_mode(OsPolicy)
            .unwrap();
        let capabilities = non_domain_permissions(&policy, &context).unwrap();
        assert_eq!(
            narrow_network(&policy, &capabilities)
                .unwrap()
                .windows_named_pipe_mode(),
            OsPolicy
        );
        assert_eq!(
            narrow_network(&policy, &PermissionSet::new())
                .unwrap()
                .windows_named_pipe_mode(),
            Strict
        );
        assert!(expanded_policy(&SandboxPolicy::workspace(), &context, &capabilities).is_err());
    }
}
