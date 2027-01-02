// SPDX-License-Identifier: Apache-2.0

//! The pure [`crate::compose`] operation and effective decision queries.
//!
//! This module joins the public request and ceiling models. It does not own
//! configuration parsing or native capability detection; those remain in the
//! `cageforge-config` crate and the backend integration respectively.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use cageforge_policy::{
    Access, ConnectionAuthorization, FilesystemDecision, FilesystemMode, NetworkDecision,
    NetworkMode, PathSelector, ResolvedNetworkTarget,
};

use crate::context::{ContextIdentity, EffectivePathContext};
use crate::environment::EffectiveEnvironment;
use crate::error::{CompositionBoundary, CompositionError};
use crate::filesystem::EffectiveFilesystemPolicy;
use crate::model::{
    CompositionRequest, EffectiveNetworkPolicy, EffectiveSandbox, normalize_roots, root_is_within,
};
use crate::ownership::ExternalOwner;

struct ComposedWorkspaceRoots {
    selected: Option<Vec<PathBuf>>,
    limit: Option<Vec<PathBuf>>,
}

trait EnforcementMode {
    fn delegates_enforcement(self) -> bool;
}

impl EffectiveFilesystemPolicy {
    /// Evaluates a symbolic filesystem selector against all policies.
    ///
    /// The selector is resolved only through the effective runtime context.
    /// This prevents a workspace-root ceiling from being replaced by a broader
    /// caller-owned context. A selector that resolves to no paths is denied;
    /// external enforcement remains external without requiring local paths.
    pub fn access_for(
        &self,
        selector: &PathSelector,
        context: &EffectivePathContext,
    ) -> Result<FilesystemDecision, CompositionError> {
        if !self.owns_context(context) {
            return Err(CompositionError::PathContextMismatch);
        }
        if self
            .layers
            .iter()
            .all(|policy| policy.mode() == FilesystemMode::External)
        {
            return Ok(FilesystemDecision::ExternallyEnforced);
        }

        let mut result = None;
        for path in context.resolve(selector) {
            let decision = self.access_for_path(&path, context)?;
            result = Some(match result {
                Some(previous) => combine_filesystem_decisions(previous, decision),
                None => decision,
            });
        }
        Ok(result.unwrap_or(FilesystemDecision::Deny))
    }

    /// Evaluates a concrete filesystem path against all policies.
    pub fn access_for_path(
        &self,
        path: &Path,
        context: &EffectivePathContext,
    ) -> Result<FilesystemDecision, CompositionError> {
        if !self.owns_context(context) {
            return Err(CompositionError::PathContextMismatch);
        }
        let mut result = None;
        for policy in self.layers.iter() {
            let decision = policy
                .access_for_path(path, context.raw())
                .map_err(|source| CompositionError::PolicyEvaluation {
                    boundary: CompositionBoundary::Filesystem,
                    source,
                })?;
            result = Some(match result {
                Some(previous) => combine_filesystem_decisions(previous, decision),
                None => decision,
            });
        }
        Ok(result.unwrap_or(FilesystemDecision::Deny))
    }
}

impl EffectiveNetworkPolicy {
    /// Evaluates a domain against all policies.
    pub fn decision_for_domain(&self, domain: &str) -> Result<NetworkDecision, CompositionError> {
        self.evaluate(
            |policy| policy.decision_for_domain(domain),
            combine_network_decisions,
            NetworkDecision::Deny,
        )
    }

    /// Evaluates a domain and all addresses resolved for it against all
    /// policies without authorizing a later connection.
    pub fn decision_for_domain_with_resolved_ips(
        &self,
        domain: &str,
        resolved_ips: &[IpAddr],
    ) -> Result<NetworkDecision, CompositionError> {
        self.evaluate(
            |policy| policy.decision_for_domain_with_resolved_ips(domain, resolved_ips),
            combine_network_decisions,
            NetworkDecision::Deny,
        )
    }

    /// Authorizes the exact socket address a backend is about to connect to.
    ///
    /// The returned allowed value contains the address that passed all
    /// policies and belongs to the target's resolution snapshot. Backends
    /// must connect using that value and must not resolve the hostname again.
    pub fn authorize_connection(
        &self,
        target: &ResolvedNetworkTarget,
        connected: SocketAddr,
    ) -> Result<ConnectionAuthorization, CompositionError> {
        self.evaluate(
            |policy| policy.authorize_connection(target, connected),
            combine_connection_authorizations,
            ConnectionAuthorization::Denied,
        )
    }

    /// Validate all DNS answers once per layer, then intersect authority for
    /// each exact address as the connector retries. A snapshot is single-port.
    pub fn authorize_candidates<'a>(
        &self,
        target: &'a ResolvedNetworkTarget,
        port: u16,
    ) -> Result<impl ExactSizeIterator<Item = ConnectionAuthorization> + use<'a>, CompositionError>
    {
        let mut checks = self
            .layers
            .iter()
            .map(|policy| {
                policy.authorize_candidates(target, port).map_err(|source| {
                    CompositionError::PolicyEvaluation {
                        boundary: CompositionBoundary::Network,
                        source,
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((0..target.addresses().len()).map(move |_| {
            checks
                .iter_mut()
                .map(|layer| layer.next().unwrap_or(ConnectionAuthorization::Denied))
                .reduce(combine_connection_authorizations)
                .unwrap_or(ConnectionAuthorization::Denied)
        }))
    }

    /// Evaluates a Unix socket against all policies.
    pub fn decision_for_unix_socket(
        &self,
        socket: &Path,
    ) -> Result<NetworkDecision, CompositionError> {
        self.evaluate(
            |policy| policy.decision_for_unix_socket(socket),
            combine_network_decisions,
            NetworkDecision::Deny,
        )
    }

    fn evaluate<T>(
        &self,
        evaluate: impl Fn(&cageforge_policy::NetworkPolicy) -> Result<T, cageforge_policy::PolicyError>,
        combine: impl Fn(T, T) -> T,
        denied: T,
    ) -> Result<T, CompositionError> {
        let mut result = None;
        for policy in self.layers.iter() {
            let decision =
                evaluate(policy).map_err(|source| CompositionError::PolicyEvaluation {
                    boundary: CompositionBoundary::Network,
                    source,
                })?;
            result = Some(match result {
                Some(previous) => combine(previous, decision),
                None => decision,
            });
        }
        Ok(result.unwrap_or(denied))
    }
}

impl EnforcementMode for FilesystemMode {
    fn delegates_enforcement(self) -> bool {
        self == Self::External
    }
}

impl EnforcementMode for NetworkMode {
    fn delegates_enforcement(self) -> bool {
        self == Self::External
    }
}

/// Computes a safe effective sandbox from a requested policy and a ceiling.
///
/// Every filesystem and network decision must be permitted by all inputs.
/// The environment is narrowed in sequence and the inherited base is reduced
/// to the least permissive choice. An external owner can only be composed with
/// another external owner; silently combining external and local ownership
/// would make the enforcement boundary ambiguous.
pub fn compose(request: CompositionRequest<'_>) -> Result<EffectiveSandbox, CompositionError> {
    let requested_policy = request
        .requested_policy
        .normalized()
        .map_err(|source| CompositionError::InvalidRequestedPolicy { source })?;
    let mut filesystem = vec![requested_policy.filesystem().clone()];
    let mut network = vec![requested_policy.network().clone()];
    let mut environment = Vec::with_capacity(request.ceiling.layers.len());
    for layer in &request.ceiling.layers {
        let ceiling_policy = layer
            .policy
            .normalized()
            .map_err(|source| CompositionError::InvalidCeiling { source })?;
        validate_ownership(
            requested_policy.filesystem().mode(),
            ceiling_policy.filesystem().mode(),
            CompositionBoundary::Filesystem,
        )?;
        validate_ownership(
            requested_policy.network().mode(),
            ceiling_policy.network().mode(),
            CompositionBoundary::Network,
        )?;
        validate_external_owner(
            requested_policy.filesystem().mode() == FilesystemMode::External,
            request.external_owner.as_ref(),
            layer.external_owner.as_ref(),
            CompositionBoundary::Filesystem,
        )?;
        validate_external_owner(
            requested_policy.network().mode() == NetworkMode::External,
            request.external_owner.as_ref(),
            layer.external_owner.as_ref(),
            CompositionBoundary::Network,
        )?;
        if requested_policy.filesystem().mode() != FilesystemMode::External
            && requested_policy.network().mode() != NetworkMode::External
            && (request.external_owner.is_some() || layer.external_owner.as_ref().is_some())
        {
            return Err(CompositionError::UnexpectedExternalOwner {
                boundary: CompositionBoundary::Filesystem,
            });
        }

        filesystem.push(ceiling_policy.filesystem().clone());
        network.push(ceiling_policy.network().clone());
        environment.push(layer.environment.clone());
    }
    let workspace_roots = compose_workspace_roots(
        request.requested_workspace_roots.as_deref(),
        request.ceiling.workspace_roots(),
    )?;
    let context_identity = ContextIdentity::new();

    let network = EffectiveNetworkPolicy {
        layers: network.into(),
        meter: None,
    };
    let requirements = network.requirements();
    if network.network_limits() != cageforge_policy::NetworkLimits::UNLIMITED
        && requirements.mode() != NetworkMode::Disabled
        && !requirements.requires_proxy()
    {
        return Err(CompositionError::NetworkLimitsRequireProxy);
    }
    Ok(EffectiveSandbox::new(
        EffectiveFilesystemPolicy::new(filesystem, context_identity),
        network,
        EffectiveEnvironment::new(request.requested_environment.clone(), environment),
        workspace_roots.selected,
        workspace_roots.limit,
        request
            .ceiling
            .check_temp(cageforge_policy::Temp::Private)
            .is_ok(),
        requested_policy.linux_gui(),
    ))
}

fn validate_ownership(
    requested: impl EnforcementMode,
    ceiling: impl EnforcementMode,
    boundary: CompositionBoundary,
) -> Result<(), CompositionError> {
    if requested.delegates_enforcement() != ceiling.delegates_enforcement() {
        return Err(CompositionError::EnforcementOwnershipConflict { boundary });
    }
    Ok(())
}

fn validate_external_owner(
    external: bool,
    requested_owner: Option<&ExternalOwner>,
    ceiling_owner: Option<&ExternalOwner>,
    boundary: CompositionBoundary,
) -> Result<(), CompositionError> {
    if external && (requested_owner != ceiling_owner || requested_owner.is_none()) {
        return Err(CompositionError::ExternalOwnerMismatch { boundary });
    }
    Ok(())
}

fn combine_filesystem_decisions(
    requested: FilesystemDecision,
    ceiling: FilesystemDecision,
) -> FilesystemDecision {
    match (requested, ceiling) {
        (FilesystemDecision::ExternallyEnforced, FilesystemDecision::ExternallyEnforced) => {
            FilesystemDecision::ExternallyEnforced
        }
        (FilesystemDecision::ExternallyEnforced, _)
        | (_, FilesystemDecision::ExternallyEnforced) => FilesystemDecision::Deny,
        (left, right) => match (left.as_access_mode(), right.as_access_mode()) {
            (Some(left), Some(right)) => Access::most_restrictive(left, right).into(),
            _ => FilesystemDecision::Deny,
        },
    }
}

fn combine_network_decisions(
    requested: NetworkDecision,
    ceiling: NetworkDecision,
) -> NetworkDecision {
    match (requested, ceiling) {
        (NetworkDecision::ExternallyEnforced, NetworkDecision::ExternallyEnforced) => {
            NetworkDecision::ExternallyEnforced
        }
        (NetworkDecision::ExternallyEnforced, _) | (_, NetworkDecision::ExternallyEnforced) => {
            NetworkDecision::Deny
        }
        (NetworkDecision::Allow, NetworkDecision::Allow) => NetworkDecision::Allow,
        _ => NetworkDecision::Deny,
    }
}

fn combine_connection_authorizations(
    requested: ConnectionAuthorization,
    ceiling: ConnectionAuthorization,
) -> ConnectionAuthorization {
    match (requested, ceiling) {
        (ConnectionAuthorization::Allowed(requested), ConnectionAuthorization::Allowed(_)) => {
            ConnectionAuthorization::Allowed(requested)
        }
        (
            ConnectionAuthorization::ExternallyEnforced,
            ConnectionAuthorization::ExternallyEnforced,
        ) => ConnectionAuthorization::ExternallyEnforced,
        _ => ConnectionAuthorization::Denied,
    }
}

fn compose_workspace_roots(
    requested_roots: Option<&[PathBuf]>,
    ceiling_roots: Option<&[PathBuf]>,
) -> Result<ComposedWorkspaceRoots, CompositionError> {
    let requested_roots = requested_roots
        .map(|roots| normalize_roots(roots.iter().cloned()))
        .transpose()?;
    let ceiling_roots = ceiling_roots
        .map(|roots| normalize_roots(roots.iter().cloned()))
        .transpose()?;

    match (requested_roots, ceiling_roots) {
        (Some(requested), Some(ceiling)) => {
            for root in &requested {
                if !root_is_within(root, &ceiling) {
                    return Err(CompositionError::WorkspaceRootNotGranted { path: root.clone() });
                }
            }
            Ok(ComposedWorkspaceRoots {
                selected: Some(requested),
                limit: Some(ceiling),
            })
        }
        (Some(requested), None) => Ok(ComposedWorkspaceRoots {
            selected: Some(requested),
            limit: None,
        }),
        (None, Some(ceiling)) => Ok(ComposedWorkspaceRoots {
            selected: None,
            limit: Some(ceiling),
        }),
        (None, None) => Ok(ComposedWorkspaceRoots {
            selected: None,
            limit: None,
        }),
    }
}
