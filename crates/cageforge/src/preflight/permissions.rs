// SPDX-License-Identifier: Apache-2.0

//! Describe each boundary in the composed policy, including rules from
//! the owner. Preflight and session review must show the same permissions.

use crate::network_ranges::{Span, boundaries, groups, prefix};
use crate::{NetworkCapability, NetworkDecision, PreflightError, RunError};
use cageforge_permissions::{FilesystemOperation, PermissionSet};
use cageforge_policy::{
    DomainAccess, DomainMode, DomainRule, FilesystemDecision, FilesystemMode, FilesystemTarget,
    NetworkMode, NetworkPolicy, PathResolutionContext, SandboxPolicy,
};
use cageforge_policy_compose::{EffectiveNetworkPolicy, EffectiveSandbox};
use std::path::Path;

pub(crate) fn resolved_permissions(
    policy: &SandboxPolicy,
    context: &PathResolutionContext,
    effective: &EffectiveSandbox,
) -> Result<PermissionSet, PreflightError> {
    let ctx = effective
        .path_context(context)
        .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
    let mut set = PermissionSet::new();
    let declared = super::non_domain_permissions(policy, context)?;
    let mut paths = std::collections::BTreeSet::new();
    for layer in effective.filesystem().lowering().layers() {
        for rule in layer.entries() {
            match rule.target() {
                FilesystemTarget::Scope(scope) => paths.extend(ctx.resolve(scope)),
                FilesystemTarget::Glob(pattern) => {
                    set = set.with_filesystem(crate::FilesystemCapability::new(
                        FilesystemOperation::Deny,
                        format!("glob:{}", pattern.as_str()),
                    )?);
                }
            }
            for subpath in rule.read_only_subpaths() {
                paths.extend(ctx.resolve(subpath));
            }
        }
    }
    for path in paths {
        let access = effective
            .filesystem()
            .access_for_path(&path, &ctx)
            .map_err(|error| PreflightError::Narrowing(error.to_string()))?;
        let op = match access {
            FilesystemDecision::Write => FilesystemOperation::Write,
            FilesystemDecision::Read => FilesystemOperation::Read,
            FilesystemDecision::Deny => FilesystemOperation::Deny,
            FilesystemDecision::ExternallyEnforced => continue,
        };
        set = set.with_filesystem(crate::FilesystemCapability::new(
            op,
            super::permission_path(&path)?,
        )?);
    }
    for cap in declared.filesystem() {
        if cap.path().starts_with("selector:")
            || (cap.path() == "filesystem://unrestricted"
                && effective.filesystem().requirements().mode() == FilesystemMode::Unrestricted)
        {
            set = set.with_filesystem(cap.clone());
        }
    }
    let net = effective.network();
    let layers = net.lowering();
    let mut network =
        Vec::with_capacity(policy.network().domains().len() + declared.network().len());
    for cap in declared.network() {
        let endpoint = cap.endpoint();
        let allowed = if endpoint == "network://enabled" {
            layers
                .layers()
                .all(|l| l.mode() == NetworkMode::Enabled && l.domain_mode() == DomainMode::Enabled)
        } else if endpoint == "network://local" {
            layers.layers().all(|l| {
                l.mode() == NetworkMode::Enabled
                    && l.local_network_access() == crate::LocalNetworkAccess::Allow
            })
        } else if endpoint == "unix://enabled" {
            layers
                .layers()
                .all(|l| l.unix_socket_mode() == crate::UnixSocketMode::Enabled)
        } else if endpoint == "windows-pipes://os_policy" {
            net.windows_named_pipe_mode() == crate::WindowsNamedPipeMode::OsPolicy
        } else if let Some(name) = endpoint.strip_prefix("unix:") {
            net.decision_for_unix_socket(Path::new(name))
                .map_err(|error| PreflightError::Narrowing(error.to_string()))?
                == crate::NetworkDecision::Allow
        } else {
            // Domain capabilities are projected together below. A declaration
            // can cover many endpoints or overlap several owner declarations.
            false
        };
        if allowed {
            network.push(cap.clone());
        }
    }
    project_domains(net, &mut network)?;
    Ok(set.with_network_batch(network))
}

// Preserve the original declarations for a plain allowlist. A broad public
// prefix still carries its original locality restrictions. A partial grant
// must never reinterpret a blocked address as an explicit local exception.
fn project_domains(
    net: &EffectiveNetworkPolicy,
    output: &mut Vec<NetworkCapability>,
) -> Result<(), PreflightError> {
    let layers: Vec<_> = net.lowering().layers().collect();
    let Some(first) = layers.first() else {
        return Ok(());
    };
    if layers
        .iter()
        .any(|l| l.mode() != NetworkMode::Enabled || l.domain_mode() == DomainMode::Disabled)
    {
        return Ok(());
    }
    let simple = first
        .domains()
        .iter()
        .all(|r| r.access() == DomainAccess::Allow)
        && layers.iter().skip(1).all(|layer| {
            (layer.domain_mode() == DomainMode::Enabled
                && layer.domains().is_empty()
                && layer.local_network_access() == crate::LocalNetworkAccess::Allow)
                || (layer.domain_mode() == first.domain_mode()
                    && layer.local_network_access() == first.local_network_access()
                    && layer.domains() == first.domains())
        });
    if simple {
        for rule in first.domains() {
            output.push(NetworkCapability::new(rule.pattern())?);
        }
        return Ok(());
    }

    let mut concrete = Vec::new();
    let mut patterns = std::collections::HashSet::new();
    let mut seen = std::collections::HashSet::new();
    for layer in &layers {
        for rule in layer.domains() {
            if rule.access() != DomainAccess::Allow || !seen.insert(rule.pattern()) {
                continue;
            }
            if prefix(rule).is_none()
                && NetworkPolicy::disabled()
                    .decision_for_domain(rule.host())
                    .is_err()
            {
                patterns.insert(rule.pattern());
            } else {
                concrete.push(rule);
            }
        }
        // One mandatory layer with explicit, concrete grants bounds the
        // whole set. Owner declarations are then only split points.
        if layer.domain_mode() == DomainMode::Restricted && patterns.is_empty() {
            break;
        }
    }
    // Exact pattern identity is the existing static fallback. The complete
    // policy, including its denies, remains authoritative at connection time.
    if !patterns.is_empty() {
        for layer in &layers {
            if layer.domain_mode() == DomainMode::Restricted {
                let declared: std::collections::HashSet<_> = layer
                    .domains()
                    .iter()
                    .filter(|r| r.access() == DomainAccess::Allow)
                    .map(DomainRule::pattern)
                    .collect();
                patterns.retain(|name| declared.contains(name));
            }
        }
        for pattern in patterns {
            output.push(NetworkCapability::new(pattern)?);
        }
    }
    // A single address or name on one port cannot be subdivided. The
    // normal indexed lookup is sufficient for this entire list. Keep
    // mixed literal/prefix aliases and interface scopes in the sweep.
    if let Some(head) = concrete.first()
        && concrete.iter().all(|rule| {
            let span = Span::of(rule);
            span.first == span.last
                && span.ports.first == span.ports.last
                && rule.ip_prefix().is_some() == head.ip_prefix().is_some()
        })
        && layers
            .iter()
            .all(|l| l.domains().iter().all(|r| !r.host().contains('%')))
    {
        for rule in concrete {
            let span = Span::of(rule);
            if allowed(net, rule, span).map_err(|e| PreflightError::Narrowing(e.to_string()))? {
                output.push(NetworkCapability::new(rule.pattern())?);
            }
        }
        return Ok(());
    }
    let mut parts = vec![Vec::new(); concrete.len()];
    groups(&concrete, |root, scope, mut slices| {
        slices.local_boundaries(root, scope);
        for layer in &layers {
            boundaries(layer, root, scope, &mut slices)?;
        }
        slices.walk(|span, ids| {
            if allowed(net, root, span)? {
                let index = *ids.first().ok_or(RunError::AccessConflict)?;
                span.append(&mut parts[index]);
            }
            Ok(())
        })
    })
    .map_err(|e| PreflightError::Narrowing(e.to_string()))?;
    for (rule, spans) in concrete.into_iter().zip(parts) {
        let mut selectors = Vec::new();
        for span in spans {
            span.endpoints(rule, |target| selectors.push(target));
        }
        for target in selectors {
            output.push(NetworkCapability::new(target)?);
        }
    }
    Ok(())
}

fn allowed(net: &EffectiveNetworkPolicy, root: &DomainRule, span: Span) -> Result<bool, RunError> {
    if root.host() == "localhost"
        && !net
            .lowering()
            .layers()
            .all(|l| l.permits_localhost(span.ports.first))
    {
        return Ok(false);
    }
    let target = span.target(root);
    let result = if prefix(root).is_some() {
        net.decision_for_domain_with_resolved_ips(&target, &[])
    } else {
        net.decision_for_domain(&target)
    }
    .map_err(crate::RuntimeInputError::from)?;
    Ok(result == NetworkDecision::Allow)
}

// A partial approval may name a fragment from the intersection, rather than
// one of the input selectors. Verify each new fragment against the original
// policy with the chosen local-network setting. Owner layers are composed
// again afterwards. Denials and unapproved local exceptions cannot disappear.
pub(super) fn narrow_domains(
    original: &NetworkPolicy,
    approved: &PermissionSet,
    full: bool,
    local: crate::LocalNetworkAccess,
) -> Result<Vec<DomainRule>, PreflightError> {
    let mut selected: std::collections::HashSet<_> = approved
        .network()
        .iter()
        .map(NetworkCapability::endpoint)
        .filter(|endpoint| {
            !endpoint.starts_with("network://")
                && !endpoint.starts_with("unix:")
                && *endpoint != super::WINDOWS_PIPE_OS_POLICY
        })
        .collect();
    let mut rules = Vec::new();
    for rule in original.domains() {
        if rule.access() == DomainAccess::Deny || selected.remove(rule.pattern()) || full {
            rules.push(rule.clone());
        }
    }
    if selected.is_empty() || full {
        return Ok(rules);
    }
    let start = rules.len();
    // Retain capability order. Hash-table iteration is not a policy identity.
    for cap in approved.network() {
        if selected.contains(cap.endpoint()) {
            let rule = DomainRule::new(cap.endpoint(), DomainAccess::Allow)
                .map_err(|e| PreflightError::Narrowing(e.to_string()))?;
            if rule.ip_prefix().is_none() {
                NetworkPolicy::disabled()
                    .decision_for_domain(rule.host())
                    .map_err(|e| PreflightError::Narrowing(e.to_string()))?;
            }
            rules.push(rule);
        }
    }
    let fragments: Vec<_> = rules[start..].iter().collect();
    let bound = original.clone().with_local_network_access(local);
    groups(&fragments, |root, scope, mut slices| {
        slices.local_boundaries(root, scope);
        boundaries(&bound, root, scope, &mut slices)?;
        slices.walk(|span, _| {
            let destination = span.target(root);
            let decision = if prefix(root).is_some() {
                bound.decision_for_domain_with_resolved_ips(&destination, &[])?
            } else {
                if root.host() == "localhost" && !bound.permits_localhost(span.ports.first) {
                    return Err(RunError::AccessConflict);
                }
                bound.decision_for_domain(&destination)?
            };
            if decision != NetworkDecision::Allow {
                return Err(RunError::AccessConflict);
            }
            Ok(())
        })
    })
    .map_err(|e| PreflightError::Narrowing(e.to_string()))?;
    Ok(rules)
}
