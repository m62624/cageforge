// SPDX-License-Identifier: Apache-2.0

//! Describe each boundary in the composed policy, including rules from
//! the owner. Preflight and session review must show the same permissions.

use crate::PreflightError;
use cageforge_permissions::{FilesystemOperation, PermissionSet};
use cageforge_policy::{
    DomainAccess, DomainMode, FilesystemDecision, FilesystemMode, FilesystemTarget, NetworkMode,
    PathResolutionContext, SandboxPolicy,
};
use cageforge_policy_compose::EffectiveSandbox;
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
    let declared = crate::preflight::permission_set(policy, context)?;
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
            path.to_str().ok_or(PreflightError::Narrowing(
                "permission path must be UTF-8".into(),
            ))?,
        )?);
    }
    for cap in declared.filesystem() {
        if cap.operation() == FilesystemOperation::MapExecutable
            || cap.path().starts_with("selector:")
            || (cap.path() == "filesystem://unrestricted"
                && effective.filesystem().requirements().mode() == FilesystemMode::Unrestricted)
        {
            set = set.with_filesystem(cap.clone());
        }
    }
    let net = effective.network();
    let layers = net.lowering();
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
            net.decision_for_domain(endpoint)
                .is_ok_and(|a| a == crate::NetworkDecision::Allow)
                || layers.layers().all(|l| {
                    l.mode() == NetworkMode::Enabled
                        && ((l.domain_mode() == DomainMode::Enabled && l.domains().is_empty())
                            || l.domains().iter().any(|r| {
                                r.pattern() == endpoint && r.access() == DomainAccess::Allow
                            }))
                })
        };
        if allowed {
            set = set.with_network(cap.clone());
        }
    }
    for layer in layers.layers() {
        for rule in layer.domains() {
            if rule.access() == DomainAccess::Allow
                && net
                    .decision_for_domain(rule.pattern())
                    .is_ok_and(|d| d == crate::NetworkDecision::Allow)
            {
                set = set.with_network(crate::NetworkCapability::new(rule.pattern())?);
            }
        }
    }
    Ok(set)
}
