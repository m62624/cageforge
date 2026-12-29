// SPDX-License-Identifier: Apache-2.0

//! Change only reviewed targets. Keep static denies, nested carve-outs,
//! native IPC settings and owner restrictions for every composition.

use std::{path::Path, sync::Arc};

use super::{PermissionChange, Review, changes::Changes, identity};
use crate::launch::RuntimeState;
use crate::{
    Access, CommandRequest, DomainAccess, DomainMode, FilesystemDecision, FilesystemMode,
    FilesystemPolicy, FilesystemRule, FilesystemTarget, NetworkMode, NetworkPolicy, PathSelector,
    PermissionSet, RunError, RuntimeInputError, Sandbox, SandboxPolicy, is_within, paths_equal,
};

impl Sandbox {
    pub(super) fn with_changes(&self, changes: &Changes) -> Result<Self, RunError> {
        let state = &self.0;
        let mut fs = state.policy.filesystem().clone();
        let mut net = state.policy.network().clone();
        for item in &changes.items {
            match item {
                PermissionChange::Path {
                    path,
                    before,
                    after,
                } => {
                    fs = replace_path(state, &fs, path, *before, *after)?;
                }
                PermissionChange::Domain { domain, after, .. } => {
                    net = replace_destination(state, &net, Some((domain, *after)))?;
                }
                PermissionChange::NetworkLimits { after, .. } => {
                    net = net.with_network_limits(*after);
                }
                PermissionChange::Offline => {
                    net = replace_destination(state, &net, None)?;
                }
            }
        }
        let policy = SandboxPolicy::new(fs, net).normalized()?;
        let context = crate::runtime::checked_context(&policy, state.context.clone(), true)?;
        let next = self.with_policy(policy, context, &changes.additional)?;
        changes.validate(&next)?;
        Ok(next)
    }

    pub(super) fn with_policy(
        &self,
        policy: SandboxPolicy,
        context: crate::PathResolutionContext,
        extra: &PermissionSet,
    ) -> Result<Self, RunError> {
        let current = &self.0;
        let effective = crate::runtime::compose_bound(
            &policy,
            &current.environment,
            &current.ceiling,
            current.effective.workspace_roots(),
            current.external_owner.as_ref(),
        )?;
        let paths = effective
            .path_context(&context)
            .map_err(RuntimeInputError::from)?;
        let mut granted = PermissionSet::new();
        for cap in current
            .granted
            .filesystem()
            .iter()
            .chain(extra.filesystem())
        {
            let access = effective
                .filesystem()
                .access_for_path(Path::new(cap.path()), &paths)
                .map_err(RuntimeInputError::from)?;
            if matches!(access, FilesystemDecision::Read | FilesystemDecision::Write) {
                granted = granted.with_filesystem(cap.clone());
            }
        }
        let identities = identity::objects(&granted)?;
        Ok(Self(Arc::new(RuntimeState {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: Default::default(),
            effective,
            environment: current.environment.clone(),
            initial: current.initial.clone(),
            external_owner: current.external_owner.clone(),
            policy,
            context,
            granted,
            identities: Some(identities),
            #[cfg(feature = "config")]
            profile: current.profile.clone(),
            ceiling: current.ceiling.clone(),
            implicit_ceiling: current.implicit_ceiling,
            template: current.template.clone(),
            default_directory: current.default_directory.clone(),
            system: current.system.clone(),
            temp: current.temp,
            closed_input: current.closed_input,
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            gateway: current.gateway.clone(),
            approval: current.approval,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: current.config.clone(),
        })))
    }

    pub(crate) fn resolved_permissions(&self) -> Result<PermissionSet, RunError> {
        let state = &self.0;
        Ok(crate::preflight::resolved_permissions(
            &state.policy,
            &state.context,
            &state.effective,
        )?)
    }

    /// Review effective policy fields without exposing argv or variable values.
    pub fn explain(&self) -> Result<String, RunError> {
        Ok(describe_policy(self)?.to_string())
    }

    // No command is executed here. Inspect a command-independent policy
    // with the profile template, or with the platform's standard runtime
    // command. Preparation cannot add that program to the policy.
    pub(crate) fn check_publication(
        &self,
        backend: &dyn crate::Backend,
        temp: &crate::temp::TempStorage,
    ) -> Result<(), RunError> {
        let command = match &self.0.template {
            Some(command) => command.clone(),
            None => {
                #[cfg(windows)]
                let program = cageforge_windows::windows_runtime_roots()[0].join("cmd.exe");
                #[cfg(not(windows))]
                let program = std::path::PathBuf::from("/usr/bin/true");
                let probe = CommandRequest::from_argv([program.into_os_string()])?
                    .with_environment(self.0.environment.clone());
                match &self.0.default_directory {
                    Some(path) => probe.with_working_directory(path)?,
                    None => probe,
                }
            }
        };
        let request = crate::BackendRequest::new(&command, &self.0.effective);
        let bound = temp.bind(request, &self.0.context)?;
        backend.check_session_policy(bound.request(request), &bound.context)?;
        Ok(())
    }

    pub(in crate::launch) fn verify_objects(&self) -> Result<(), RunError> {
        if let Some(expected) = &self.0.identities
            && identity::objects(&self.0.granted)? != *expected
        {
            return Err(RunError::TargetChanged);
        }
        Ok(())
    }
}

// The caller has already resolved the target in the bound context. Keep
// symbolic rules for system files and private scratch space intact.
fn replace_path(
    state: &RuntimeState,
    fs: &FilesystemPolicy,
    path: &Path,
    before: Access,
    after: Access,
) -> Result<FilesystemPolicy, RunError> {
    if fs.mode() != FilesystemMode::Restricted {
        return Err(RunError::AccessConflict);
    }
    let context = &state.context;
    let mut entries = Vec::new();
    let mut replacement = FilesystemRule::new(PathSelector::absolute(path)?, after);
    for rule in state.initial.filesystem().entries() {
        if after == Access::ReadWrite
            && rule
                .read_only_subpaths()
                .iter()
                .flat_map(|s| s.resolve(context))
                .any(|root| is_within(path, &root))
        {
            return Err(RunError::AccessConflict);
        }
        if rule.access() == Access::Deny {
            // All original negative rules remain mandatory, including globs.
            entries.push(rule.clone());
        }
    }
    for rule in fs.entries() {
        if rule.access() == Access::Deny && state.initial.filesystem().entries().contains(rule) {
            continue;
        }
        let FilesystemTarget::Scope(selector) = rule.target() else {
            entries.push(rule.clone());
            continue;
        };
        let resolved = selector.resolve(context);
        if resolved.iter().any(|p| paths_equal(p, path)) {
            if selector.is_special() || resolved.len() != 1 {
                return Err(RunError::AccessConflict);
            }
            replacement = replacement.with_missing_path_behavior(rule.missing_path_behavior());
            // Explicit exclusions remain readable at most when the writable
            // parent is later approved again.
            preserve_carve_outs(&mut entries, rule, &resolved[0], context)?;
        // Adding a readable parent does not revoke a pre-existing writable child.
        } else if (after == Access::Deny || before.can_write() && !after.can_write())
            && rule.access() == Access::ReadWrite
            && resolved.iter().any(|p| is_within(p, path))
        {
            if resolved.len() != 1 || selector.is_special() {
                return Err(RunError::AccessConflict);
            }
            entries.push(
                FilesystemRule::new(selector.clone(), Access::Read)
                    .with_missing_path_behavior(rule.missing_path_behavior()),
            );
            preserve_carve_outs(&mut entries, rule, &resolved[0], context)?;
        } else {
            entries.push(rule.clone());
        }
    }
    entries.push(replacement);
    let mut next = FilesystemPolicy::restricted(entries);
    if !fs
        .protected_relative_paths()
        .iter()
        .any(|p| paths_equal(p, Path::new(".git")))
    {
        next = next.dangerously_allow_git_write();
    }
    for protected in fs.protected_relative_paths() {
        next = next.with_additional_protected_relative_path(protected)?;
    }
    if let Some(depth) = fs.glob_scan_max_depth() {
        next = next.with_glob_scan_max_depth(depth)?;
    }
    Ok(next)
}

// A carve-out applies only within its parent. In a multi-root context a
// selector may also resolve to unrelated paths. Never promote those to grants.
fn preserve_carve_outs(
    entries: &mut Vec<FilesystemRule>,
    rule: &FilesystemRule,
    parent: &Path,
    context: &crate::PathResolutionContext,
) -> Result<(), RunError> {
    for selector in rule.read_only_subpaths() {
        for path in selector.resolve(context) {
            if is_within(&path, parent) && !paths_equal(&path, parent) {
                entries.push(
                    FilesystemRule::new(PathSelector::absolute(path)?, Access::Read)
                        .with_missing_path_behavior(rule.missing_path_behavior()),
                );
            }
        }
    }
    Ok(())
}

fn replace_destination(
    state: &RuntimeState,
    current: &NetworkPolicy,
    change: Option<(&str, DomainAccess)>,
) -> Result<NetworkPolicy, RunError> {
    if current.mode() == NetworkMode::External {
        return Err(RunError::AccessConflict);
    }
    let mut next = if let Some((domain, access)) = change {
        let mut net = NetworkPolicy::enabled()
            .with_domain_mode(
                if current.mode() == NetworkMode::Disabled
                    || current.domain_mode() == DomainMode::Disabled
                {
                    DomainMode::Restricted
                } else {
                    current.domain_mode()
                },
            )
            .with_local_network_access(current.local_network_access());
        for rule in current.domains() {
            if rule.pattern() != domain
                && (current.mode() == NetworkMode::Enabled
                    && current.domain_mode() != DomainMode::Disabled
                    || rule.access() == DomainAccess::Deny)
            {
                net = net.with_domain(rule.pattern(), rule.access())?;
            }
        }
        net.with_domain(domain, access)?
    } else {
        NetworkPolicy::disabled()
    };
    // After offline, rebuild only the new destination and original denies.
    for rule in state
        .initial
        .network()
        .domains()
        .iter()
        .filter(|r| r.access() == DomainAccess::Deny)
    {
        next = next.with_domain(rule.pattern(), rule.access())?;
    }
    next = next.with_windows_named_pipe_mode(current.windows_named_pipe_mode())?;
    for rule in current.local_ipc() {
        next = next.with_local_ipc(rule.endpoint().clone(), rule.access())?;
    }
    for rule in current.unix_sockets() {
        if !next.unix_sockets().contains(rule) {
            next = next.with_unix_socket(rule.path(), rule.access())?;
        }
    }
    Ok(next
        .with_unix_socket_mode(current.unix_socket_mode())
        .with_network_limits(current.network_limits()))
}

fn describe_limits(limits: crate::NetworkLimits) -> serde_json::Value {
    serde_json::json!({"bytes":limits.bytes, "connections":limits.connections})
}

fn describe_policy(sandbox: &Sandbox) -> Result<serde_json::Value, RunError> {
    let state = &sandbox.0;
    let network = state.effective.network();
    let gateway = sandbox.gateway();
    let lowering = network.lowering();
    let mut denied = std::collections::BTreeSet::new();
    let mut domains = DomainMode::Enabled;
    let mut sockets = crate::UnixSocketMode::Enabled;
    for layer in lowering.layers() {
        denied.extend(
            layer
                .domains()
                .iter()
                .filter(|rule| rule.access() == DomainAccess::Deny)
                .map(|rule| rule.pattern().to_owned()),
        );
        if domains == DomainMode::Enabled || layer.domain_mode() == DomainMode::Disabled {
            domains = layer.domain_mode();
        }
        if sockets == crate::UnixSocketMode::Enabled
            || layer.unix_socket_mode() == crate::UnixSocketMode::Disabled
        {
            sockets = layer.unix_socket_mode();
        }
    }
    let limits: Vec<_> = state
        .ceiling
        .sources()
        .skip(usize::from(state.implicit_ceiling))
        .map(|source| {
            serde_json::json!({
                "name": source.name(), "filesystem": source.filesystem(),
                "network": source.network(), "local_ipc": source.local_ipc(),
                "environment": source.environment()
            })
        })
        .collect();
    Ok(serde_json::json!({
        "permissions": sandbox.resolved_permissions()?,
        "network_limits": describe_limits(sandbox.network_limits()),
        "network_mode": format!("{:?}", network.requirements().mode()),
        "network_route": sandbox.network_route().as_str(),
        "domain_mode": format!("{domains:?}"),
        "denied_domains": denied,
        "unix_sockets": format!("{sockets:?}"),
        "windows_named_pipes": format!("{:?}", network.windows_named_pipe_mode()),
        "gateway": {
            "handshake_timeout_ms": gateway.handshake_timeout().as_millis(),
            "dns_timeout_ms": gateway.dns_timeout().as_millis(),
            "connect_timeout_ms": gateway.connect_timeout().as_millis(),
            "response_header_timeout_ms": gateway.response_header_timeout().as_millis(),
            "relay_idle_timeout_ms": gateway.relay_idle_timeout().as_millis(),
            "max_concurrent_connections": gateway.max_concurrent_connections(),
            "max_requests_per_connection": gateway.max_requests_per_connection(),
            "max_resolved_addresses": gateway.max_resolved_addresses(),
            "http_header_bytes": gateway.http_header_bytes(),
            "relay_byte_limit": gateway.relay_byte_limit(),
        },
        "ceilings": limits,
        "temp": format!("{:?}", state.temp)
    }))
}
impl Review {
    pub(super) fn describe(&self, target: &str) -> Result<String, RunError> {
        let mut view = serde_json::json!({
            "target": target,
            "host": self.objects.host,
            "base": describe_policy(&self.base)?,
            "additional": self.changes.additional,
            "revoked": self.changes.revoked,
            "changes": self.changes.items.iter().map(|item| match item {
                PermissionChange::Path {path,before,after}=>serde_json::json!({"path":path,"before":format!("{before:?}"),"after":format!("{after:?}")}),
                PermissionChange::Domain {domain,before,after}=>serde_json::json!({"domain":domain,"before":format!("{before:?}"),"after":format!("{after:?}")}),
                PermissionChange::NetworkLimits {before,after}=>serde_json::json!({"network_limits":{"before":describe_limits(*before),"after":describe_limits(*after)}}),
                PermissionChange::Offline=>serde_json::json!({"offline":true}),
            }).collect::<Vec<_>>(),
            "proposed": describe_policy(&self.next)?,
            "approval": self.base.0.approval,
        });
        #[cfg(feature = "config")]
        if let Some((_, source)) = &self.base.0.profile {
            view["profile"] = source.profile().into();
        }
        if let Some(expiry) = self.expiry {
            view["expires_at"] = expiry.into();
        }
        if let Some(text) = &self.reason {
            view["reason"] = text.as_str().into();
        }
        Ok(view.to_string())
    }
}
