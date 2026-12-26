// SPDX-License-Identifier: Apache-2.0

//! Resolve additions against the original roots. Compose the result under
//! the same ceiling before presenting it to the host or publishing it.

use std::path::Path;
use std::sync::Arc;

use super::{RequestBuilder, Review, identity};
use crate::launch::RuntimeState;
use crate::{
    Access, CommandRequest, CompositionRequest, FilesystemCapability, FilesystemDecision,
    FilesystemOperation, NativePathKey, NetworkCapability, NetworkDecision, PermissionSet,
    PreflightError, RunError, RuntimeInputError, Sandbox, SandboxPolicy, compose,
    resolve_lexical_path,
};

impl<T> RequestBuilder<T> {
    pub(super) fn additions(&self, base: &Sandbox) -> Result<PermissionSet, RunError> {
        let context = &base.0.context;
        let mut paths = std::collections::BTreeMap::new();
        let mut set = PermissionSet::new();
        for (path, access) in &self.paths {
            let op = match access {
                Access::Read => FilesystemOperation::Read,
                Access::ReadWrite => FilesystemOperation::Write,
                Access::Deny => return Err(RunError::AccessConflict),
            };
            if path.as_os_str().is_empty() {
                return Err(RunError::AccessConflict);
            }
            let path = if path.is_absolute() {
                path.clone()
            } else {
                let [root] = context.workspace_roots() else {
                    return Err(RunError::AccessConflict);
                };
                resolve_lexical_path(root, path).map_err(RuntimeInputError::from)?
            };
            if let Some(previous) = paths.insert(NativePathKey::new(&path), op) {
                if previous != op {
                    return Err(RunError::AccessConflict);
                }
                continue;
            }
            let name = path.to_str().ok_or(RunError::AccessConflict)?;
            set = set.with_filesystem(
                FilesystemCapability::new(op, name).map_err(PreflightError::from)?,
            );
        }
        for domain in &self.domains {
            if domain.contains('*')
                || domain.starts_with("unix:")
                || domain.starts_with("pipe:")
                || domain.contains("://")
            {
                return Err(RunError::AccessConflict);
            }
            let rule = crate::DomainRule::new(domain.as_str(), crate::DomainAccess::Allow)?;
            set = set.with_network(
                NetworkCapability::new(rule.pattern()).map_err(PreflightError::from)?,
            );
        }
        Ok(set)
    }
}

impl Sandbox {
    pub(super) fn with_additions(&self, extra: &PermissionSet) -> Result<Self, RunError> {
        let current = &self.0;
        let (policy, context) =
            crate::preflight::expanded_policy(&current.policy, &current.context, extra)?;
        self.with_policy(policy, context, extra)
    }

    pub(super) fn with_policy(
        &self,
        policy: SandboxPolicy,
        context: crate::PathResolutionContext,
        extra: &PermissionSet,
    ) -> Result<Self, RunError> {
        let current = &self.0;
        let environment = current.ceiling.environment();
        let mut request = CompositionRequest::new(&policy, environment, &current.ceiling);
        if let Some(roots) = current.effective.workspace_roots() {
            request = request
                .with_workspace_roots(roots.to_vec())
                .map_err(RuntimeInputError::from)?;
        }
        let effective = compose(request).map_err(RuntimeInputError::from)?;
        let paths = effective
            .path_context(&context)
            .map_err(RuntimeInputError::from)?;
        let base_paths = current
            .effective
            .path_context(&current.context)
            .map_err(RuntimeInputError::from)?;
        for cap in extra.filesystem() {
            let path = Path::new(cap.path());
            let allowed = effective
                .filesystem()
                .access_for_path(path, &paths)
                .map_err(RuntimeInputError::from)?;
            let prior = current
                .effective
                .filesystem()
                .access_for_path(path, &base_paths)
                .map_err(RuntimeInputError::from)?;
            let required = match cap.operation() {
                FilesystemOperation::Read => FilesystemDecision::Read,
                FilesystemOperation::Write => FilesystemDecision::Write,
                _ => return Err(RunError::AccessConflict),
            };
            if allowed != required || prior == required || prior == FilesystemDecision::Write {
                return Err(RunError::AccessConflict);
            }
        }
        for cap in extra.network() {
            if effective
                .network()
                .decision_for_domain(cap.endpoint())
                .map_err(RuntimeInputError::from)?
                != NetworkDecision::Allow
                || current
                    .effective
                    .network()
                    .decision_for_domain(cap.endpoint())
                    .map_err(RuntimeInputError::from)?
                    == NetworkDecision::Allow
            {
                return Err(RunError::AccessConflict);
            }
        }
        let mut granted = current.granted.clone();
        for cap in extra.filesystem() {
            granted = granted.with_filesystem(cap.clone());
        }
        let identities = identity::objects(&granted)?;
        Ok(Self(Arc::new(RuntimeState {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: Default::default(),
            effective,
            policy,
            context,
            granted,
            identities: Some(identities),
            #[cfg(feature = "config")]
            profile: current.profile.clone(),
            ceiling: current.ceiling.clone(),
            template: current.template.clone(),
            system: current.system.clone(),
            temp: current.temp,
            closed_input: current.closed_input,
            gateway: current.gateway.clone(),
            approval: current.approval,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: current.config.clone(),
        })))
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
                CommandRequest::from_argv([program.into_os_string()])?
                    .with_environment(self.0.ceiling.environment().clone())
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

impl Review {
    pub(super) fn describe(&self, target: &str) -> Result<String, RunError> {
        fn describe_policy(sandbox: &Sandbox) -> Result<serde_json::Value, RunError> {
            let state = &sandbox.0;
            let network = state.policy.network();
            let denied: Vec<_> = network
                .domains()
                .iter()
                .filter(|rule| rule.access() == crate::DomainAccess::Deny)
                .map(|rule| rule.pattern())
                .collect();
            Ok(serde_json::json!({
                "permissions": crate::preflight::permission_set(&state.policy, &state.context)?,
                "network_mode": format!("{:?}", network.mode()),
                "domain_mode": format!("{:?}", network.domain_mode()),
                "denied_domains": denied,
                "unix_sockets": format!("{:?}", network.unix_socket_mode()),
                "windows_named_pipes": format!("{:?}", network.windows_named_pipe_mode()),
                "temp": format!("{:?}", state.temp)
            }))
        }
        let mut view = serde_json::json!({
            "target": target,
            "host": self.objects.host,
            "base": describe_policy(&self.base)?,
            "additional": self.additional,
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
