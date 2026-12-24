// SPDX-License-Identifier: Apache-2.0

//! Resolve a profile once for a host, then derive its approval request from
//! the same paths, environment and policy ceiling as the base composition.

use crate::runtime::{bind_policy, platform_minimal_root, runtime_context};
use crate::{
    AccessMode, EffectiveSandbox, FilesystemRule, PathResolutionContext, PathSelector,
    PermissionMode, PolicyCeiling, PreflightAccessError, PreflightError, PreflightIdentity,
    PreflightPlan, ResolvedProfile, RuntimeInputError,
};
use std::path::Path;

/// Host paths and effective policy for a resolved TOML profile.
/// Creating these inputs neither grants permissions nor starts a process.
pub struct ProfileInputs<'a> {
    profile: &'a ResolvedProfile,
    context: PathResolutionContext,
    effective: EffectiveSandbox,
    ceiling: PolicyCeiling,
}

impl<'a> ProfileInputs<'a> {
    /// Resolves workspace roots against an absolute host directory.
    /// A runtime-only profile defaults to the system runtime directory.
    /// Pass `None` for the platform's default minimal root. On Linux the
    /// runtime aliases also apply when the host supplies a custom root.
    pub fn resolve(
        profile: &'a ResolvedProfile,
        current_directory: &Path,
        minimal_path: Option<&Path>,
    ) -> Result<Self, RuntimeInputError> {
        let workspace_roots = profile.resolve_workspace_roots(current_directory)?;
        let context = runtime_context(
            current_directory,
            &workspace_roots,
            minimal_path,
            profile.executable_roots(),
            profile.system_access(),
            profile.system_paths(),
        )?;
        // An exported minimal preset must work like SandboxBuilder. Resolve
        // workspace roots first. Keep explicit command directories unchanged.
        let runtime_read = FilesystemRule::new(PathSelector::runtime(), AccessMode::Read);
        let context = if profile
            .command()
            .and_then(|cmd| cmd.working_directory())
            .is_none()
            && profile.policy().filesystem().entries() == [runtime_read]
        {
            let start = minimal_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| platform_minimal_root(current_directory));
            context.with_current_directory(start)?
        } else {
            context
        };
        let environment = profile
            .command()
            .map(|command| command.environment().clone())
            .unwrap_or_default();
        let (effective, ceiling) = bind_policy(
            profile.policy(),
            &environment,
            &workspace_roots,
            profile.approval().mode(),
        )?;
        // A profile can inherit a glob. Check the composed policy before
        // any binding opens a launch backend or prepares native helpers.
        #[cfg(target_os = "windows")]
        if effective.filesystem().requirements().globs()
            && crate::WindowsBackend::select_mode(profile.windows_backend())
                .map_err(|error| RuntimeInputError::Windows(Box::new(error)))?
                == crate::WindowsBackendMode::Mxc
        {
            return Err(RuntimeInputError::Windows(Box::new(
                crate::WindowsBackendError::MxcGlobUnsupported,
            )));
        }
        Ok(Self {
            profile,
            context,
            effective,
            ceiling,
        })
    }

    pub(crate) fn into_components(
        self,
    ) -> (PathResolutionContext, EffectiveSandbox, PolicyCeiling) {
        (self.context, self.effective, self.ceiling)
    }

    /// Returns the context used to resolve this profile.
    pub fn context(&self) -> &PathResolutionContext {
        &self.context
    }

    /// Builds the approval request for the configured program, if any.
    /// The host can add another program with [`PreflightPlan::with_process_program`]
    /// before approval. It must still check the executable at launch.
    pub fn preflight(&self, identity: PreflightIdentity) -> Result<PreflightPlan, PreflightError> {
        let plan = PreflightPlan::from_policy_with_ceiling(
            self.profile.policy(),
            &self.context,
            self.effective.clone(),
            self.ceiling.environment(),
            &self.ceiling,
            identity,
        )?;
        match self.profile.command() {
            Some(command) => {
                plan.with_process_program(command.command().program().to_string_lossy())
            }
            None => Ok(plan),
        }
    }

    /// Returns the initial sandbox only when the profile permits a launch
    /// without a grant. For preflight, use [`PreflightPlan::authorize`].
    pub fn into_base(self) -> Result<EffectiveSandbox, PreflightAccessError> {
        match self.profile.approval().mode() {
            PermissionMode::Disabled | PermissionMode::OnDemand => Ok(self.effective),
            PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand => {
                Err(PreflightAccessError::GrantRequired)
            }
        }
    }
}
