// SPDX-License-Identifier: Apache-2.0

//! Resolve a profile once for a host, then derive its approval request from
//! the same paths, environment and policy ceiling as the base composition.

use std::path::{Path, PathBuf};

use crate::{
    CompositionRequest, EffectiveSandbox, PathResolutionContext, PermissionMode, PolicyCeiling,
    PolicyError, PreflightAccessError, PreflightError, PreflightIdentity, PreflightPlan,
    ResolvedProfile, RuntimeInputError, SandboxPolicy, compose,
};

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
        )?;
        let environment = profile
            .command()
            .map(|command| command.environment().clone())
            .unwrap_or_default();
        let ceiling_policy = if matches!(
            profile.approval().mode(),
            PermissionMode::OnDemand | PermissionMode::PreflightAndOnDemand
        ) {
            SandboxPolicy::full_access().with_windows_named_pipe_mode(
                profile.policy().network().windows_named_pipe_mode(),
            )?
        } else {
            profile.policy().clone()
        };
        let mut ceiling = PolicyCeiling::new(ceiling_policy, environment.clone());
        if !workspace_roots.is_empty() {
            ceiling = ceiling.with_workspace_roots(workspace_roots.clone())?;
        }
        let mut composition = CompositionRequest::new(profile.policy(), &environment, &ceiling);
        if !workspace_roots.is_empty() {
            composition = composition.with_workspace_roots(workspace_roots)?;
        }
        let effective = compose(composition)?;
        Ok(Self {
            profile,
            context,
            effective,
            ceiling,
        })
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

fn platform_root(current_directory: &Path) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let _ = current_directory;
        PathBuf::from("/")
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .and_then(|system_root| system_root.parent().map(Path::to_path_buf))
            .filter(|root| root.is_absolute())
            .or_else(|| current_directory.ancestors().last().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from(r"C:\"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

fn platform_minimal_root(current_directory: &Path) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let _ = current_directory;
        PathBuf::from("/usr")
    }
    #[cfg(target_os = "windows")]
    {
        platform_root(current_directory).join(r"Windows\System32")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

fn runtime_context(
    current_directory: &Path,
    workspace_roots: &[PathBuf],
    minimal_path: Option<&Path>,
    executable_roots: &[PathBuf],
) -> Result<PathResolutionContext, PolicyError> {
    let mut context = PathResolutionContext::new()
        .with_root(platform_root(current_directory))?
        .with_minimal_path(
            minimal_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| platform_minimal_root(current_directory)),
        )?
        .with_current_directory(current_directory.to_path_buf())?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        context = context
            .with_tmpdir(std::env::temp_dir())?
            .with_slash_tmp(PathBuf::from("/tmp"))?;
    }
    #[cfg(target_os = "linux")]
    {
        for path in crate::linux_minimal_runtime_aliases() {
            context = context.with_minimal_path(path)?;
        }
    }
    #[cfg(target_os = "windows")]
    {
        context = context.with_tmpdir(std::env::temp_dir())?;
    }
    for root in workspace_roots {
        context = context.with_workspace_root(root)?;
    }
    for root in executable_roots {
        context = context.with_executable_root(root)?;
    }
    Ok(context)
}
