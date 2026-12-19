// SPDX-License-Identifier: Apache-2.0

//! Host paths and composition shared by profiles and explicit command builders.

use std::path::{Path, PathBuf};

use crate::{
    CompositionRequest, EffectiveSandbox, EnvironmentSpec, PathResolutionContext, PermissionMode,
    PolicyCeiling, PolicyError, RuntimeInputError, SandboxPolicy, compose,
};

pub(crate) fn bind_policy(
    policy: &SandboxPolicy,
    environment: &EnvironmentSpec,
    roots: &[PathBuf],
    mode: PermissionMode,
) -> Result<(EffectiveSandbox, PolicyCeiling), RuntimeInputError> {
    let outer = if matches!(
        mode,
        PermissionMode::OnDemand | PermissionMode::PreflightAndOnDemand
    ) {
        SandboxPolicy::full_access()
            .with_windows_named_pipe_mode(policy.network().windows_named_pipe_mode())?
    } else {
        policy.clone()
    };
    let mut ceiling = PolicyCeiling::new(outer, environment.clone());
    if !roots.is_empty() {
        ceiling = ceiling.with_workspace_roots(roots.to_vec())?;
    }
    let mut request = CompositionRequest::new(policy, environment, &ceiling);
    if !roots.is_empty() {
        request = request.with_workspace_roots(roots.to_vec())?;
    }
    Ok((compose(request)?, ceiling))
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

pub(crate) fn platform_minimal_root(current_directory: &Path) -> PathBuf {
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

pub(crate) fn runtime_context(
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
