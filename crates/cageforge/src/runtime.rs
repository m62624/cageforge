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
    // A workspace can default to the caller's directory. Never expand a
    // workspace-wide grant to a whole volume, even in a multi-root profile.
    if roots.iter().any(|root| root.parent().is_none()) {
        let workspace = crate::FilesystemTarget::Scope(crate::PathSelector::workspace_root());
        if policy
            .filesystem()
            .entries()
            .iter()
            .any(|entry| entry.target() == &workspace && entry.access().can_read())
        {
            return Err(RuntimeInputError::WorkspaceAtRoot);
        }
    }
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
        platform_minimal_root(current_directory)
            .ancestors()
            .last()
            .expect("system directory")
            .to_path_buf()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

pub(crate) fn platform_minimal_root(current_directory: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let _ = current_directory;
        PathBuf::from("/usr")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = current_directory;
        // The loader has separate Seatbelt rules. Granting the parent
        // here would include unrelated user installations under /usr/local.
        PathBuf::from("/usr/bin")
    }
    #[cfg(target_os = "windows")]
    {
        let _ = current_directory;
        crate::windows_runtime_roots()
            .into_iter()
            .next()
            .unwrap_or_default() // An empty path fails validation in runtime_context.
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

fn standard_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        crate::windows_runtime_roots()
    }
    #[cfg(target_os = "linux")]
    {
        [
            "/sbin",
            "/etc/ssl/certs",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/localtime",
            "/etc/os-release",
            "/nix/store",
            "/run/current-system/sw",
        ]
        .into_iter()
        .map(PathBuf::from)
        .filter(|path| {
            // Only known system aliases can extend the runtime. Never follow
            // an unrelated redirect as an implicit grant.
            path.canonicalize().is_ok_and(|target| {
                target == *path
                    || (path == Path::new("/sbin") && target == Path::new("/usr/sbin"))
                    || (path == Path::new("/etc/os-release")
                        && target == Path::new("/usr/lib/os-release"))
                    || (path == Path::new("/etc/localtime")
                        && target.starts_with("/usr/share/zoneinfo"))
                    || (path == Path::new("/run/current-system/sw")
                        && target.starts_with("/nix/store"))
            })
        })
        .collect()
    }
    #[cfg(target_os = "macos")]
    {
        [
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/libexec",
            "/usr/lib",
            "/usr/share",
            "/System/Library/Frameworks",
            "/System/Library/PrivateFrameworks",
            "/System/Library/SubFrameworks",
            "/System/Library/CoreServices",
            "/System/Library/Extensions",
            "/Library/Apple",
            "/Library/Filesystems/NetFSPlugins",
            "/opt/homebrew/lib",
            "/usr/local/lib",
            "/private/etc/ssl/certs",
        ]
        .into_iter()
        .map(PathBuf::from)
        .filter(|path| path.canonicalize().is_ok_and(|target| target == *path))
        .collect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

pub(crate) fn runtime_context(
    current_directory: &Path,
    workspace_roots: &[PathBuf],
    minimal_path: Option<&Path>,
    executable_roots: &[PathBuf],
    access: crate::SystemAccess,
    system_paths: &[PathBuf],
) -> Result<PathResolutionContext, PolicyError> {
    let mut context = PathResolutionContext::new()
        .with_root(platform_root(current_directory))?
        .with_current_directory(current_directory.to_path_buf())?;
    if access != crate::SystemAccess::Custom || minimal_path.is_some() {
        context = context.with_minimal_path(
            minimal_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| platform_minimal_root(current_directory)),
        )?;
    }
    for path in system_paths {
        context = context.with_minimal_path(path)?;
    }
    if access == crate::SystemAccess::Standard {
        for path in standard_paths() {
            if path.is_dir() || path.is_file() {
                context = context.with_minimal_path(path)?;
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        context = context
            .with_tmpdir(std::env::temp_dir())?
            .with_slash_tmp(PathBuf::from("/tmp"))?;
    }
    #[cfg(target_os = "linux")]
    if access != crate::SystemAccess::Custom {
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
