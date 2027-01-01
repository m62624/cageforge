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
    owner: Option<PolicyCeiling>,
    context: &PathResolutionContext,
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
    let mut ceiling = PolicyCeiling::new(outer, EnvironmentSpec::inherit_all());
    if !roots.is_empty() {
        ceiling = ceiling.with_workspace_roots(roots.to_vec())?;
    }
    if let Some(owner) = owner {
        ceiling = PolicyCeiling::intersection([ceiling, resolve_limit(owner, context)?])
            .expect("two limits");
    }
    let effective = compose_bound(policy, environment, &ceiling, Some(roots), None)?;
    effective.path_context(context)?;
    Ok((effective, ceiling))
}

pub(crate) fn resolve_limit(
    limit: PolicyCeiling,
    context: &PathResolutionContext,
) -> Result<PolicyCeiling, RuntimeInputError> {
    limit.check_temp(context.temp())?;
    // A custom system path in the requested policy must not redefine
    // the owner's set of trusted system files.
    Ok(limit.resolve_system(|system| {
        if let Some(cwd) = context.current_directory() {
            return Ok(runtime_context(cwd, &[], None, system)?
                .minimal_paths()
                .to_vec());
        }
        // An embedded context can omit cwd. Use only its explicit trusted roots.
        let root = context
            .root_paths()
            .first()
            .ok_or_else(|| PolicyError::ExpectedAbsolute {
                path: PathBuf::new(),
            })?;
        Ok(runtime_context(root, &[], None, system)?
            .minimal_paths()
            .to_vec())
    })?)
}

pub(crate) fn compose_bound(
    policy: &SandboxPolicy,
    environment: &EnvironmentSpec,
    ceiling: &PolicyCeiling,
    roots: Option<&[PathBuf]>,
    owner: Option<&crate::ExternalOwner>,
) -> Result<EffectiveSandbox, RuntimeInputError> {
    let mut request = CompositionRequest::new(policy, environment, ceiling);
    if let Some(roots) = roots {
        request = request.with_workspace_roots(roots.to_vec())?;
    }
    if let Some(owner) = owner {
        request = request.with_external_owner(owner.clone());
    }
    Ok(compose(request)?)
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
    system: &crate::SystemPaths,
) -> Result<PathResolutionContext, PolicyError> {
    let mut context = PathResolutionContext::new()
        .with_root(platform_root(current_directory))?
        .with_current_directory(current_directory.to_path_buf())?;
    if let crate::SystemPaths::Custom(paths) = system {
        for path in paths {
            context = context.with_minimal_path(path)?;
        }
    } else {
        context = context.with_minimal_path(
            minimal_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| platform_minimal_root(current_directory)),
        )?;
    }
    if *system == crate::SystemPaths::Standard {
        for path in standard_paths() {
            if path.is_dir() || path.is_file() {
                context = context.with_minimal_path(path)?;
            }
        }
    }

    #[cfg(target_os = "linux")]
    if !matches!(system, crate::SystemPaths::Custom(_)) {
        for path in crate::linux_minimal_runtime_aliases() {
            context = context.with_minimal_path(path)?;
        }
    }
    for root in workspace_roots {
        context = context.with_workspace_root(root)?;
    }
    Ok(context)
}

// Validate resolved selectors, including relative paths and inherited rules.
// This compares declarations only. Native preparation checks file identities.
pub(crate) fn checked_context(
    policy: &SandboxPolicy,
    context: PathResolutionContext,
    explicit_cwd: bool,
) -> Result<PathResolutionContext, RuntimeInputError> {
    use crate::{FilesystemDecision, FilesystemTarget, is_within};
    #[cfg(not(target_os = "linux"))]
    if policy.linux_gui() != crate::LinuxGuiMode::Disabled {
        return Err(RuntimeInputError::UnsupportedLinuxGui);
    }
    let fs = policy.filesystem();
    for rule in fs.entries().iter().filter(|rule| rule.access().can_read()) {
        let FilesystemTarget::Scope(scope) = rule.target() else {
            continue;
        };
        for path in scope.resolve(&context) {
            if path.parent().is_none() {
                return Err(RuntimeInputError::FilesystemRoot);
            }
            if rule.access().can_write()
                && context
                    .minimal_paths()
                    .iter()
                    .any(|system| is_within(&path, system) || is_within(system, &path))
            {
                return Err(RuntimeInputError::SystemWrite);
            }
        }
    }
    if !explicit_cwd
        && let Some(cwd) = context.current_directory()
        && fs.access_for_path(cwd, &context)? == FilesystemDecision::Deny
    {
        // The base for relative rules stays fixed even when the process must
        // start elsewhere. Never select the host temp directory as a fallback.
        if let Some(start) = context
            .minimal_paths()
            .iter()
            .find(|path| path.is_dir())
            .cloned()
        {
            return Ok(context.with_current_directory(start)?);
        }
    }
    Ok(context)
}
