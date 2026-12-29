// SPDX-License-Identifier: Apache-2.0

//! Converts TOML filesystem and network sections into
//! [`cageforge_policy::SandboxPolicy`] values.

use super::super::error::{ConfigError, invalid_value};
use super::super::model::{
    RawAccessMode, RawDomainAccess, RawDomainMode, RawDomainRule, RawFilesystem, RawFilesystemMode,
    RawFilesystemRule, RawLocalIpc, RawLocalNetworkAccess, RawMissingPathBehavior, RawNetwork,
    RawNetworkMode, RawUnixSocketMode, RawUnixSocketRule,
};
use cageforge_policy::{
    Access, DomainAccess, DomainMode, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LocalIpcEndpoint, LocalNetworkAccess, MissingPathBehavior, NetworkLimits,
    NetworkMode, NetworkPolicy, PathPattern, PathSelector, SandboxPolicy, UnixSocketMode,
};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

pub(crate) fn build_policy(
    filesystem: Option<&RawFilesystem>,
    network: Option<&RawNetwork>,
    network_limits: NetworkLimits,
    local_ipc: Option<&RawLocalIpc>,
    profile: &str,
) -> Result<SandboxPolicy, ConfigError> {
    let filesystem = build_filesystem(filesystem, profile, true, None)?;
    let network = build_network(network, local_ipc, profile)?.with_network_limits(network_limits);
    let policy = SandboxPolicy::new(filesystem, network);
    policy.validate().map_err(|source| ConfigError::Policy {
        profile: profile.to_owned(),
        source,
        context: None,
    })?;
    Ok(policy)
}

pub(crate) fn build_ceiling_filesystem(
    raw: &RawFilesystem,
    profile: &str,
    base: Option<&Path>,
) -> Result<FilesystemPolicy, ConfigError> {
    build_filesystem(Some(raw), profile, false, base)
}

fn build_filesystem(
    raw: Option<&RawFilesystem>,
    profile: &str,
    include_runtime: bool,
    base: Option<&Path>,
) -> Result<FilesystemPolicy, ConfigError> {
    let raw = raw.cloned().unwrap_or_default();
    let mode = filesystem_mode(raw.mode);
    let mut policy = match mode {
        FilesystemMode::Restricted => FilesystemPolicy::restricted([]),
        FilesystemMode::Unrestricted => FilesystemPolicy::unrestricted(),
        FilesystemMode::External => FilesystemPolicy::external(),
    };
    if include_runtime && mode == FilesystemMode::Restricted {
        policy = policy
            .with_rule(FilesystemRule::new(PathSelector::runtime(), Access::Read))
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    if include_runtime && matches!(raw.temp, Some(crate::model::RawTemp::Private)) {
        if mode != FilesystemMode::Restricted {
            return Err(invalid_value(
                profile,
                "filesystem.temp",
                "Private storage requires restricted filesystem access.",
            ));
        }
        policy = policy
            .with_rule(FilesystemRule::new(
                PathSelector::tmpdir(),
                Access::ReadWrite,
            ))
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    for raw_rule in &raw.paths {
        let rule = build_filesystem_rule(raw_rule, profile, base)?;
        policy = policy
            .with_rule(rule)
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    for path in &raw.additional_protected_paths {
        policy = policy
            .with_additional_protected_relative_path(path)
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    if raw
        .security
        .as_ref()
        .and_then(|security| security.dangerously_allow_git_write)
        .unwrap_or(false)
    {
        policy = policy.dangerously_allow_git_write();
    }
    if let Some(depth) = raw.glob_scan_max_depth {
        let depth = NonZeroUsize::new(depth).ok_or_else(|| {
            invalid_value(
                profile,
                "filesystem.glob_scan_max_depth",
                "must be greater than zero",
            )
        })?;
        policy = policy
            .with_glob_scan_max_depth(depth)
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    policy.validate().map_err(|source| ConfigError::Policy {
        profile: profile.to_owned(),
        source,
        context: None,
    })?;
    Ok(policy)
}

fn build_filesystem_rule(
    raw: &RawFilesystemRule,
    profile: &str,
    base: Option<&Path>,
) -> Result<FilesystemRule, ConfigError> {
    let access = access_mode(raw.access);
    let target = match (&raw.path, &raw.glob) {
        (Some(path), None) => FilesystemTarget::Scope(build_selector(path, profile, base)?),
        (None, Some(glob)) => {
            let pattern = if std::path::Path::new(glob).is_absolute() {
                PathPattern::absolute(glob)
            } else if let Some(base) = base {
                let joined = base.join(glob);
                let text = joined
                    .to_str()
                    .filter(|_| {
                        !base
                            .to_string_lossy()
                            .contains(['*', '?', '[', ']', '{', '}'])
                    })
                    .ok_or_else(|| {
                        invalid_value(
                            profile,
                            "filesystem.paths.glob",
                            "owner glob base is not representable as a literal pattern prefix",
                        )
                    })?;
                PathPattern::absolute(text)
            } else {
                PathPattern::workspace(glob)
            };
            FilesystemTarget::Glob(pattern.map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?)
        }
        _ => {
            return Err(invalid_value(
                profile,
                "filesystem.paths",
                "specify exactly one path or glob",
            ));
        }
    };
    if matches!(&target, FilesystemTarget::Glob(_)) && raw.missing_path.is_some() {
        return Err(invalid_value(
            profile,
            "filesystem.paths.missing_path",
            "not allowed for a glob target",
        ));
    }
    let mut rule =
        FilesystemRule::from_target(target, access).map_err(|source| ConfigError::Policy {
            profile: profile.to_owned(),
            source,
            context: None,
        })?;
    if let Some(missing_path) = &raw.missing_path {
        let behavior = match missing_path {
            RawMissingPathBehavior::Error => MissingPathBehavior::Error,
            RawMissingPathBehavior::Skip => MissingPathBehavior::Skip,
        };
        rule = rule.with_missing_path_behavior(behavior);
    }
    for selector in &raw.read_only_subpaths {
        rule = rule
            .with_read_only_subpath(build_selector(selector, profile, base)?)
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    Ok(rule)
}

fn build_selector(
    raw: &Path,
    profile: &str,
    base: Option<&Path>,
) -> Result<PathSelector, ConfigError> {
    let path = PathBuf::from(raw);
    let selector = if path.is_absolute() {
        PathSelector::absolute(path)
    } else if let Some(base) = base {
        PathSelector::workspace(&path).and_then(|_| PathSelector::absolute(base.join(path)))
    } else {
        PathSelector::workspace(path)
    };
    selector.map_err(|source| ConfigError::Policy {
        profile: profile.to_owned(),
        source,
        context: None,
    })
}

pub(crate) fn build_network(
    raw: Option<&RawNetwork>,
    local_ipc: Option<&RawLocalIpc>,
    profile: &str,
) -> Result<NetworkPolicy, ConfigError> {
    let raw = raw.cloned().unwrap_or_default();
    let mode = network_mode(raw.mode);
    let mut policy = match mode {
        NetworkMode::Disabled => NetworkPolicy::disabled(),
        NetworkMode::Enabled => NetworkPolicy::enabled(),
        NetworkMode::External => NetworkPolicy::external(),
    };
    if mode == NetworkMode::Enabled && local_ipc.is_some_and(|value| !value.unix_sockets.is_empty())
    {
        policy = policy.with_unix_socket_mode(UnixSocketMode::Restricted);
    }
    if let Some(mode) = raw.domain_mode {
        policy = policy.with_domain_mode(domain_mode(mode));
    }
    if let Some(mode) = raw.unix_socket_mode {
        policy = policy.with_unix_socket_mode(unix_socket_mode(mode));
    }
    if let Some(access) = raw.local_network_access {
        policy = policy.with_local_network_access(local_network_access(access));
    }
    for RawDomainRule { pattern, access } in &raw.domains {
        policy = policy
            .with_domain(pattern, domain_access(*access))
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    for RawUnixSocketRule { path, access } in &raw.unix_sockets {
        policy = policy
            .with_unix_socket(path, domain_access(*access))
            .map_err(|source| ConfigError::Policy {
                profile: profile.to_owned(),
                source,
                context: None,
            })?;
    }
    if let Some(local_ipc) = local_ipc {
        if let Some(mode) = local_ipc.windows_named_pipe_mode {
            use crate::model::RawWindowsNamedPipeMode;
            use cageforge_policy::WindowsNamedPipeMode;
            let mode = match mode {
                RawWindowsNamedPipeMode::Strict => WindowsNamedPipeMode::Strict,
                RawWindowsNamedPipeMode::OsPolicy => WindowsNamedPipeMode::OsPolicy,
            };
            policy = policy
                .with_windows_named_pipe_mode(mode)
                .map_err(|source| ConfigError::Policy {
                    profile: profile.to_owned(),
                    source,
                    context: None,
                })?;
        }
        for path in &local_ipc.unix_sockets {
            policy = policy
                .with_local_ipc(
                    LocalIpcEndpoint::unix_socket(path.clone()).map_err(|source| {
                        ConfigError::Policy {
                            profile: profile.to_owned(),
                            source,
                            context: None,
                        }
                    })?,
                    DomainAccess::Allow,
                )
                .map_err(|source| ConfigError::Policy {
                    profile: profile.to_owned(),
                    source,
                    context: None,
                })?;
        }
    }
    policy.validate().map_err(|source| ConfigError::Policy {
        profile: profile.to_owned(),
        source,
        context: None,
    })?;
    Ok(policy)
}

fn filesystem_mode(value: Option<RawFilesystemMode>) -> FilesystemMode {
    match value.unwrap_or(RawFilesystemMode::Restricted) {
        RawFilesystemMode::Restricted => FilesystemMode::Restricted,
        RawFilesystemMode::Unrestricted => FilesystemMode::Unrestricted,
        RawFilesystemMode::External => FilesystemMode::External,
    }
}

fn network_mode(value: Option<RawNetworkMode>) -> NetworkMode {
    match value.unwrap_or(RawNetworkMode::Disabled) {
        RawNetworkMode::Disabled => NetworkMode::Disabled,
        RawNetworkMode::Enabled => NetworkMode::Enabled,
        RawNetworkMode::External => NetworkMode::External,
    }
}

fn domain_mode(value: RawDomainMode) -> DomainMode {
    match value {
        RawDomainMode::Disabled => DomainMode::Disabled,
        RawDomainMode::Enabled => DomainMode::Enabled,
        RawDomainMode::Restricted => DomainMode::Restricted,
    }
}

fn unix_socket_mode(value: RawUnixSocketMode) -> UnixSocketMode {
    match value {
        RawUnixSocketMode::Disabled => UnixSocketMode::Disabled,
        RawUnixSocketMode::Enabled => UnixSocketMode::Enabled,
        RawUnixSocketMode::Restricted => UnixSocketMode::Restricted,
    }
}

fn local_network_access(value: RawLocalNetworkAccess) -> LocalNetworkAccess {
    match value {
        RawLocalNetworkAccess::Allow => LocalNetworkAccess::Allow,
        RawLocalNetworkAccess::Deny => LocalNetworkAccess::Deny,
    }
}

fn access_mode(value: RawAccessMode) -> Access {
    match value {
        RawAccessMode::Read => Access::Read,
        RawAccessMode::ReadWrite => Access::ReadWrite,
        RawAccessMode::Deny => Access::Deny,
    }
}

fn domain_access(value: RawDomainAccess) -> DomainAccess {
    match value {
        RawDomainAccess::Allow => DomainAccess::Allow,
        RawDomainAccess::Deny => DomainAccess::Deny,
    }
}
