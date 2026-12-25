// SPDX-License-Identifier: Apache-2.0

//! Check declarations before merging profiles and validate resolved approval settings.

use crate::error::{ConfigError, invalid_value};
use crate::merge::{environment_filter_key, filesystem_rule_key};
use crate::model::{RawApproval, RawConfig, RawRuntime};
use cageforge_command::EnvironmentNameKey;
use cageforge_path::{
    PathDialect, PlatformPathKey, contains_parent_traversal_text, is_absolute_text,
};
use cageforge_permissions::{ApprovalConfig, PermissionMode, PlatformId};
use cageforge_policy::{DomainAccess, DomainRule};
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;

pub(super) fn validate_raw_config(config: &RawConfig) -> Result<(), ConfigError> {
    if let Some(default_profile) = &config.default_profile {
        validate_profile_name(default_profile)?;
        if !config.profiles.contains_key(default_profile) {
            return Err(ConfigError::UnknownProfile {
                name: default_profile.clone(),
                context: None,
            });
        }
    }
    let native_dialect = PathDialect::native();
    for (name, profile) in &config.profiles {
        validate_profile_name(name)?;
        validate_policy_duplicates(
            name,
            profile.filesystem.as_ref(),
            profile.network.as_ref(),
            native_dialect,
        )?;
        validate_approval(name, profile.approval.as_ref())?;
        validate_runtime(name, profile.runtime.as_ref(), None)?;
        validate_workspace_roots(name, &profile.workspace_roots, native_dialect)?;
        for (platform, overlay) in &profile.platforms {
            if overlay.backend.is_some() && *platform != PlatformId::Windows {
                return Err(invalid_value(
                    name,
                    "backend",
                    "backend is only valid under platforms.windows",
                ));
            }
            let dialect = path_dialect(Some(*platform));
            validate_policy_duplicates(
                name,
                overlay.filesystem.as_ref(),
                overlay.network.as_ref(),
                dialect,
            )?;
            validate_approval(name, overlay.approval.as_ref())?;
            validate_runtime(name, overlay.runtime.as_ref(), Some(*platform))?;
            validate_workspace_roots(name, &overlay.workspace_roots, dialect)?;
        }
        let mut inherited = BTreeSet::new();
        for parent in &profile.inherits {
            validate_profile_name(parent)?;
            if !inherited.insert(parent) {
                return Err(invalid_value(
                    name,
                    "inherits",
                    format!("duplicate parent {parent:?}"),
                ));
            }
        }
        if let Some(command) = &profile.command
            && let Some(environment) = &command.environment
        {
            let mut filter_patterns = HashSet::new();
            for pattern in environment.filters.keys() {
                if !filter_patterns.insert(environment_filter_key(pattern)) {
                    return Err(invalid_value(
                        name,
                        "command.environment.filters",
                        format!("duplicate pattern ignoring case {pattern:?}"),
                    ));
                }
            }
            let mut set_names = HashSet::new();
            for variable in environment.set.keys() {
                if !set_names.insert(EnvironmentNameKey::new(OsStr::new(variable))) {
                    return Err(invalid_value(
                        name,
                        "command.environment",
                        format!("duplicate set variable ignoring case {variable:?}"),
                    ));
                }
            }
            let mut remove_names = HashSet::new();
            for variable in &environment.remove {
                let key = EnvironmentNameKey::new(OsStr::new(variable));
                if !remove_names.insert(key.clone()) {
                    return Err(invalid_value(
                        name,
                        "command.environment.remove",
                        format!("duplicate removed variable ignoring case {variable:?}"),
                    ));
                }
                if set_names.contains(&key) {
                    return Err(invalid_value(
                        name,
                        "command.environment",
                        format!("variable {variable:?} appears in both set and remove"),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_approval(profile: &str, approval: Option<&RawApproval>) -> Result<(), ConfigError> {
    if approval
        .and_then(|value| value.timeout_ms)
        .is_some_and(|timeout| timeout == 0)
    {
        return Err(invalid_value(
            profile,
            "approval.timeout_ms",
            "timeout must be greater than zero",
        ));
    }
    Ok(())
}

pub(super) fn build_approval(
    approval: Option<&RawApproval>,
    profile: &str,
) -> Result<ApprovalConfig, ConfigError> {
    let Some(approval) = approval else {
        return Ok(ApprovalConfig::default());
    };
    ApprovalConfig::new(
        approval.mode.unwrap_or(PermissionMode::Disabled),
        approval
            .timeout_ms
            .unwrap_or(ApprovalConfig::default().timeout_ms()),
        approval
            .on_timeout
            .unwrap_or(ApprovalConfig::default().on_timeout()),
        approval
            .persistence
            .unwrap_or(ApprovalConfig::default().persistence()),
    )
    .map_err(|error| invalid_value(profile, "approval", error.to_string()))
}

fn validate_policy_duplicates(
    name: &str,
    filesystem: Option<&crate::model::RawFilesystem>,
    network: Option<&crate::model::RawNetwork>,
    dialect: PathDialect,
) -> Result<(), ConfigError> {
    if let Some(filesystem) = filesystem {
        let mut rules = HashSet::with_capacity(filesystem.rules.len());
        for rule in &filesystem.rules {
            if !rules.insert(filesystem_rule_key(rule, dialect)) {
                return Err(invalid_value(
                    name,
                    "filesystem.rules",
                    "duplicate target under native path semantics",
                ));
            }
        }
        let mut protected_paths =
            HashSet::with_capacity(filesystem.additional_protected_paths.len());
        for path in &filesystem.additional_protected_paths {
            if !protected_paths.insert(PlatformPathKey::new(path, dialect)) {
                return Err(invalid_value(
                    name,
                    "filesystem.additional_protected_paths",
                    "duplicate path under native semantics",
                ));
            }
        }
    }
    if let Some(network) = network {
        let mut domains = HashSet::with_capacity(network.domains.len());
        for rule in &network.domains {
            let canonical = DomainRule::new(&rule.pattern, DomainAccess::Allow)
                .map_err(|error| invalid_value(name, "network.domains", error.to_string()))?;
            if !domains.insert(canonical.pattern().to_owned()) {
                return Err(invalid_value(
                    name,
                    "network.domains",
                    "duplicate normalized domain pattern",
                ));
            }
        }
        let mut sockets = HashSet::with_capacity(network.unix_sockets.len());
        for rule in &network.unix_sockets {
            if !sockets.insert(PlatformPathKey::new(&rule.path, dialect)) {
                return Err(invalid_value(
                    name,
                    "network.unix_sockets",
                    "duplicate path under native semantics",
                ));
            }
        }
    }
    Ok(())
}

fn validate_profile_name(name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidProfileName {
            name: name.to_owned(),
            context: None,
        })
    }
}

fn validate_workspace_roots(
    profile: &str,
    values: &std::collections::BTreeMap<String, bool>,
    dialect: PathDialect,
) -> Result<(), ConfigError> {
    let mut roots = HashSet::with_capacity(values.len());
    for root in values.keys() {
        validate_workspace_root(profile, root, dialect)?;
        if !roots.insert(PlatformPathKey::new(root, dialect)) {
            return Err(invalid_value(
                profile,
                "workspace_roots",
                format!("duplicate path under target path semantics {root:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_workspace_root(
    profile: &str,
    root: &str,
    dialect: PathDialect,
) -> Result<(), ConfigError> {
    if root.is_empty() {
        return Err(invalid_value(
            profile,
            "workspace_roots",
            "path must not be empty",
        ));
    }
    if root.contains('\0') {
        return Err(invalid_value(
            profile,
            "workspace_roots",
            "path must not contain a NUL character",
        ));
    }
    if contains_parent_traversal_text(root, dialect) {
        return Err(invalid_value(
            profile,
            "workspace_roots",
            "path must not contain parent traversal",
        ));
    }
    Ok(())
}

fn validate_runtime(
    profile: &str,
    runtime: Option<&RawRuntime>,
    platform: Option<PlatformId>,
) -> Result<(), ConfigError> {
    let Some(runtime) = runtime else {
        return Ok(());
    };
    for (field, paths) in [
        (
            "runtime.executable_roots",
            runtime.executable_roots.as_slice(),
        ),
        (
            "runtime.system_paths",
            runtime.system_paths.as_deref().unwrap_or_default(),
        ),
    ] {
        let mut roots = HashSet::with_capacity(paths.len());
        for root in paths {
            if root.is_empty() {
                return Err(invalid_value(profile, field, "path must not be empty"));
            }
            if root.contains('\0') {
                return Err(invalid_value(
                    profile,
                    field,
                    "path must not contain a NUL character",
                ));
            }
            let dialect = path_dialect(platform);
            if !is_absolute_text(root, dialect) {
                return Err(invalid_value(
                    profile,
                    field,
                    format!("path must be absolute: {root:?}"),
                ));
            }
            if contains_parent_traversal_text(root, dialect) {
                return Err(invalid_value(
                    profile,
                    field,
                    format!("path must not contain parent traversal: {root:?}"),
                ));
            }
            if !roots.insert(PlatformPathKey::new(root, dialect)) {
                return Err(invalid_value(
                    profile,
                    field,
                    format!("duplicate path under native semantics: {root:?}"),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn path_dialect(platform: Option<PlatformId>) -> PathDialect {
    match platform {
        Some(PlatformId::Windows) => PathDialect::Windows,
        Some(PlatformId::Linux | PlatformId::Macos) => PathDialect::Posix,
        None => PathDialect::native(),
    }
}
