// SPDX-License-Identifier: Apache-2.0

//! Check declarations before merging profiles and validate resolved approval settings.

use crate::error::{ConfigError, invalid_value};
use crate::merge::{DeclarationKey, environment_filter_key, filesystem_rule_key};
use crate::model::{RawApproval, RawConfig, RawNetworkLimits, RawSystemPaths};
use cageforge_command::EnvironmentNameKey;
use cageforge_path::{PathDialect, contains_parent_traversal_text, is_absolute_text};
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
    for (name, ceiling) in &config.ceilings {
        validate_profile_name(name)
            .map_err(|_| invalid_value(&format!("ceilings.{name}"), "", "invalid ceiling name"))?;
        ceiling.validate(name)?;
    }
    let native_dialect = PathDialect::native();
    for (name, profile) in &config.profiles {
        validate_profile_name(name)?;
        if let Some(ceiling) = &profile.ceiling
            && !config.ceilings.contains_key(ceiling)
        {
            return Err(invalid_value(
                name,
                "ceiling",
                format!("unknown ceiling {ceiling:?} in this document"),
            ));
        }
        validate_description(name, profile.description.as_deref())?;
        validate_policy_duplicates(
            name,
            profile.filesystem.as_ref(),
            profile.network.as_ref(),
            native_dialect,
        )?;
        validate_approval(name, profile.approval.as_ref())?;
        validate_network_limits(name, profile.network_limits)?;
        if let Some(runtime) = &profile.runtime {
            validate_absolute_paths(
                name,
                "runtime.executable_roots",
                &runtime.executable_roots,
                path_dialect(None),
            )?;
        }
        for (platform, overlay) in &profile.platforms {
            validate_description(name, overlay.description.as_deref())?;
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
            validate_network_limits(name, overlay.network_limits)?;
            if let Some(environment) = overlay
                .command
                .as_ref()
                .and_then(|cmd| cmd.environment.as_ref())
            {
                validate_environment(name, environment)?;
            }
            if let Some(runtime) = &overlay.runtime {
                validate_absolute_paths(
                    name,
                    "runtime.executable_roots",
                    &runtime.executable_roots,
                    path_dialect(Some(*platform)),
                )?;
            }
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
            validate_environment(name, environment)?;
        }
    }
    Ok(())
}

pub(super) fn validate_environment(
    name: &str,
    environment: &crate::model::RawEnvironment,
) -> Result<(), ConfigError> {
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
    Ok(())
}

pub(super) fn validate_network_limits(
    source: &str,
    limits: Option<RawNetworkLimits>,
) -> Result<(), ConfigError> {
    if limits.is_some_and(|limits| limits.bytes.is_none() && limits.connections.is_none()) {
        return Err(invalid_value(
            source,
            "network_limits",
            "specify bytes, connections or both",
        ));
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

pub(super) fn validate_policy_duplicates(
    name: &str,
    filesystem: Option<&crate::model::RawFilesystem>,
    network: Option<&crate::model::RawNetwork>,
    dialect: PathDialect,
) -> Result<(), ConfigError> {
    if let Some(filesystem) = filesystem {
        if let Some(RawSystemPaths::Custom(paths)) = &filesystem.system {
            validate_absolute_paths(name, "filesystem.system", paths, dialect)?;
        }
        let mut rules = HashSet::with_capacity(filesystem.paths.len());
        for rule in &filesystem.paths {
            if rule.path.is_some() == rule.glob.is_some() {
                return Err(invalid_value(
                    name,
                    "filesystem.paths",
                    "specify exactly one path or glob",
                ));
            }
            if !rules.insert(filesystem_rule_key(rule, dialect)) {
                return Err(invalid_value(
                    name,
                    "filesystem.paths",
                    "duplicate target under native path semantics",
                ));
            }
        }
        let mut protected_paths =
            HashSet::with_capacity(filesystem.additional_protected_paths.len());
        for path in &filesystem.additional_protected_paths {
            if !protected_paths.insert(DeclarationKey::new(path, dialect)) {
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
            if !sockets.insert(DeclarationKey::new(&rule.path, dialect)) {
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

fn validate_description(name: &str, description: Option<&str>) -> Result<(), ConfigError> {
    if let Some(value) = description
        && (value.chars().nth(crate::MAX_DESCRIPTION_CHARS).is_some()
            || value.chars().any(|c| {
                c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            }))
    {
        return Err(invalid_value(
            name,
            "description",
            crate::error::DESCRIPTION_LIMIT,
        ));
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

fn validate_absolute_paths(
    profile: &str,
    field: &'static str,
    paths: &[std::path::PathBuf],
    dialect: PathDialect,
) -> Result<(), ConfigError> {
    let mut roots = HashSet::with_capacity(paths.len());
    for root in paths {
        if root.as_os_str().is_empty() {
            return Err(invalid_value(profile, field, "path must not be empty"));
        }
        if root.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(invalid_value(
                profile,
                field,
                "path must not contain a NUL character",
            ));
        }
        if !root.to_str().map_or_else(
            || root.is_absolute(),
            |text| is_absolute_text(text, dialect),
        ) {
            return Err(invalid_value(
                profile,
                field,
                format!("path must be absolute: {root:?}"),
            ));
        }
        if root.to_str().map_or_else(
            || {
                root.components()
                    .any(|c| c == std::path::Component::ParentDir)
            },
            |text| contains_parent_traversal_text(text, dialect),
        ) {
            return Err(invalid_value(
                profile,
                field,
                format!("path must not contain parent traversal: {root:?}"),
            ));
        }
        if !roots.insert(DeclarationKey::new(root, dialect)) {
            return Err(invalid_value(
                profile,
                field,
                format!("duplicate path under native semantics: {root:?}"),
            ));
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
