// SPDX-License-Identifier: Apache-2.0

//! Canonical parent-to-child profile merging used by [`crate::Config`].
//!
//! This is an implementation module rather than an additional public model.
//! The public entry points remain [`crate::Config::resolve`] and
//! [`crate::ResolvedProfile`]; the merger keeps inheritance deterministic,
//! iterative, and consistent with native path and environment identity rules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::PathBuf;

use cageforge_command::{EnvironmentNameKey, EnvironmentPattern};
use cageforge_path::{PathDialect, PlatformPathKey};
use cageforge_permissions::PlatformId;
use cageforge_policy::{DomainAccess, DomainRule, PathPattern, PathSelector};

use crate::model::{
    RawApproval, RawCommand, RawEnvironment, RawFilesystem, RawFilesystemMode, RawFilesystemRule,
    RawFilesystemTarget, RawGatewayConfig, RawLocalIpc, RawNetwork, RawNetworkMode,
    RawPlatformProfile, RawProfile, RawRuntime, RawStdio, RawTimeout,
};

pub(crate) struct ProfileMerger {
    dialect: PathDialect,
    merged: MergedProfile,
    workspace_roots: HashMap<PlatformPathKey, String>,
    protected_paths: HashSet<PlatformPathKey>,
    filesystem_rules: HashMap<FilesystemRuleKey, usize>,
    domain_rules: HashMap<String, usize>,
    unix_sockets: HashMap<PlatformPathKey, usize>,
    local_ipc_unix_sockets: HashMap<PlatformPathKey, usize>,
    executable_roots: HashMap<PlatformPathKey, usize>,
    environment_filters: HashMap<EnvironmentFilterKey, String>,
    environment_overrides: BTreeMap<EnvironmentNameKey, (String, Option<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FilesystemRuleKey {
    Selector(RawFilesystemTarget, SelectorKey),
    Glob(RawFilesystemTarget, GlobKey),
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MergedProfile {
    pub(crate) windows_backend: cageforge_policy::WindowsBackendMode,
    pub(crate) description: Option<String>,
    pub(crate) workspace_roots: BTreeMap<String, bool>,
    pub(crate) filesystem: Option<RawFilesystem>,
    pub(crate) network: Option<RawNetwork>,
    pub(crate) local_ipc: Option<RawLocalIpc>,
    pub(crate) command: Option<RawCommand>,
    pub(crate) approval: Option<RawApproval>,
    pub(crate) runtime: Option<RawRuntime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SelectorKey {
    Valid(PathSelector),
    Platform(PlatformPathKey),
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum GlobKey {
    Valid { path: PlatformPathKey },
    Raw { path: PlatformPathKey },
    Missing,
}

#[derive(PartialEq, Eq, Hash)]
pub(crate) enum EnvironmentFilterKey {
    Valid(EnvironmentPattern),
    Invalid(String),
}

impl ProfileMerger {
    pub(crate) fn new(dialect: PathDialect) -> Self {
        Self {
            dialect,
            merged: MergedProfile::default(),
            workspace_roots: HashMap::new(),
            protected_paths: HashSet::new(),
            filesystem_rules: HashMap::new(),
            domain_rules: HashMap::new(),
            unix_sockets: HashMap::new(),
            local_ipc_unix_sockets: HashMap::new(),
            executable_roots: HashMap::new(),
            environment_filters: HashMap::new(),
            environment_overrides: BTreeMap::new(),
        }
    }
}

impl ProfileMerger {
    pub(crate) fn apply(&mut self, profile: &RawProfile, platform: Option<PlatformId>) {
        self.merged.description = profile.description.clone();
        self.merge_workspace_roots(&profile.workspace_roots);
        if let Some(filesystem) = &profile.filesystem {
            self.merge_filesystem(filesystem);
        }
        if let Some(network) = &profile.network {
            self.merge_network(network);
        }
        if let Some(local_ipc) = &profile.local_ipc {
            self.merge_local_ipc(local_ipc);
        }
        if let Some(command) = &profile.command {
            self.merge_command(command);
        }
        if let Some(approval) = &profile.approval {
            self.merge_approval(approval);
        }
        if let Some(runtime) = &profile.runtime {
            self.merge_runtime(runtime);
        }
        if let Some(platform) = platform
            && let Some(overlay) = profile.platforms.get(&platform)
        {
            self.apply_platform_overlay(overlay);
        }
    }

    fn apply_platform_overlay(&mut self, overlay: &RawPlatformProfile) {
        if let Some(mode) = overlay.backend {
            use crate::model::RawWindowsBackend;
            use cageforge_policy::WindowsBackendMode;
            self.merged.windows_backend = match mode {
                RawWindowsBackend::Auto => WindowsBackendMode::Auto,
                RawWindowsBackend::Mxc => WindowsBackendMode::Mxc,
                RawWindowsBackend::Acl => WindowsBackendMode::Acl,
            };
        }
        if overlay.description.is_some() {
            self.merged.description = overlay.description.clone();
        }
        self.merge_workspace_roots(&overlay.workspace_roots);
        if let Some(filesystem) = &overlay.filesystem {
            self.merge_filesystem(filesystem);
        }
        if let Some(network) = &overlay.network {
            self.merge_network(network);
        }
        if let Some(local_ipc) = &overlay.local_ipc {
            self.merge_local_ipc(local_ipc);
        }
        if let Some(command) = &overlay.command {
            self.merge_command(command);
        }
        if let Some(approval) = &overlay.approval {
            self.merge_approval(approval);
        }
        if let Some(runtime) = &overlay.runtime {
            self.merge_runtime(runtime);
        }
    }

    fn merge_runtime(&mut self, child: &RawRuntime) {
        let merged = self.merged.runtime.get_or_insert_with(RawRuntime::default);
        if child.system_access.is_some() {
            merged.system_access = child.system_access;
        }
        // An explicit list replaces inherited roots. A new access mode
        // also drops inherited extras unless this layer names them again.
        if child.system_paths.is_some() || child.system_access.is_some() {
            merged.system_paths.clone_from(&child.system_paths);
        }
        for path in &child.executable_roots {
            let key = PlatformPathKey::new(path, self.dialect);
            if let Some(&index) = self.executable_roots.get(&key) {
                merged.executable_roots[index] = path.clone();
            } else {
                self.executable_roots
                    .insert(key, merged.executable_roots.len());
                merged.executable_roots.push(path.clone());
            }
        }
    }

    fn merge_approval(&mut self, child: &RawApproval) {
        let merged = self
            .merged
            .approval
            .get_or_insert_with(RawApproval::default);
        if child.mode.is_some() {
            merged.mode = child.mode;
        }
        if child.timeout_ms.is_some() {
            merged.timeout_ms = child.timeout_ms;
        }
        if child.on_timeout.is_some() {
            merged.on_timeout = child.on_timeout;
        }
        if child.persistence.is_some() {
            merged.persistence = child.persistence;
        }
    }

    fn merge_local_ipc(&mut self, child: &RawLocalIpc) {
        let merged = self
            .merged
            .local_ipc
            .get_or_insert_with(RawLocalIpc::default);
        if let Some(mode) = child.windows_named_pipe_mode {
            merged.windows_named_pipe_mode = Some(mode);
        }
        for path in &child.unix_sockets {
            let key = PlatformPathKey::new(path, self.dialect);
            if let Some(&index) = self.local_ipc_unix_sockets.get(&key) {
                merged.unix_sockets[index] = path.clone();
            } else {
                self.local_ipc_unix_sockets
                    .insert(key, merged.unix_sockets.len());
                merged.unix_sockets.push(path.clone());
            }
        }
        // Presence, including an empty list, is rejected when this overlay is selected.
        if child.named_pipes.is_some() {
            merged.named_pipes = Some(Vec::new());
        }
    }

    pub(crate) fn finish(mut self) -> MergedProfile {
        if let Some(environment) = self
            .merged
            .command
            .as_mut()
            .and_then(|command| command.environment.as_mut())
        {
            environment.set.clear();
            environment.remove.clear();
            for (_, (name, value)) in self.environment_overrides {
                if let Some(value) = value {
                    environment.set.insert(name, value);
                } else {
                    environment.remove.push(name);
                }
            }
        }
        self.merged
    }

    fn merge_workspace_roots(&mut self, values: &BTreeMap<String, bool>) {
        for (path, enabled) in values {
            let key = PlatformPathKey::new(path, self.dialect);
            if let Some(existing) = self.workspace_roots.insert(key, path.clone()) {
                self.merged.workspace_roots.remove(&existing);
            }
            self.merged.workspace_roots.insert(path.clone(), *enabled);
        }
    }

    fn merge_filesystem(&mut self, child: &RawFilesystem) {
        let merged = self
            .merged
            .filesystem
            .get_or_insert_with(RawFilesystem::default);
        if let Some(mode) = child.mode {
            if mode != RawFilesystemMode::Restricted {
                merged.rules.clear();
                merged.additional_protected_paths.clear();
                merged.glob_scan_max_depth = None;
                merged.security = None;
                self.filesystem_rules.clear();
                self.protected_paths.clear();
            }
            merged.mode = Some(mode);
        }
        if child.glob_scan_max_depth.is_some() {
            merged.glob_scan_max_depth = child.glob_scan_max_depth;
        }
        for path in &child.additional_protected_paths {
            if self
                .protected_paths
                .insert(PlatformPathKey::new(path, self.dialect))
            {
                merged.additional_protected_paths.push(path.clone());
            }
        }
        if let Some(security) = &child.security {
            let merged_security = merged.security.get_or_insert_with(Default::default);
            if security.dangerously_allow_git_write.is_some() {
                merged_security.dangerously_allow_git_write = security.dangerously_allow_git_write;
            }
        }
        for rule in &child.rules {
            let key = filesystem_rule_key(rule, self.dialect);
            if let Some(&index) = self.filesystem_rules.get(&key) {
                merged.rules[index] = rule.clone();
            } else {
                self.filesystem_rules.insert(key, merged.rules.len());
                merged.rules.push(rule.clone());
            }
        }
    }

    fn merge_network(&mut self, child: &RawNetwork) {
        let merged = self.merged.network.get_or_insert_with(RawNetwork::default);
        if let Some(mode) = child.mode {
            if mode == RawNetworkMode::External {
                merged.domain_mode = None;
                merged.unix_socket_mode = None;
                merged.local_network_access = None;
                merged.domains.clear();
                merged.unix_sockets.clear();
                self.merged.local_ipc = None;
                self.domain_rules.clear();
                self.unix_sockets.clear();
                self.local_ipc_unix_sockets.clear();
            }
            merged.mode = Some(mode);
        }
        if child.domain_mode.is_some() {
            merged.domain_mode = child.domain_mode;
        }
        if child.unix_socket_mode.is_some() {
            merged.unix_socket_mode = child.unix_socket_mode;
        }
        if child.local_network_access.is_some() {
            merged.local_network_access = child.local_network_access;
        }
        if let Some(gateway) = &child.gateway {
            merged.gateway = Some(merge_gateway(merged.gateway.take(), gateway));
        }
        for rule in &child.domains {
            let key = domain_rule_key(&rule.pattern);
            if let Some(&index) = self.domain_rules.get(&key) {
                merged.domains[index] = rule.clone();
            } else {
                self.domain_rules.insert(key, merged.domains.len());
                merged.domains.push(rule.clone());
            }
        }
        for rule in &child.unix_sockets {
            let key = PlatformPathKey::new(&rule.path, self.dialect);
            if let Some(&index) = self.unix_sockets.get(&key) {
                merged.unix_sockets[index] = rule.clone();
            } else {
                self.unix_sockets.insert(key, merged.unix_sockets.len());
                merged.unix_sockets.push(rule.clone());
            }
        }
    }

    fn merge_command(&mut self, child: &RawCommand) {
        let merged = self.merged.command.get_or_insert_with(RawCommand::default);
        if child.program.is_some() {
            merged.program = child.program.clone();
        }
        if child.args.is_some() {
            merged.args = child.args.clone();
        }
        if child.working_directory.is_some() {
            merged.working_directory = child.working_directory.clone();
        }
        if let Some(environment) = &child.environment {
            merge_environment(
                merged
                    .environment
                    .get_or_insert_with(RawEnvironment::default),
                environment,
                &mut self.environment_filters,
                &mut self.environment_overrides,
            );
        }
        if let Some(stdio) = &child.stdio {
            merged.stdio = Some(merge_stdio(merged.stdio.take(), stdio));
        }
        if let Some(timeout) = &child.timeout {
            merged.timeout = Some(merge_timeout(merged.timeout.take(), timeout));
        }
    }
}

fn merge_gateway(parent: Option<RawGatewayConfig>, child: &RawGatewayConfig) -> RawGatewayConfig {
    let mut merged = parent.unwrap_or_default();
    macro_rules! replace_present {
        ($field:ident) => {
            if child.$field.is_some() {
                merged.$field = child.$field;
            }
        };
    }
    replace_present!(handshake_timeout_ms);
    replace_present!(dns_timeout_ms);
    replace_present!(connect_timeout_ms);
    replace_present!(response_header_timeout_ms);
    replace_present!(relay_idle_timeout_ms);
    replace_present!(max_concurrent_connections);
    replace_present!(max_requests_per_connection);
    replace_present!(max_resolved_addresses);
    replace_present!(http_header_bytes);
    replace_present!(relay_byte_limit);
    merged
}

pub(crate) fn filesystem_rule_key(
    rule: &RawFilesystemRule,
    dialect: PathDialect,
) -> FilesystemRuleKey {
    match rule.target {
        RawFilesystemTarget::Absolute => FilesystemRuleKey::Selector(
            rule.target,
            selector_key(rule.path.as_deref(), PathSelector::absolute, dialect),
        ),
        RawFilesystemTarget::Workspace => FilesystemRuleKey::Selector(
            rule.target,
            selector_key(rule.path.as_deref(), PathSelector::workspace, dialect),
        ),
        RawFilesystemTarget::WorkspaceRoot
        | RawFilesystemTarget::Root
        | RawFilesystemTarget::Runtime
        | RawFilesystemTarget::Tmpdir
        | RawFilesystemTarget::SlashTmp => {
            FilesystemRuleKey::Selector(rule.target, SelectorKey::Missing)
        }
        RawFilesystemTarget::AbsoluteGlob => FilesystemRuleKey::Glob(
            rule.target,
            glob_key(rule.pattern.as_deref(), PathPattern::absolute, dialect),
        ),
        RawFilesystemTarget::WorkspaceGlob => FilesystemRuleKey::Glob(
            rule.target,
            glob_key(rule.pattern.as_deref(), PathPattern::workspace, dialect),
        ),
    }
}

fn selector_key(
    path: Option<&str>,
    constructor: impl FnOnce(PathBuf) -> Result<PathSelector, cageforge_policy::PolicyError>,
    dialect: PathDialect,
) -> SelectorKey {
    let Some(path) = path else {
        return SelectorKey::Missing;
    };
    constructor(PathBuf::from(path)).map_or_else(
        |_| SelectorKey::Platform(PlatformPathKey::new(path, dialect)),
        SelectorKey::Valid,
    )
}

fn glob_key(
    pattern: Option<&str>,
    constructor: impl FnOnce(String) -> Result<PathPattern, cageforge_policy::PolicyError>,
    dialect: PathDialect,
) -> GlobKey {
    let Some(pattern) = pattern else {
        return GlobKey::Missing;
    };
    if constructor(pattern.to_owned()).is_err() {
        return GlobKey::Raw {
            path: PlatformPathKey::new(pattern, dialect),
        };
    }
    GlobKey::Valid {
        path: PlatformPathKey::new(pattern, dialect),
    }
}

fn domain_rule_key(pattern: &str) -> String {
    DomainRule::new(pattern, DomainAccess::Allow).map_or_else(
        |_| pattern.trim().trim_end_matches('.').to_ascii_lowercase(),
        |rule| rule.pattern().to_owned(),
    )
}

pub(crate) fn environment_filter_key(pattern: &str) -> EnvironmentFilterKey {
    EnvironmentPattern::new(pattern.to_owned()).map_or_else(
        |_| EnvironmentFilterKey::Invalid(pattern.to_lowercase()),
        EnvironmentFilterKey::Valid,
    )
}

fn merge_environment(
    merged: &mut RawEnvironment,
    child: &RawEnvironment,
    filter_keys: &mut HashMap<EnvironmentFilterKey, String>,
    overrides: &mut BTreeMap<EnvironmentNameKey, (String, Option<String>)>,
) {
    if child.inherit.is_some() {
        merged.inherit = child.inherit;
    }
    for (pattern, action) in &child.filters {
        let key = environment_filter_key(pattern);
        if let Some(existing) = filter_keys.insert(key, pattern.clone()) {
            merged.filters.remove(&existing);
        }
        merged.filters.insert(pattern.clone(), *action);
    }
    for (name, value) in &child.set {
        overrides.insert(
            EnvironmentNameKey::new(OsStr::new(name)),
            (name.clone(), Some(value.clone())),
        );
    }
    for name in &child.remove {
        overrides.insert(
            EnvironmentNameKey::new(OsStr::new(name)),
            (name.clone(), None),
        );
    }
}

fn merge_stdio(parent: Option<RawStdio>, child: &RawStdio) -> RawStdio {
    let mut merged = parent.unwrap_or_default();
    if child.stdin.is_some() {
        merged.stdin = child.stdin;
    }
    if child.stdout.is_some() {
        merged.stdout = child.stdout;
    }
    if child.stderr.is_some() {
        merged.stderr = child.stderr;
    }
    merged
}

fn merge_timeout(parent: Option<RawTimeout>, child: &RawTimeout) -> RawTimeout {
    let mut merged = parent.unwrap_or_default();
    if child.mode.is_some() {
        merged.mode = child.mode;
        if child.milliseconds.is_none()
            && matches!(
                child.mode,
                Some(
                    crate::model::RawTimeoutMode::BackendDefault
                        | crate::model::RawTimeoutMode::Disabled
                )
            )
        {
            merged.milliseconds = None;
        }
    }
    if child.milliseconds.is_some() {
        merged.milliseconds = child.milliseconds;
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RawAccessMode;

    #[test]
    fn windows_glob_keys_use_target_separator_and_case_rules() {
        let first = RawFilesystemRule {
            target: RawFilesystemTarget::AbsoluteGlob,
            path: None,
            pattern: Some("C:/Runtime/**/*.DLL".to_owned()),
            access: RawAccessMode::Deny,
            missing_path: None,
            read_only_subpaths: Vec::new(),
        };
        let second = RawFilesystemRule {
            pattern: Some(r"c:\runtime\**\*.dll".to_owned()),
            ..first.clone()
        };

        assert_eq!(
            filesystem_rule_key(&first, PathDialect::Windows),
            filesystem_rule_key(&second, PathDialect::Windows)
        );
        assert_ne!(
            filesystem_rule_key(&first, PathDialect::Posix),
            filesystem_rule_key(&second, PathDialect::Posix)
        );
    }
}
