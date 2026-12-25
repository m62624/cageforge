// SPDX-License-Identifier: Apache-2.0

//! Embedded policies. Serialize path overrides as TOML data before validation.

use std::env;

use crate::{
    AccessMode, Config, FilesystemPolicy, FilesystemRule, FilesystemTarget, PathSelector,
    PlatformId, PreflightError, ResolvedProfile, RunError, Sandbox,
};

/// A trusted, parsed document before platform and profile selection.
pub struct ProfileFile(pub(crate) Config);

/// Built-in access policies independent of the program being launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Only the platform runtime.
    Minimal,
    /// Read the workspace and platform runtime.
    Standard,
    /// Read the workspace with unrestricted IP networking.
    StandardOnline,
    /// Permit workspace edits, preserving protected paths.
    Workspace,
    /// Edit the workspace with unrestricted IP networking.
    WorkspaceOnline,
    /// Write build artifacts under dist.
    Build,
}

impl ProfileFile {
    /// Selects a named profile for this host. Required approval remains enforced at launch.
    pub fn profile(&self, name: &str) -> Result<Sandbox, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.0.resolve_for_platform(name, platform)?;
        Sandbox::from_profile(&profile, &env::current_dir()?, None)
    }
}

impl Preset {
    /// All built-ins in the order displayed by the CLI.
    pub const ALL: [Self; 6] = [
        Self::Standard,
        Self::StandardOnline,
        Self::Minimal,
        Self::Workspace,
        Self::WorkspaceOnline,
        Self::Build,
    ];

    /// Resolve a built-in by its exported name. Unknown names do not use defaults.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.name() == name)
    }

    /// Export a built-in for a binding. Only fixed enum values enter TOML.
    pub fn for_windows(
        self,
        mode: crate::WindowsBackendMode,
        os_pipes: bool,
        os_sockets: bool,
    ) -> String {
        let mut source = self.toml().to_owned();
        let engine = match mode {
            crate::WindowsBackendMode::Auto => "auto",
            crate::WindowsBackendMode::Acl => "acl",
            crate::WindowsBackendMode::Mxc => "mxc",
        };
        let name = self.name();
        source.push_str(&format!(
            "\n[profiles.{name}.platforms.windows]\nbackend = \"{engine}\"\n"
        ));
        if os_pipes && !matches!(self, Self::StandardOnline | Self::WorkspaceOnline) {
            source.push_str(&format!("\n[profiles.{name}.platforms.windows.local_ipc]\nwindows_named_pipe_mode = \"os_policy\"\n"));
        }
        if os_sockets && !matches!(self, Self::StandardOnline | Self::WorkspaceOnline) {
            source.push_str(&format!(
                "\n[profiles.{name}.platforms.windows.network]\nunix_socket_mode = \"enabled\"\n"
            ));
        }
        source
    }

    /// Export a preset with native preferences and optional runtime overrides.
    /// Omitting the selection preserves the preset's own system paths.
    /// Extra paths must use absolute paths for the current platform.
    pub fn configured_toml(
        self,
        mode: crate::WindowsBackendMode,
        os_pipes: bool,
        os_sockets: bool,
        access: Option<crate::SystemAccess>,
        paths: &[String],
    ) -> Result<String, crate::ReportedConfigError> {
        use crate::{ConfigError, SystemAccess};
        use toml::{Table, Value};
        let source = self.for_windows(mode, os_pipes, os_sockets);
        if access.is_none() && paths.is_empty() {
            return Ok(source);
        }

        // Change only the selected table, including inherited online presets.
        // A path is always a single TOML value, even with quotes or newlines.
        let invalid = || ConfigError::InvalidToml {
            message: "Cannot export the built-in runtime settings.".into(),
            location: None,
            context: None,
        };
        let mut document = source.parse::<Table>().map_err(|_| invalid())?;
        let runtime = document
            .get_mut("profiles")
            .and_then(|profiles| profiles.get_mut(self.name()))
            .and_then(Value::as_table_mut)
            .ok_or_else(invalid)?
            .entry("runtime")
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(invalid)?;
        if let Some(access) = access {
            let name = match access {
                SystemAccess::Minimal => "minimal",
                SystemAccess::Standard => "standard",
                SystemAccess::Custom => "custom",
            };
            runtime.insert("system_access".into(), Value::String(name.into()));
        }
        if !paths.is_empty() {
            runtime.insert(
                "system_paths".into(),
                Value::Array(paths.iter().cloned().map(Value::String).collect()),
            );
        }
        let source = toml::to_string(&document).map_err(|_| invalid())?;
        let config = Config::from_toml_reported(&source)?;
        let platform = PlatformId::current().map_err(|e| ConfigError::InvalidValue {
            profile: self.name().into(),
            field: "platform".into(),
            value: e.to_string(),
            context: None,
        })?;
        config
            .resolve_default_for_platform(platform)
            .map_err(|e| config.report_error(e))?;
        Ok(source)
    }

    /// Stable CLI and exported profile name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Standard => "standard",
            Self::StandardOnline => "standard-online",
            Self::WorkspaceOnline => "workspace-online",
            Self::Workspace => "workspace",
            Self::Build => "build",
        }
    }

    /// Concise description of the access granted by this policy.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Minimal => "Read only the platform runtime",
            Self::Standard => "Read the workspace and platform runtime",
            Self::StandardOnline => {
                "Read the workspace with full IP access, including localhost and LAN"
            }
            Self::WorkspaceOnline => {
                "Edit the workspace with full IP access, including localhost and LAN"
            }
            Self::Workspace => "Edit the workspace with protected Git metadata",
            Self::Build => "Write build artifacts under dist",
        }
    }

    /// Returns the same document the resolver uses without filesystem access.
    pub const fn toml(self) -> &'static str {
        match self {
            Self::Minimal => include_str!("../assets/profiles/minimal.toml"),
            Self::Standard => concat!(
                "default_profile = \"standard\"\n",
                include_str!("../assets/profiles/standard.toml")
            ),
            Self::StandardOnline => concat!(
                "default_profile = \"standard-online\"\n",
                include_str!("../assets/profiles/standard.toml"),
                include_str!("../assets/profiles/standard-online.toml")
            ),
            Self::WorkspaceOnline => concat!(
                "default_profile = \"workspace-online\"\n",
                include_str!("../assets/profiles/workspace.toml"),
                include_str!("../assets/profiles/workspace-online.toml")
            ),
            Self::Workspace => concat!(
                "default_profile = \"workspace\"\n",
                include_str!("../assets/profiles/workspace.toml")
            ),
            Self::Build => include_str!("../assets/profiles/build.toml"),
        }
    }

    pub(crate) fn inline_policy(
        self,
        profile: &ResolvedProfile,
        write_workspace: bool,
    ) -> Result<FilesystemPolicy, RunError> {
        let base = profile.policy().filesystem();
        if !write_workspace || matches!(self, Self::Workspace | Self::WorkspaceOnline) {
            return Ok(base.clone());
        }

        // Replace only the implicit workspace read on an embedded policy.
        // Keep the rule order and every restriction on narrower scopes.
        let write = FilesystemRule::new(PathSelector::workspace_root(), AccessMode::Write);
        let mut rules = base.entries().to_vec();
        if let Some(rule) = rules.iter_mut().find(|rule| {
            rule.target() == &FilesystemTarget::Scope(PathSelector::workspace_root())
                && rule.access() == AccessMode::Read
        }) {
            *rule = write;
        } else {
            rules.push(write);
        }
        let mut fs = FilesystemPolicy::restricted(rules);
        if let Some(depth) = base.glob_scan_max_depth() {
            fs = fs.with_glob_scan_max_depth(depth)?;
        }
        for path in base.protected_relative_paths() {
            fs = fs.with_additional_protected_relative_path(path)?;
        }
        Ok(fs)
    }

    /// Resolves the document returned by `profile export`.
    pub fn resolve(self) -> Result<ResolvedProfile, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        Ok(Config::from_toml(self.toml())?.resolve_default_for_platform(platform)?)
    }
}
