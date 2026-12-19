// SPDX-License-Identifier: Apache-2.0

//! Embedded, exportable policies. Only compile-time constants enter the TOML.

use std::env;

use crate::{
    AccessMode, CommandRequest, Config, FilesystemPolicy, FilesystemRule, FilesystemTarget,
    PathSelector, PlatformId, PreflightError, ResolvedProfile, RunError, SandboxRuntime,
};

/// A trusted, parsed document before platform and profile selection.
pub struct ProfileFile(pub(crate) Config);

/// Built-in policies for one command or an explicitly selected development tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Only the platform runtime.
    Minimal,
    /// Read the workspace and platform runtime.
    ReadOnly,
    /// Permit workspace edits, preserving protected paths.
    Workspace,
    /// Write build artifacts under dist.
    Build,
    /// Python with bytecode writes disabled.
    Python,
    /// Node with its compile cache disabled.
    Node,
    /// Cargo in offline mode with writes under target.
    Rust,
}

impl ProfileFile {
    /// Selects a named profile for this host. Required approval remains enforced at launch.
    pub fn profile(&self, name: &str) -> Result<SandboxRuntime, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.0.resolve_for_platform(name, platform)?;
        SandboxRuntime::from_profile(&profile, &env::current_dir()?, None)
    }
}

impl Preset {
    /// All built-ins in the order displayed by the CLI.
    pub const ALL: [Self; 7] = [
        Self::Minimal,
        Self::ReadOnly,
        Self::Workspace,
        Self::Build,
        Self::Python,
        Self::Node,
        Self::Rust,
    ];

    /// Stable CLI and exported profile name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::ReadOnly => "read-only",
            Self::Workspace => "workspace",
            Self::Build => "build",
            Self::Python => "python",
            Self::Node => "node",
            Self::Rust => "rust",
        }
    }

    /// Concise description of the additional access or runtime settings.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Minimal => "Read only the platform runtime",
            Self::ReadOnly => "Read the workspace and platform runtime",
            Self::Workspace => "Edit the workspace with protected Git metadata",
            Self::Build => "Write build artifacts under dist",
            Self::Python => "Read the workspace without Python bytecode writes",
            Self::Node => "Read the workspace without the Node compile cache",
            Self::Rust => "Run Cargo offline and write artifacts under target",
        }
    }

    /// Returns the same document the resolver uses without filesystem access.
    pub const fn toml(self) -> &'static str {
        match self {
            Self::Minimal => include_str!("../assets/profiles/minimal.toml"),
            Self::ReadOnly => include_str!("../assets/profiles/read-only.toml"),
            Self::Workspace => include_str!("../assets/profiles/workspace.toml"),
            Self::Build => include_str!("../assets/profiles/build.toml"),
            Self::Python => include_str!("../assets/profiles/python.toml"),
            Self::Node => include_str!("../assets/profiles/node.toml"),
            Self::Rust => include_str!("../assets/profiles/rust.toml"),
        }
    }

    pub(crate) fn inline_policy(
        self,
        write_workspace: bool,
    ) -> Result<(FilesystemPolicy, Option<CommandRequest>), RunError> {
        let profile = self.resolve()?;
        let base = profile.policy().filesystem();
        let command = profile.command().cloned();
        if !write_workspace || self == Self::Workspace {
            return Ok((base.clone(), command));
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
        Ok((fs, command))
    }

    /// Resolves the document returned by `profile export`.
    pub fn resolve(self) -> Result<ResolvedProfile, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        Ok(Config::from_toml(self.toml())?.resolve_default_for_platform(platform)?)
    }
}
