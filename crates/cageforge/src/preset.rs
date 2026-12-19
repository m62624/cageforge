// SPDX-License-Identifier: Apache-2.0

//! Embedded, exportable policies. Only compile-time constants enter the TOML.

use std::env;

use crate::{Config, PlatformId, PreflightError, ResolvedProfile, RunError, SandboxRuntime};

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

    /// Exports the complete standalone input to the profile resolver.
    pub fn toml(self) -> String {
        self.document(false)
    }

    fn document(self, write_workspace: bool) -> String {
        let name = self.name();
        let description = self.description();
        let mut text = format!(
            r#"default_profile = "{name}"

[profiles.{name}]
description = "{description}"
workspace_roots = {{ "." = true }}

[profiles.{name}.filesystem]
mode = "restricted"
rules = [
  {{ target = "minimal", access = "read" }},
"#
        );
        if self != Self::Minimal || write_workspace {
            let access = if self == Self::Workspace || write_workspace {
                "write"
            } else {
                "read"
            };
            text.push_str(&format!(
                "  {{ target = \"workspace-root\", access = \"{access}\" }},\n"
            ));
        }
        if matches!(self, Self::Rust | Self::Build) {
            let path = if self == Self::Rust { "target" } else { "dist" };
            text.push_str(&format!(
                "  {{ target = \"workspace\", path = \"{path}\", access = \"write\" }},\n"
            ));
        }
        text.push_str(&format!(
            "]\n\n[profiles.{name}.network]\nmode = \"disabled\"\n"
        ));
        let (program, key, value) = match self {
            Self::Python => ("python3", "PYTHONDONTWRITEBYTECODE", "1"),
            Self::Node => ("node", "NODE_DISABLE_COMPILE_CACHE", "1"),
            Self::Rust => ("cargo", "CARGO_NET_OFFLINE", "true"),
            _ => return text,
        };
        text.push_str(&format!(
            r#"
[profiles.{name}.command]
program = "{program}"

[profiles.{name}.command.environment]
inherit = "core"
set = {{ {key} = "{value}" }}
"#
        ));
        text
    }

    /// Resolves the same TOML that a user receives from `profile export`.
    pub fn resolve(self) -> Result<ResolvedProfile, RunError> {
        self.resolve_inline(false)
    }

    pub(crate) fn resolve_inline(self, write_workspace: bool) -> Result<ResolvedProfile, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        Ok(Config::from_toml(&self.document(write_workspace))?
            .resolve_default_for_platform(platform)?)
    }
}
