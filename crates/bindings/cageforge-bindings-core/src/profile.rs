// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use cageforge::{Config, PlatformId, ReportedConfigError, ResolvedProfile};

/// Shared serializer for the Python and JVM binding adapters.
pub struct BindingProfile {
    pub current_dir: Option<String>,
    pub env: Vec<(String, String)>,
    pub paths: Vec<(String, String)>,
    pub system: Option<String>,
    pub system_paths: Option<Vec<String>>,
    pub temp: String,
    pub description: Option<String>,
    pub linux_gui: String,
    pub windows_backend: String,
    pub windows_os_pipes: bool,
    pub windows_os_sockets: bool,
    pub domains: Vec<(String, cageforge::DomainAccess)>,
    pub network_limits: Option<cageforge::NetworkLimits>,
    pub approval: cageforge::ApprovalConfig,
    pub offline: bool,
}

/// Present the preflight capability with the same enum as the owning policy.
pub fn review_linux_gui(display: Option<cageforge::DisplayCapability>) -> cageforge::LinuxGuiMode {
    use cageforge::{DisplayCapability as Display, LinuxGuiMode as Mode};
    match display {
        None => Mode::Disabled,
        Some(Display::WaylandOrX11) => Mode::Auto,
        Some(Display::Wayland) => Mode::Wayland,
        Some(Display::X11) => Mode::X11,
    }
}

impl BindingProfile {
    /// Encode values as TOML and apply the same validation as a trusted file.
    pub fn into_toml(self) -> Result<String, ReportedConfigError> {
        use toml::{Table, Value};
        let invalid = |field: &str, message: &str| cageforge::ConfigError::InvalidValue {
            profile: "default".into(),
            field: field.into(),
            value: message.into(),
            context: None,
        };
        let system = match (self.system, self.system_paths) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "filesystem.system",
                    "Select one system set or supply a list of paths.",
                )
                .into());
            }
            (None, Some(paths)) => Value::Array(paths.into_iter().map(Value::String).collect()),
            (name, None) => Value::String(name.unwrap_or_else(|| "standard".into())),
        };
        let mut profile = Table::new();
        if let Some(text) = self.description {
            profile.insert("description".into(), Value::String(text));
        }
        let mut command = Table::new();
        if let Some(directory) = self.current_dir {
            command.insert("working_directory".into(), Value::String(directory));
        }
        if !self.env.is_empty() {
            // Fold edits in call order with the native environment's identity
            // before encoding the final assignments as a TOML map.
            let mut spec = cageforge::EnvironmentSpec::inherit_core();
            for (key, value) in self.env {
                spec = spec.with_var(key, value).map_err(|source| {
                    cageforge::ConfigError::Command {
                        profile: "default".into(),
                        source,
                        context: None,
                    }
                })?;
            }
            let mut set = Table::new();
            for (key, edit) in spec.overrides() {
                if let cageforge::EnvironmentOverride::Set(value) = edit {
                    let key = key.to_str().ok_or_else(|| {
                        invalid(
                            "command.environment.set",
                            "Expected a Unicode variable name.",
                        )
                    })?;
                    let value = value.to_str().ok_or_else(|| {
                        invalid("command.environment.set", "Expected a Unicode value.")
                    })?;
                    set.insert(key.into(), Value::String(value.into()));
                }
            }
            let mut environment = Table::new();
            environment.insert("set".into(), Value::Table(set));
            command.insert("environment".into(), Value::Table(environment));
        }
        if !command.is_empty() {
            profile.insert("command".into(), Value::Table(command));
        }
        let mut filesystem = Table::new();
        filesystem.insert("system".into(), system);
        filesystem.insert("temp".into(), Value::String(self.temp));
        let paths = self
            .paths
            .into_iter()
            .map(|(path, access)| {
                let mut rule = Table::new();
                rule.insert("path".into(), Value::String(path));
                rule.insert("access".into(), Value::String(access));
                Value::Table(rule)
            })
            .collect();
        filesystem.insert("paths".into(), Value::Array(paths));
        profile.insert("filesystem".into(), Value::Table(filesystem));
        if let Some(limits) = self.network_limits {
            let mut table = Table::new();
            if let Some(bytes) = limits.bytes {
                let bytes = i64::try_from(bytes.get()).map_err(|_| {
                    invalid(
                        "network_limits.bytes",
                        "Enter a positive 64-bit TOML integer.",
                    )
                })?;
                table.insert("bytes".into(), Value::Integer(bytes));
            }
            if let Some(count) = limits.connections {
                table.insert("connections".into(), Value::Integer(count.get().into()));
            }
            if !table.is_empty() {
                profile.insert("network_limits".into(), Value::Table(table));
            }
        }
        if self.offline && !self.domains.is_empty() {
            return Err(invalid("network.domains", "Remove domains or enable the network.").into());
        }
        if !self.domains.is_empty() {
            let mut network = Table::new();
            network.insert("mode".into(), Value::String("enabled".into()));
            network.insert("domain_mode".into(), Value::String("restricted".into()));
            let entries = self
                .domains
                .into_iter()
                .map(|(pattern, access)| {
                    let mut entry = Table::new();
                    entry.insert("pattern".into(), Value::String(pattern));
                    entry.insert(
                        "access".into(),
                        Value::String(
                            match access {
                                cageforge::DomainAccess::Allow => "allow",
                                cageforge::DomainAccess::Deny => "deny",
                            }
                            .into(),
                        ),
                    );
                    Value::Table(entry)
                })
                .collect();
            network.insert("domains".into(), Value::Array(entries));
            profile.insert("network".into(), Value::Table(network));
        }
        if self.approval != cageforge::ApprovalConfig::default() {
            profile.insert(
                "approval".into(),
                Value::try_from(self.approval)
                    .map_err(|_| invalid("approval", "Cannot encode the approval settings."))?,
            );
        }
        let mut windows = Table::new();
        windows.insert("backend".into(), Value::String(self.windows_backend));
        for (enabled, section, name, value) in [
            (
                self.windows_os_pipes,
                "local_ipc",
                "windows_named_pipe_mode",
                "os_policy",
            ),
            (
                self.windows_os_sockets,
                "network",
                "unix_socket_mode",
                "enabled",
            ),
        ] {
            if enabled {
                let mut settings = Table::new();
                settings.insert(name.into(), Value::String(value.into()));
                windows.insert(section.into(), Value::Table(settings));
            }
        }
        let mut platforms = Table::new();
        // Leave existing disabled profiles byte-for-byte unchanged.
        if self.linux_gui != cageforge::LinuxGuiMode::Disabled.as_str() {
            let mut gui = Table::new();
            gui.insert("mode".into(), Value::String(self.linux_gui));
            let mut linux = Table::new();
            linux.insert("gui".into(), Value::Table(gui));
            platforms.insert("linux".into(), Value::Table(linux));
        }
        platforms.insert("windows".into(), Value::Table(windows));
        profile.insert("platforms".into(), Value::Table(platforms));
        let mut profiles = Table::new();
        profiles.insert("default".into(), Value::Table(profile));
        let mut root = Table::new();
        root.insert("default_profile".into(), Value::String("default".into()));
        root.insert("profiles".into(), Value::Table(profiles));
        let source = toml::to_string(&root)
            .map_err(|_| invalid("filesystem", "Cannot encode profile values."))?;
        let config = Config::from_toml_reported(&source)?;
        let platform =
            PlatformId::current().map_err(|_| invalid("platform", "Unsupported platform."))?;
        config
            .resolve_default_for_platform(platform)
            .map_err(|e| config.report_error(e))?;
        Ok(source)
    }
}

/// Empty adapter names select the configured default, just like omitted names.
pub fn resolve_profile(
    config: &Config,
    profile_name: Option<&str>,
) -> Result<ResolvedProfile, ReportedConfigError> {
    let platform = PlatformId::current().map_err(|error| cageforge::ConfigError::InvalidValue {
        profile: profile_name.unwrap_or("default").to_owned(),
        field: "platform".to_owned(),
        value: error.to_string(),
        context: None,
    })?;
    match profile_name {
        Some(name) if !name.is_empty() => config.resolve_for_platform(name, platform),
        _ => config.resolve_default_for_platform(platform),
    }
    .map_err(|error| config.report_error(error))
}

/// An explicit host directory takes precedence over the source document.
pub fn profile_base(
    config: &Config,
    profile: &ResolvedProfile,
    base: Option<&Path>,
) -> Result<PathBuf, cageforge::RunError> {
    cageforge::ProfileFile::resolve_base(profile, base.or_else(|| config.base_directory()))
}
