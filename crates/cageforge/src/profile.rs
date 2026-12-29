// SPDX-License-Identifier: Apache-2.0

//! Resolve a profile once for a host, then derive its approval request from
//! the same paths, environment and policy ceiling as the base composition.

use crate::runtime::{bind_policy, checked_context, runtime_context};
use crate::{
    Config, EffectiveSandbox, PathResolutionContext, PermissionMode, PlatformId, PolicyCeiling,
    PreflightAccessError, PreflightError, PreflightIdentity, PreflightPlan, ResolvedProfile,
    RunError, RuntimeInputError, Sandbox,
};
use std::path::{Path, PathBuf};

/// A trusted configuration before platform and profile selection.
pub struct ProfileFile {
    config: Config,
    base: Option<PathBuf>,
    ceiling: Option<PolicyCeiling>,
    helpers: Option<Box<crate::NativeHelpers>>,
}

/// Host paths and effective policy for a resolved TOML profile.
/// Creating these inputs neither grants permissions nor starts a process.
pub struct ProfileInputs<'a> {
    profile: &'a ResolvedProfile,
    context: PathResolutionContext,
    effective: EffectiveSandbox,
    ceiling: PolicyCeiling,
    environment: crate::EnvironmentSpec,
}

/// Shared serializer for the Python and JVM binding adapters.
#[doc(hidden)]
pub struct BindingProfile {
    pub current_dir: Option<String>,
    pub env: Vec<(String, String)>,
    pub paths: Vec<(String, String)>,
    pub system: Option<String>,
    pub system_paths: Option<Vec<String>>,
    pub temp: String,
    pub description: Option<String>,
    pub windows_backend: String,
    pub windows_os_pipes: bool,
    pub windows_os_sockets: bool,
    pub domains: Vec<(String, crate::DomainAccess)>,
    pub network_limits: Option<crate::NetworkLimits>,
    pub approval: crate::ApprovalConfig,
    pub offline: bool,
}

impl ProfileFile {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            base: config.base_directory().map(Path::to_owned),
            config,
            ceiling: None,
            helpers: None,
        }
    }

    /// Inspect the loaded document without running a command.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Use a host-supplied absolute base instead of the file directory.
    /// The base resolves relative paths in this document and grants no access by itself.
    pub fn with_base(mut self, base: impl AsRef<Path>) -> Result<Self, RunError> {
        let path = base.as_ref();
        // Validate a native filesystem path, including Windows drive prefixes.
        crate::PathSelector::absolute(path)?;
        self.base = Some(path.to_owned());
        Ok(self)
    }

    /// Intersect the selected profile with an independent, reusable owner limit.
    pub fn with_ceiling(mut self, limit: &PolicyCeiling) -> Self {
        self.ceiling = PolicyCeiling::intersection(self.ceiling.into_iter().chain([limit.clone()]));
        self
    }

    /// Use the host's verified helpers for profiles selected from this document.
    /// Selecting a profile rechecks the files and fails if they have changed.
    /// The TOML document cannot choose or override helper paths.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn with_helpers(mut self, set: &crate::NativeHelpers) -> Self {
        self.helpers = Some(Box::new(set.clone()));
        self
    }

    fn bind(&self, profile: &ResolvedProfile) -> Result<Sandbox, RunError> {
        let cwd = match &self.base {
            Some(base) => base.clone(),
            None if profile.requires_base() => return Err(RunError::MissingBase),
            None => std::env::current_dir()?,
        };
        Sandbox::bind_profile(
            profile,
            &cwd,
            None,
            self.ceiling.as_ref(),
            self.helpers.as_deref(),
        )
    }

    /// Bind the profile named by the document's default_profile field.
    pub fn default_profile(&self) -> Result<Sandbox, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.config.resolve_default_for_platform(platform)?;
        self.bind(&profile)
    }

    /// Select a profile using the base captured when loading its document.
    pub fn profile(&self, name: &str) -> Result<Sandbox, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.config.resolve_for_platform(name, platform)?;
        self.bind(&profile)
    }
}

impl<'a> ProfileInputs<'a> {
    /// Resolves relative paths against an absolute host directory.
    /// A runtime-only profile defaults to the system runtime directory.
    /// Pass `None` for the platform's default minimal root. On Linux the
    /// runtime aliases also apply when the host supplies a custom root.
    pub fn resolve(
        profile: &'a ResolvedProfile,
        current_directory: &Path,
        minimal_path: Option<&Path>,
    ) -> Result<Self, RuntimeInputError> {
        Self::resolve_with_ceiling(profile, current_directory, minimal_path, None)
    }

    /// Apply the host limit in addition to all inherited profile limits.
    pub fn resolve_with_ceiling(
        profile: &'a ResolvedProfile,
        current_directory: &Path,
        minimal_path: Option<&Path>,
        host: Option<&PolicyCeiling>,
    ) -> Result<Self, RuntimeInputError> {
        let owner = PolicyCeiling::intersection(
            host.cloned()
                .into_iter()
                .chain(profile.ceiling(current_directory)?),
        );
        // A relative path has a base, not an implicit read grant.
        let roots = [current_directory.to_owned()];
        let context = runtime_context(
            current_directory,
            &roots,
            minimal_path,
            profile.executable_roots(),
            profile.system(),
        )?;
        let context = checked_context(
            profile.policy(),
            context.with_temp(profile.temp()),
            profile.working_directory().is_some(),
        )?;
        let environment = profile.environment().clone();
        let (effective, ceiling) = bind_policy(
            profile.policy(),
            &environment,
            &roots,
            profile.approval().mode(),
            owner,
            &context,
        )?;
        // A profile can inherit a glob. Check the composed policy before
        // any binding opens a launch backend or prepares native helpers.
        #[cfg(target_os = "windows")]
        if effective.filesystem().requirements().globs()
            && crate::WindowsBackend::select_mode(profile.windows_backend())
                .map_err(|error| RuntimeInputError::Windows(Box::new(error)))?
                == crate::WindowsBackendMode::Mxc
        {
            return Err(RuntimeInputError::Windows(Box::new(
                crate::WindowsBackendError::MxcGlobUnsupported,
            )));
        }
        Ok(Self {
            profile,
            context,
            effective,
            ceiling,
            environment,
        })
    }

    pub(crate) fn into_components(
        self,
    ) -> (PathResolutionContext, EffectiveSandbox, PolicyCeiling) {
        (self.context, self.effective, self.ceiling)
    }

    /// The effective session budget after applying all owner limits.
    pub fn network_limits(&self) -> crate::NetworkLimits {
        self.effective.network().network_limits()
    }

    /// Returns the context used to resolve this profile.
    pub fn context(&self) -> &PathResolutionContext {
        &self.context
    }

    /// Builds the approval request for the configured program, if any.
    /// The host can add another program with [`PreflightPlan::with_process_program`]
    /// before approval. It must still check the executable at launch.
    pub fn preflight(&self, identity: PreflightIdentity) -> Result<PreflightPlan, PreflightError> {
        let plan = PreflightPlan::from_policy_with_ceiling(
            self.profile.policy(),
            &self.context,
            self.effective.clone(),
            &self.environment,
            &self.ceiling,
            identity,
        )?;
        match self.profile.command() {
            Some(command) => {
                plan.with_process_program(command.command().program().to_string_lossy())
            }
            None => Ok(plan),
        }
    }

    /// Returns the initial sandbox only when the profile permits a launch
    /// without a grant. For preflight, use [`PreflightPlan::authorize`].
    pub fn into_base(self) -> Result<EffectiveSandbox, PreflightAccessError> {
        match self.profile.approval().mode() {
            PermissionMode::Disabled | PermissionMode::OnDemand => Ok(self.effective),
            PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand => {
                Err(PreflightAccessError::GrantRequired)
            }
        }
    }
}

impl BindingProfile {
    /// Encode values as TOML and apply the same validation as a trusted file.
    pub fn into_toml(self) -> Result<String, crate::ReportedConfigError> {
        use toml::{Table, Value};
        let invalid = |field: &str, message: &str| crate::ConfigError::InvalidValue {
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
            let mut spec = crate::EnvironmentSpec::inherit_core();
            for (key, value) in self.env {
                spec = spec
                    .with_var(key, value)
                    .map_err(|source| crate::ConfigError::Command {
                        profile: "default".into(),
                        source,
                        context: None,
                    })?;
            }
            let mut set = Table::new();
            for (key, edit) in spec.overrides() {
                if let crate::EnvironmentOverride::Set(value) = edit {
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
                                crate::DomainAccess::Allow => "allow",
                                crate::DomainAccess::Deny => "deny",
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
        if self.approval != crate::ApprovalConfig::default() {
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
