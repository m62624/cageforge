// SPDX-License-Identifier: Apache-2.0

//! Resolve a profile once for a host, then derive its approval request from
//! the same paths, environment and policy ceiling as the base composition.

use crate::runtime::{bind_policy, checked_context, runtime_context};
use crate::{
    Config, EffectiveSandbox, PathResolutionContext, PermissionMode, PlatformId, PolicyCeiling,
    PreflightAccessError, PreflightError, PreflightIdentity, PreflightPlan, ResolvedProfile,
    RunError, RuntimeInputError, Sandbox,
};
use std::path::Path;

/// A trusted configuration before platform and profile selection.
pub struct ProfileFile(pub(crate) Config);

/// Host paths and effective policy for a resolved TOML profile.
/// Creating these inputs neither grants permissions nor starts a process.
pub struct ProfileInputs<'a> {
    profile: &'a ResolvedProfile,
    context: PathResolutionContext,
    effective: EffectiveSandbox,
    ceiling: PolicyCeiling,
}

/// Shared serializer for the Python and JVM binding adapters.
#[doc(hidden)]
pub struct BindingProfile {
    pub paths: Vec<(String, String)>,
    pub system: Option<String>,
    pub system_paths: Option<Vec<String>>,
    pub temp: String,
    pub description: Option<String>,
    pub windows_backend: String,
    pub windows_os_pipes: bool,
    pub windows_os_sockets: bool,
}

impl ProfileFile {
    /// Bind the profile named by the document's default_profile field.
    pub fn default_profile(&self) -> Result<Sandbox, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.0.resolve_default_for_platform(platform)?;
        Sandbox::from_profile(&profile, &std::env::current_dir()?, None)
    }

    /// Select a profile and bind relative paths to the current directory.
    pub fn profile(&self, name: &str) -> Result<Sandbox, RunError> {
        let platform = PlatformId::current().map_err(PreflightError::from)?;
        let profile = self.0.resolve_for_platform(name, platform)?;
        Sandbox::from_profile(&profile, &std::env::current_dir()?, None)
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
            profile
                .command()
                .and_then(|cmd| cmd.working_directory())
                .is_some(),
        )?;
        let environment = profile
            .command()
            .map(|command| command.environment().clone())
            .unwrap_or_default();
        let (effective, ceiling) = bind_policy(
            profile.policy(),
            &environment,
            &roots,
            profile.approval().mode(),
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
        })
    }

    pub(crate) fn into_components(
        self,
    ) -> (PathResolutionContext, EffectiveSandbox, PolicyCeiling) {
        (self.context, self.effective, self.ceiling)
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
            self.ceiling.environment(),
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
