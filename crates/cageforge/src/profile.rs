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

    /// Resolve a profile's base before binding an explicit runtime context.
    ///
    /// Pass the host override or the document directory when available.
    /// Profiles with relative paths require a base. Only self-contained
    /// profiles may fall back to the process working directory.
    pub fn resolve_base(
        profile: &ResolvedProfile,
        base: Option<&Path>,
    ) -> Result<PathBuf, RunError> {
        match base {
            Some(base) => {
                crate::PathSelector::absolute(base)?;
                Ok(base.to_owned())
            }
            None if profile.requires_base() => Err(RunError::MissingBase),
            None => Ok(std::env::current_dir()?),
        }
    }

    fn bind(&self, profile: &ResolvedProfile) -> Result<Sandbox, RunError> {
        let cwd = Self::resolve_base(profile, self.base.as_deref())?;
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
        let inputs = Self::compose(profile, current_directory, minimal_path, host)?;
        // Keep ordinary profile binding lazy. Glob requirements are the
        // only engine-dependent inputs at this stage, before any command.
        #[cfg(target_os = "windows")]
        {
            let requirements = inputs.effective.filesystem().requirements();
            if requirements.globs() {
                let selected = crate::WindowsBackend::select_mode(profile.windows_backend())
                    .map_err(|error| RuntimeInputError::Windows(Box::new(error)))?;
                crate::WindowsBackend::check_compatibility(selected, requirements, None)
                    .map_err(|error| RuntimeInputError::Windows(Box::new(error)))?;
            }
        }
        Ok(inputs)
    }

    /// Inspect a resolved profile against the engine selected by a host
    /// probe. This uses the same path base and inherited limits as [Self::resolve].
    /// It never opens a backend or returns inputs that could authorize a launch.
    #[cfg(target_os = "windows")]
    pub fn inspect_windows(
        profile: &'a ResolvedProfile,
        current_directory: &Path,
        selected: crate::WindowsBackendMode,
    ) -> Result<(), RuntimeInputError> {
        let inputs = Self::compose(profile, current_directory, None, None)?;
        crate::WindowsBackend::check_compatibility(
            selected,
            inputs.effective.filesystem().requirements(),
            None,
        )
        .map_err(|error| RuntimeInputError::Windows(Box::new(error)))
    }

    fn compose(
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
        let context = runtime_context(current_directory, &roots, minimal_path, profile.system())?;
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
        Ok(Self {
            profile,
            context,
            effective,
            ceiling,
            environment,
        })
    }

    /// Bind these exact inputs to the host's verified helpers. Validate the
    /// selected backend immediately unless a preflight decision is required.
    /// In that case only an explicit check, session start or approved launch
    /// opens the backend.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn into_sandbox(self, helpers: &crate::NativeHelpers) -> Result<Sandbox, RunError> {
        let preflight = matches!(
            self.profile.approval().mode(),
            PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand
        );
        let sandbox = Sandbox::from_inputs(self, Some(helpers))?;
        if !preflight {
            sandbox.prepare_backend()?;
        }
        Ok(sandbox)
    }

    pub(crate) fn into_components(
        self,
    ) -> (
        &'a ResolvedProfile,
        PathResolutionContext,
        EffectiveSandbox,
        PolicyCeiling,
    ) {
        (self.profile, self.context, self.effective, self.ceiling)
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
