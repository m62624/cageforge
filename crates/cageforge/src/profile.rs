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
        // the host opens a launch backend or prepares native helpers.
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
