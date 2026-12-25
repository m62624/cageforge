// SPDX-License-Identifier: Apache-2.0

//! Synchronous launches. A runtime binds one immutable policy to its host paths.
//! Per-command plans retain the exact argv through preflight and native launch.

use crate::BackendSession;
#[cfg(target_os = "linux")]
use crate::LinuxBackend as HostBackend;
#[cfg(target_os = "macos")]
use crate::MacosBackend as HostBackend;
#[cfg(target_os = "windows")]
use crate::WindowsBackend as HostBackend;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Weak};
use std::thread;

use crate::runtime::{bind_policy, runtime_context};
use crate::{
    AccessMode, ApprovalConfig, Backend, BackendRequest, CommandRequest, DomainAccess, DomainMode,
    EffectiveSandbox, EnvironmentSpec, FilesystemPolicy, FilesystemRule, GatewayConfig,
    NetworkPolicy, PathResolutionContext, PathSelector, PermissionGrant, PermissionMode,
    PolicyCeiling, PreflightAccessError, PreflightIdentity, PreflightPlan, RunError,
    RuntimeInputError, SandboxChild, SandboxExecutionError, SandboxPolicy, StdioSpec,
    resolve_lexical_path,
};
#[cfg(feature = "config")]
use crate::{Config, Preset, ProfileFile, ProfileInputs, ResolvedProfile, StdioMode};

const STREAM_LIMIT: usize = 1024 * 1024;

/// Entry points for one command, a reusable sandbox, or a trusted TOML file.
pub struct Cageforge;

/// A command and literal arguments. Only a fresh inline policy accepts extra grants.
pub struct Command {
    source: CommandSource,
    argv: Vec<OsString>,
}

enum CommandSource {
    Inline(SandboxBuilder),
    Bound(Sandbox, Option<Weak<BackendSession>>),
    Rejected,
}

/// The reviewed command, effective policy and runtime context for one launch.
pub struct AuthorizedLaunch {
    expanded_context: Option<PathResolutionContext>,
    plan: LaunchPlan,
    effective: EffectiveSandbox,
}

/// One command with the same policy and context used for review.
pub struct LaunchPlan {
    pub(crate) session: Option<Weak<BackendSession>>,
    runtime: Sandbox,
    command: CommandRequest,
}

/// An immutable sandbox policy. Each child receives its own native boundary.
#[derive(Clone)]
pub struct Sandbox(Arc<RuntimeState>);

struct RuntimeState {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    launchers: std::sync::Mutex<LauncherCache>,
    policy: SandboxPolicy,
    effective: EffectiveSandbox,
    ceiling: PolicyCeiling,
    context: PathResolutionContext,
    template: Option<CommandRequest>,
    system_access: crate::SystemAccess,
    closed_input: bool,
    gateway: GatewayConfig,
    approval: ApprovalConfig,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    config: crate::NativeSandboxConfig,
}

// Linux pins sealed executables. macOS stages fresh helper bytes per launch.
// No prepared mount, process, grant, or transport is stored here.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Default)]
enum LauncherCache {
    #[default]
    Empty,
    Sessions(Weak<dyn Backend>),
    Configured(Arc<dyn Backend>),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy)]
enum LauncherLifetime {
    Session,
    Configuration,
}

/// A host-owned policy. Validation and path resolution happen at `build`.
#[derive(Default)]
pub struct SandboxBuilder {
    helpers: Option<Box<crate::NativeHelpers>>,
    workspace: Option<PathBuf>,
    system_access: Option<crate::SystemAccess>,
    #[cfg(target_os = "windows")]
    windows_backend: Option<crate::WindowsBackendMode>,
    #[cfg(feature = "config")]
    offline: bool,
    system_paths: Vec<PathBuf>,
    paths: Vec<(PathBuf, AccessMode)>,
    domains: Vec<String>,
    variables: Vec<(OsString, OsString)>,
    #[cfg(target_os = "windows")]
    pipes: bool,
    #[cfg(target_os = "windows")]
    sockets: bool,
    #[cfg(feature = "config")]
    preset: Option<Preset>,
}

/// Completed workload with separately bounded captures of both output streams.
#[derive(Debug)]
pub struct Output {
    /// Workload exit status, including unsuccessful exits.
    pub status: ExitStatus,
    /// First MiB of stdout.
    pub stdout: Vec<u8>,
    /// First MiB of stderr.
    pub stderr: Vec<u8>,
    /// Further stdout bytes were drained and discarded.
    pub stdout_truncated: bool,
    /// Further stderr bytes were drained and discarded.
    pub stderr_truncated: bool,
}

/// An owned native process returned by `spawn`.
pub type Child = Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>;

impl Cageforge {
    /// Manage release resources for this process's target.
    ///
    /// Inspection never installs or downloads anything.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), cageforge::HelperError> {
    /// let manager = cageforge::Cageforge::helpers();
    /// let installed = manager.embedded()?;
    /// assert_eq!(manager.resolve()?, installed);
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn helpers() -> crate::HelperManager {
        crate::helpers()
    }

    /// Starts with offline, read-only access to the current workspace.
    pub fn command(program: impl Into<OsString>) -> Command {
        Command {
            source: CommandSource::Inline(Self::builder()),
            argv: vec![program.into()],
        }
    }

    /// Starts a reusable policy with core environment variables only.
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::default()
    }

    /// Reads the selected trusted document exactly once.
    #[cfg(feature = "config")]
    pub fn from_file(path: impl AsRef<Path>) -> Result<ProfileFile, RunError> {
        Ok(ProfileFile(Config::from_file(path)?))
    }
}

impl Command {
    /// Use a verified set for this inline command only.
    ///
    /// Planning rechecks the files. Invalid files fail without a fallback.
    /// A command from an existing runtime rejects changes with [`RunError::LockedProfile`].
    pub fn helpers(self, set: &crate::NativeHelpers) -> Self {
        self.adjust(|b| b.helpers(set))
    }

    /// Appends one native argument, without shell parsing.
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.argv.push(arg.into());
        self
    }

    /// Appends native arguments in order.
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        self.argv.extend(args.into_iter().map(Into::into));
        self
    }

    fn adjust(mut self, adjust: impl FnOnce(SandboxBuilder) -> SandboxBuilder) -> Self {
        self.source = match self.source {
            CommandSource::Inline(builder) => CommandSource::Inline(adjust(builder)),
            _ => CommandSource::Rejected,
        };
        self
    }

    /// Adds a read rule to a one-shot command. Bound runtimes reject new grants.
    pub fn read(self, path: impl Into<PathBuf>) -> Self {
        self.adjust(|b| b.read(path))
    }

    /// Adds a write rule to a one-shot command. Bound runtimes reject new grants.
    pub fn write(self, path: impl Into<PathBuf>) -> Self {
        self.adjust(|b| b.write(path))
    }

    /// Allows one outbound destination pattern through the restricted gateway.
    pub fn net(self, domain: impl Into<String>) -> Self {
        self.adjust(|b| b.net(domain))
    }

    /// Sets an explicit variable on a one-shot command.
    pub fn env(self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.adjust(|b| b.env(name, value))
    }

    /// Explicitly delegates named pipes to Windows for a one-shot command.
    #[cfg(target_os = "windows")]
    pub fn windows_os_pipes(self) -> Self {
        self.adjust(SandboxBuilder::windows_os_pipes)
    }

    /// Lets Windows control pathname sockets. MXC also needs this for offline writes.
    #[cfg(target_os = "windows")]
    pub fn windows_os_sockets(self) -> Self {
        self.adjust(SandboxBuilder::windows_os_sockets)
    }

    /// Resolves argv and policy without launching a process.
    pub fn plan(self) -> Result<LaunchPlan, RunError> {
        let runtime = match self.source {
            CommandSource::Inline(builder) => builder.build()?,
            CommandSource::Bound(runtime, session) => {
                let mut plan = runtime.plan(self.argv)?;
                plan.session = session;
                return Ok(plan);
            }
            CommandSource::Rejected => return Err(RunError::LockedProfile),
        };
        runtime.plan(self.argv)
    }

    /// Starts a supervised process. Use the returned handle to manage streams.
    pub fn spawn(self) -> Result<Child, RunError> {
        self.plan()?.launch()
    }

    /// Connects terminal streams unless the profile explicitly closes input.
    pub fn status(self) -> Result<ExitStatus, RunError> {
        Ok(self.plan()?.terminal().launch()?.wait()?)
    }

    /// Closes stdin and drains stdout and stderr concurrently, retaining 1 MiB each.
    pub fn output(self) -> Result<Output, RunError> {
        let mut plan = self.plan()?;
        plan.command = plan.command.with_stdio(StdioSpec::captured());
        let mut child = plan.launch()?;
        let stdout = child.take_stdout().ok_or(RunError::MissingPipe)?;
        let stderr = child.take_stderr().ok_or(RunError::MissingPipe)?;
        // Own the child inside the scope so an early return closes the
        // boundary before scoped readers are joined.
        thread::scope(move |scope| {
            let out = thread::Builder::new().spawn_scoped(scope, move || drain(stdout))?;
            let err = thread::Builder::new().spawn_scoped(scope, move || drain(stderr))?;
            let status = child.wait()?;
            let stdout = out.join();
            let stderr = err.join();
            let (stdout, stdout_truncated) = stdout.map_err(|_| RunError::ReaderFailed)??;
            let (stderr, stderr_truncated) = stderr.map_err(|_| RunError::ReaderFailed)??;
            Ok(Output {
                status,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
            })
        })
    }
}

impl AuthorizedLaunch {
    /// Borrows the authorized command and its effective policy together.
    pub fn request(&self) -> BackendRequest<'_> {
        BackendRequest::new(&self.plan.command, &self.effective)
    }

    /// Returns the paths used to resolve the authorized policy.
    pub fn context(&self) -> &PathResolutionContext {
        self.expanded_context
            .as_ref()
            .unwrap_or_else(|| self.plan.context())
    }

    /// Returns the gateway configuration of this runtime.
    pub fn gateway(&self) -> &GatewayConfig {
        self.plan.gateway()
    }

    /// Returns the original engine choice after approval.
    #[cfg(target_os = "windows")]
    pub fn windows_backend(&self) -> crate::WindowsBackendMode {
        self.plan.windows_backend()
    }

    /// Starts the authorized command on its runtime's native backend.
    pub fn launch(self) -> Result<Child, RunError> {
        if let Some(scope) = &self.plan.session {
            let scope = scope.upgrade().ok_or(RunError::SessionClosed)?;
            scope.ensure_open()?;
            return Ok(scope.launch(self.request(), self.context(), None)?);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.expanded_context.is_none() {
            // An expansion always gets a fresh backend. Ordinary single
            // launches can reuse the configuration's native backend.
            let backend = self
                .plan
                .runtime
                .shared_backend(LauncherLifetime::Configuration)?;
            return Ok(backend.launch(self.request(), self.context())?);
        }
        let backend = self.plan.runtime.backend()?;
        Ok(backend.launch(self.request(), self.context())?)
    }
}

impl LaunchPlan {
    /// Selected platform runtime paths.
    pub fn system_access(&self) -> crate::SystemAccess {
        self.runtime.0.system_access
    }

    /// Selected engine preference for this plan.
    #[cfg(target_os = "windows")]
    pub fn windows_backend(&self) -> crate::WindowsBackendMode {
        self.runtime.0.config.backend()
    }

    /// Connects terminal streams while preserving explicit null input.
    pub fn terminal(mut self) -> Self {
        self.command = self.command.with_stdio(StdioSpec::inherited());
        if self.runtime.0.closed_input {
            self.command = self.command.without_stdin();
        }
        self
    }

    /// Returns the command selected before approval.
    pub fn command(&self) -> &CommandRequest {
        &self.command
    }

    /// Returns the bound runtime paths.
    pub fn context(&self) -> &PathResolutionContext {
        &self.runtime.0.context
    }

    /// Returns the requested sandbox policy for inspection.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.runtime.0.policy
    }

    /// Returns the selected gateway configuration.
    pub fn gateway(&self) -> &GatewayConfig {
        &self.runtime.0.gateway
    }

    /// Returns the host approval contract.
    pub fn approval(&self) -> ApprovalConfig {
        self.runtime.0.approval
    }

    /// Invokes native preparation without exposing the effective policy or spawning.
    /// This checks host compatibility and never issues a grant.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn check(&self, backend: &HostBackend) -> Result<(), SandboxExecutionError> {
        let request = BackendRequest::new(&self.command, &self.runtime.0.effective);
        backend
            .prepare(request, self.context())
            .map(|_| ())
            .map_err(|e| SandboxExecutionError::Prepare {
                source: Box::new(e),
            })
    }

    /// Creates a request for the actual executable, including an argv override.
    pub fn preflight(&self, identity: PreflightIdentity) -> Result<PreflightPlan, RunError> {
        let state = &self.runtime.0;
        let program = self
            .command
            .command()
            .program()
            .to_str()
            .ok_or(PreflightAccessError::CommandMismatch)?;
        Ok(PreflightPlan::from_policy_with_ceiling(
            &state.policy,
            &state.context,
            state.effective.clone(),
            self.command.environment(),
            &state.ceiling,
            identity,
        )?
        .with_process_program(program)?)
    }

    /// Returns the bound inputs after validating any required host grant.
    pub fn into_authorized(
        self,
        approval: Option<(PreflightIdentity, PermissionGrant)>,
    ) -> Result<AuthorizedLaunch, RunError> {
        let effective = match self.approval().mode() {
            PermissionMode::Disabled | PermissionMode::OnDemand => self.runtime.0.effective.clone(),
            PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand => {
                let (identity, grant) = approval.ok_or(PreflightAccessError::GrantRequired)?;
                self.preflight(identity)?
                    .authorize(grant)?
                    .effective()
                    .clone()
            }
        };
        Ok(AuthorizedLaunch {
            expanded_context: None,
            plan: self,
            effective,
        })
    }

    /// Use a host-approved expansion for this command only.
    /// Rebuild the request against this exact policy, ceiling and program.
    /// The approved process has its own backend and outlives the base session.
    pub fn into_escalated(
        mut self,
        identity: PreflightIdentity,
        expansion: &crate::PermissionEscalationPlan,
        grant: PermissionGrant,
    ) -> Result<AuthorizedLaunch, RunError> {
        if !matches!(
            self.approval().mode(),
            PermissionMode::OnDemand | PermissionMode::PreflightAndOnDemand
        ) {
            return Err(PreflightAccessError::EscalationDisabled.into());
        }
        if let Some(scope) = &self.session {
            scope
                .upgrade()
                .ok_or(RunError::SessionClosed)?
                .ensure_open()?;
        }
        let authorized = self
            .preflight(identity)?
            .authorize_expansion(expansion, grant)?;
        let effective = authorized.effective().clone();
        self.session = None;
        let context = authorized
            .context()
            .unwrap_or_else(|| self.context())
            .clone();
        Ok(AuthorizedLaunch {
            plan: self,
            effective,
            expanded_context: Some(context),
        })
    }

    fn launch(self) -> Result<Child, RunError> {
        self.into_authorized(None)?.launch()
    }
}

impl Sandbox {
    /// Configure a policy before choosing an execution lifetime.
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::default()
    }

    pub(crate) fn scoped_command(&self, program: OsString, scope: Weak<BackendSession>) -> Command {
        Command {
            source: CommandSource::Bound(self.clone(), Some(scope)),
            argv: vec![program],
        }
    }

    /// Builds a command using the immutable host policy.
    pub fn command(&self, program: impl Into<OsString>) -> Command {
        Command {
            source: CommandSource::Bound(self.clone(), None),
            argv: vec![program.into()],
        }
    }

    /// The command template from a trusted profile, if any.
    pub fn template(&self) -> Option<&CommandRequest> {
        self.0.template.as_ref()
    }

    /// Selects a native argv override or the profile's command for an empty vector.
    pub fn plan(&self, argv: Vec<OsString>) -> Result<LaunchPlan, RunError> {
        let state = &self.0;
        let command = match (&state.template, argv.is_empty()) {
            (Some(template), true) => template.clone(),
            (Some(template), false) => template.with_argv(argv)?,
            (None, _) => CommandRequest::from_argv(argv)?
                .with_environment(state.ceiling.environment().clone()),
        };
        Ok(LaunchPlan {
            session: None,
            runtime: self.clone(),
            command,
        })
    }

    /// Resolves a trusted profile, preserving the approval requirement until launch.
    #[cfg(feature = "config")]
    pub fn from_profile(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
    ) -> Result<Self, RunError> {
        let inputs = ProfileInputs::resolve(profile, cwd, minimal)?;
        let (context, effective, ceiling) = inputs.into_components();
        Ok(Self(Arc::new(RuntimeState {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: std::sync::Mutex::default(),
            policy: profile.policy().clone(),
            effective,
            ceiling,
            context,
            template: profile.command().cloned(),
            system_access: profile.system_access(),
            closed_input: profile.configured_stdin() == Some(StdioMode::Null),
            gateway: profile.network_gateway().clone(),
            approval: profile.approval(),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: {
                let config = crate::NativeSandboxConfig::new();
                #[cfg(target_os = "windows")]
                let config = config.with_backend(profile.windows_backend());
                config
            },
        })))
    }

    pub(crate) fn session_backend(&self) -> Result<Arc<dyn Backend>, RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.shared_backend(LauncherLifetime::Session)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(self.backend()?.into())
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn shared_backend(&self, lifetime: LauncherLifetime) -> Result<Arc<dyn Backend>, RunError> {
        let lock = || {
            self.0
                .launchers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some(backend) = lock().acquire(lifetime) {
            return Ok(backend);
        }
        // Two cold starts may probe concurrently. Publish only one verified
        // backend and release a redundant candidate after unlocking.
        let candidate = Arc::<dyn Backend>::from(self.backend()?);
        let mut slot = lock();
        if let Some(backend) = slot.acquire(lifetime) {
            return Ok(backend);
        }
        *slot = match lifetime {
            LauncherLifetime::Session => LauncherCache::Sessions(Arc::downgrade(&candidate)),
            LauncherLifetime::Configuration => LauncherCache::Configured(Arc::clone(&candidate)),
        };
        Ok(candidate)
    }

    fn backend(&self) -> Result<Box<dyn Backend>, RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let backend = crate::native_sandbox_with(
            self.0
                .config
                .clone()
                .with_network_gateway(self.0.gateway.clone()),
        )?;
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let backend = crate::native_sandbox()?;
        Ok(backend)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl LauncherCache {
    fn acquire(&mut self, lifetime: LauncherLifetime) -> Option<Arc<dyn Backend>> {
        match self {
            Self::Empty => None,
            Self::Configured(backend) => Some(Arc::clone(backend)),
            Self::Sessions(owner) => {
                let backend = owner.upgrade()?;
                if matches!(lifetime, LauncherLifetime::Configuration) {
                    *self = Self::Configured(Arc::clone(&backend));
                }
                Some(backend)
            }
        }
    }
}

impl SandboxBuilder {
    /// Bind a verified set to every command created by this runtime.
    ///
    /// This selection overrides automatic discovery, including when calling
    /// `build_with`. It never changes the default directory of another builder.
    /// Windows still requires a matching protected installation.
    pub fn helpers(mut self, set: &crate::NativeHelpers) -> Self {
        self.helpers = Some(Box::new(set.clone()));
        self
    }

    /// Select the set of read-only system roots. Add explicit paths with read.
    pub fn system_access(mut self, access: crate::SystemAccess) -> Self {
        self.system_access = Some(access);
        self
    }

    /// Include one absolute runtime path even when using Custom.
    pub fn system_read(mut self, path: impl Into<PathBuf>) -> Self {
        self.system_paths.push(path.into());
        self
    }

    /// Uses this directory for workspace rules. Defaults to the caller's directory.
    /// A workspace-wide read or write requires a directory below the filesystem root.
    pub fn workspace(mut self, path: impl Into<PathBuf>) -> Self {
        self.workspace = Some(path.into());
        self
    }

    /// Grants read access to the specified path.
    pub fn read(mut self, path: impl Into<PathBuf>) -> Self {
        self.paths.push((path.into(), AccessMode::Read));
        self
    }

    /// Grants write access to the specified path. Protected metadata stays protected.
    pub fn write(mut self, path: impl Into<PathBuf>) -> Self {
        self.paths.push((path.into(), AccessMode::Write));
        self
    }

    /// Disables outbound network access, clearing earlier destinations.
    pub fn offline(mut self) -> Self {
        self.domains.clear();
        #[cfg(feature = "config")]
        {
            self.offline = true;
        }
        self
    }

    /// Adds a destination pattern to the outbound allowlist.
    pub fn net(mut self, domain: impl Into<String>) -> Self {
        self.domains.push(domain.into());
        self
    }

    /// Overrides one environment variable.
    pub fn env(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.variables.push((name.into(), value.into()));
        self
    }

    /// Delegates named pipes to the sandbox token and pipe ACLs.
    #[cfg(target_os = "windows")]
    pub fn windows_os_pipes(mut self) -> Self {
        self.pipes = true;
        self
    }

    /// Delegates pathname sockets to Windows without changing IP access.
    #[cfg(target_os = "windows")]
    pub fn windows_os_sockets(mut self) -> Self {
        self.sockets = true;
        self
    }

    /// Selects an embedded profile. No workspace configuration file is read.
    #[cfg(feature = "config")]
    pub fn preset(mut self, preset: Preset) -> Self {
        self.preset = Some(preset);
        self
    }

    /// Select the Windows backend before checking policy support.
    /// Auto never retries a rejected policy on another backend.
    /// ACL and the MXC proxy require Windows setup.
    /// Select ACL when a child process needs the proxy.
    #[cfg(target_os = "windows")]
    pub fn windows_backend(mut self, mode: crate::WindowsBackendMode) -> Self {
        self.windows_backend = Some(mode);
        self
    }

    /// Initializes the native backend with host-provided helper paths.
    /// The runtime's gateway settings still apply.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn build_with(self, config: crate::NativeSandboxConfig) -> Result<Sandbox, RunError> {
        let mut builder = self;
        let config = match builder.helpers.take() {
            Some(set) => config.with_helpers(&set)?,
            None => config,
        };
        #[cfg(target_os = "windows")]
        let config = match builder.windows_backend {
            Some(mode) => config.with_backend(mode),
            None => config,
        };
        let mut runtime = builder.build()?;
        let config = config.with_network_gateway(runtime.0.gateway.clone());
        // Explicit native resources must be valid even for a plan-only caller.
        crate::native_sandbox_with(config.clone())?;
        Arc::get_mut(&mut runtime.0)
            .expect("new configuration has a single owner")
            .config = config;
        Ok(runtime)
    }

    /// Composes the host-owned restrictions without starting a command.
    pub fn build(mut self) -> Result<Sandbox, RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if self.helpers.is_some() {
            return self.build_with(crate::NativeSandboxConfig::new());
        }
        let cwd = std::env::current_dir()?;
        let root = resolve_lexical_path(&cwd, self.workspace.as_deref().unwrap_or(Path::new(".")))
            .map_err(RuntimeInputError::from)?;
        let roots = [root.clone()];
        // A system-only policy cannot start the child in the project.
        #[cfg(feature = "config")]
        let cwd = (self.preset == Some(Preset::Minimal))
            .then(|| crate::runtime::platform_minimal_root(&root));
        #[cfg(not(feature = "config"))]
        let cwd: Option<PathBuf> = None;
        #[cfg(feature = "config")]
        let embedded = self.preset.map(Preset::resolve).transpose()?;
        #[cfg(feature = "config")]
        let access = self
            .system_access
            .or_else(|| embedded.as_ref().map(ResolvedProfile::system_access));
        #[cfg(not(feature = "config"))]
        let access = self.system_access;
        let context = runtime_context(
            cwd.as_deref().unwrap_or(&root),
            &roots,
            None,
            &[],
            access.unwrap_or_default(),
            &self.system_paths,
        )?;
        // An explicit write to the workspace replaces the implicit read
        // rule. Keep explicit reads, which still win equal-specificity ties.
        for (path, _) in &mut self.paths {
            *path = resolve_lexical_path(&root, path).map_err(RuntimeInputError::from)?;
        }
        let write_workspace = self
            .paths
            .iter()
            .any(|(path, access)| *access == AccessMode::Write && crate::paths_equal(path, &root));
        let mut fs = self.base(
            write_workspace,
            #[cfg(feature = "config")]
            embedded.as_ref(),
        )?;
        let mut env = EnvironmentSpec::inherit_core();
        for (key, value) in self.variables {
            env = env.with_var(key, value)?;
        }
        for (path, access) in self.paths {
            if access == AccessMode::Write && crate::paths_equal(&path, &root) {
                continue;
            }
            fs = fs.with_rule(FilesystemRule::new(PathSelector::absolute(path)?, access))?;
        }
        let mut net = NetworkPolicy::disabled();
        #[cfg(feature = "config")]
        if let Some(profile) = embedded
            .as_ref()
            .filter(|_| !self.offline && self.domains.is_empty())
        {
            net = profile.policy().network().clone();
        }
        if !self.domains.is_empty() {
            net = NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted);
            for domain in self.domains {
                net = net.with_domain(domain, DomainAccess::Allow)?;
            }
        }
        #[cfg(target_os = "windows")]
        {
            if self.pipes {
                net = net.with_windows_named_pipe_mode(crate::WindowsNamedPipeMode::OsPolicy)?;
            }
            if self.sockets {
                net = net.with_unix_socket_mode(crate::UnixSocketMode::Enabled);
            }
        }
        let policy = SandboxPolicy::new(fs, net);
        let (effective, ceiling) = bind_policy(&policy, &env, &roots, PermissionMode::Disabled)?;
        Ok(Sandbox(Arc::new(RuntimeState {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: std::sync::Mutex::default(),
            policy,
            effective,
            ceiling,
            context,
            template: None,
            system_access: access.unwrap_or_default(),
            closed_input: false,
            gateway: GatewayConfig::default(),
            approval: ApprovalConfig::default(),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: {
                let config = crate::NativeSandboxConfig::new();
                #[cfg(target_os = "windows")]
                let config = config.with_backend(self.windows_backend.unwrap_or_default());
                config
            },
        })))
    }

    fn base(
        &self,
        write_workspace: bool,
        #[cfg(feature = "config")] embedded: Option<&ResolvedProfile>,
    ) -> Result<FilesystemPolicy, RunError> {
        #[cfg(feature = "config")]
        if let (Some(preset), Some(profile)) = (self.preset, embedded) {
            return preset.inline_policy(profile, write_workspace);
        }
        Ok(FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), AccessMode::Read),
            FilesystemRule::new(
                PathSelector::workspace_root(),
                if write_workspace {
                    AccessMode::Write
                } else {
                    AccessMode::Read
                },
            ),
        ]))
    }
}

fn drain(mut stream: impl Read) -> io::Result<(Vec<u8>, bool)> {
    let mut data = Vec::new();
    let mut buf = [0_u8; 8192];
    let mut truncated = false;
    loop {
        let len = match stream.read(&mut buf) {
            Ok(0) => return Ok((data, truncated)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        let take = len.min(STREAM_LIMIT - data.len());
        data.extend_from_slice(&buf[..take]);
        truncated |= take < len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn capture_only_marks_real_overflow_and_drains_the_tail() {
        for len in [
            0,
            STREAM_LIMIT - 1,
            STREAM_LIMIT,
            STREAM_LIMIT + 1,
            3 * STREAM_LIMIT,
        ] {
            let mut input = Cursor::new(vec![b'x'; len]);
            let (bytes, overflow) = drain(&mut input).unwrap();
            assert_eq!(input.position(), len as u64);
            assert_eq!(bytes, vec![b'x'; len.min(STREAM_LIMIT)]);
            assert_eq!(overflow, len > STREAM_LIMIT);
        }
    }

    #[cfg(feature = "config")]
    #[test]
    fn embedded_profiles_use_the_exported_permissions_and_environment() {
        for preset in Preset::ALL {
            let resolved = preset.resolve().unwrap();
            let runtime = Cageforge::builder().preset(preset).build().unwrap();
            let plan = runtime.command("program").plan().unwrap();
            assert_eq!(resolved.description(), Some(preset.description()));
            assert_eq!(plan.policy(), resolved.policy());
            assert!(resolved.command().is_none());
            assert_eq!(runtime.template(), resolved.command());
            assert_eq!(plan.approval().mode(), PermissionMode::Disabled);
        }
    }
}
