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

use crate::runtime::{bind_policy, checked_context, runtime_context};
use crate::{
    Access, ApprovalConfig, Backend, BackendRequest, CommandRequest, DomainAccess, DomainMode,
    EffectiveSandbox, EnvironmentSpec, FilesystemPolicy, FilesystemRule, GatewayConfig,
    NetworkPolicy, PathResolutionContext, PathSelector, PermissionGrant, PermissionMode,
    PolicyCeiling, PreflightAccessError, PreflightIdentity, PreflightPlan, RunError,
    RuntimeInputError, SandboxChild, SandboxExecutionError, SandboxPolicy, StdioSpec, SystemPaths,
    Temp, resolve_lexical_path,
};
#[cfg(feature = "config")]
use crate::{Config, ProfileFile, ProfileInputs, ResolvedProfile, StdioMode};

const STREAM_LIMIT: usize = 1024 * 1024;

/// A command and literal arguments. Only a fresh inline policy accepts extra grants.
pub struct Command {
    source: CommandSource,
    argv: Vec<OsString>,
}

/// The reviewed command, effective policy and runtime context for one launch.
pub struct AuthorizedLaunch {
    expanded_context: Option<PathResolutionContext>,
    plan: LaunchPlan,
    effective: EffectiveSandbox,
}

enum CommandSource {
    Inline(SandboxBuilder),
    Bound(Sandbox, Option<Weak<BackendSession>>),
    Rejected,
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
    system: SystemPaths,
    temp: Temp,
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

/// A host-owned policy. Validation and path resolution happen at `build`.
#[derive(Default)]
pub struct SandboxBuilder {
    helpers: Option<Box<crate::NativeHelpers>>,
    current_dir: Option<PathBuf>,
    system: SystemPaths,
    temp: Temp,
    #[cfg(target_os = "windows")]
    windows_backend: Option<crate::WindowsBackendMode>,
    paths: Vec<(PathBuf, Access)>,
    domains: Vec<String>,
    variables: Vec<(OsString, OsString)>,
    #[cfg(target_os = "windows")]
    pipes: bool,
    #[cfg(target_os = "windows")]
    sockets: bool,
}

/// Entry points for one command, a reusable sandbox, or a trusted TOML file.
pub struct Cageforge;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy)]
enum LauncherLifetime {
    Session,
    Configuration,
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

    /// Add one explicit file or directory rule. Bound commands reject new rules.
    pub fn path(self, path: impl AsRef<Path>, access: Access) -> Self {
        self.adjust(|builder| builder.path(path, access))
    }

    /// Add one rule for each path. A string always represents one path.
    pub fn paths(self, paths: impl IntoIterator<Item = impl AsRef<Path>>, access: Access) -> Self {
        self.adjust(|builder| builder.paths(paths, access))
    }

    /// Select the read-only runtime for this inline command.
    pub fn system(self, system: SystemPaths) -> Self {
        self.adjust(|builder| builder.system(system))
    }

    /// Request a private scratch directory for this inline command.
    pub fn temp(self, temp: Temp) -> Self {
        self.adjust(|builder| builder.temp(temp))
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

    /// Runs a standalone command with native warnings and a diagnostic recorder.
    #[doc(hidden)]
    pub fn launch_observed(
        &self,
        backend: &dyn Backend,
        trace: Option<&mut crate::DiagnosticTraceRecorder>,
        observer: &mut dyn FnMut(&crate::LaunchWarning),
    ) -> Result<Child, SandboxExecutionError> {
        if self.plan.session.is_some() {
            return Err(SandboxExecutionError::Prepare {
                source: Box::new(RunError::LockedProfile),
            });
        }
        let bound = crate::temp::TempStorage::default().bind(self.request(), self.context())?;
        let child = backend.launch_with_warnings(
            bound.request(self.request()),
            &bound.context,
            trace,
            observer,
        )?;
        Ok(crate::journal_launch::retain_temp(child, bound.lease))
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
            return Ok(crate::launch_with_journal(
                backend.as_ref(),
                self.request(),
                self.context(),
                None,
            )?);
        }
        let backend = self.plan.runtime.backend()?;
        Ok(crate::launch_with_journal(
            backend.as_ref(),
            self.request(),
            self.context(),
            None,
        )?)
    }
}

impl LaunchPlan {
    /// Selected platform runtime paths.
    pub fn system(&self) -> &SystemPaths {
        &self.runtime.0.system
    }

    /// Scratch space selected for this launch.
    pub fn temp(&self) -> Temp {
        self.runtime.0.temp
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
        let bound = crate::temp::TempStorage::default().bind(request, self.context())?;
        backend
            .prepare(bound.request(request), &bound.context)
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
    /// The approved process has its own backend. It can outlive the base session.
    ///
    /// Use an on-demand profile. The host must review the exact request before approval.
    ///
    /// ```no_run
    /// use cageforge::{Child, FilesystemCapability, FilesystemOperation, GrantAuthority,
    ///     LaunchPlan, PermissionEscalationRequest, PermissionScope, PermissionSet, PreflightIdentity};
    ///
    /// fn read_extra_input(
    ///     command: LaunchPlan,
    ///     identity: PreflightIdentity,
    ///     input: &str,
    ///     approve: impl FnOnce(&PermissionEscalationRequest) -> bool,
    /// ) -> Result<Child, Box<dyn std::error::Error>> {
    ///     let extra = PermissionSet::new().with_filesystem(
    ///         FilesystemCapability::new(FilesystemOperation::Read, input)?,
    ///     );
    ///     let plan = command.preflight(identity.clone())?;
    ///     let expansion = plan.request_escalation(extra.clone(), "Read the selected input")?;
    ///     if !approve(expansion.request()) {
    ///         return Err("The host denied access.".into());
    ///     }
    ///     let grant = GrantAuthority::new().approve_escalation(
    ///         expansion.request(), extra, PermissionScope::Launch, None,
    ///     )?;
    ///     Ok(command.into_escalated(identity, &expansion, grant)?.launch()?)
    /// }
    /// ```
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
            system: profile.system().clone(),
            temp: profile.temp(),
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

    /// Select the read-only runtime. A custom list replaces the default set.
    pub fn system(mut self, system: SystemPaths) -> Self {
        self.system = system;
        self
    }

    /// Set TEMP, TMP and TMPDIR to private storage for each session or standalone command.
    /// On MXC, any writable path requires explicit OS socket access.
    /// Use ACL for Proxy with private storage. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
    /// For a program that uses a fixed shared folder, grant that path instead.
    /// A shared grant exposes other files there.
    pub fn temp(mut self, temp: Temp) -> Self {
        self.temp = temp;
        self
    }

    /// Select a child directory without granting access or rebasing file rules.
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.current_dir = Some(directory.as_ref().to_owned());
        self
    }

    /// Apply one rule to a file or directory. A deny also covers its descendants.
    pub fn path(mut self, path: impl AsRef<Path>, access: Access) -> Self {
        self.paths.push((path.as_ref().to_owned(), access));
        self
    }

    /// Apply the same access to each path in a collection.
    pub fn paths(
        mut self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
        access: Access,
    ) -> Self {
        self.paths
            .extend(paths.into_iter().map(|p| (p.as_ref().to_owned(), access)));
        self
    }

    /// Disables outbound network access, clearing earlier destinations.
    pub fn offline(mut self) -> Self {
        self.domains.clear();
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

    /// Select the Windows backend before checking policy support.
    /// Auto never retries a rejected policy on another backend.
    /// ACL and the MXC proxy require Windows setup.
    /// Select ACL when a child process needs the proxy.
    /// **Warning:** ACL can start large projects more slowly than MXC.
    /// See [Windows backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) and [ACL warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).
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
    pub fn build(self) -> Result<Sandbox, RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if self.helpers.is_some() {
            return self.build_with(crate::NativeSandboxConfig::new());
        }
        let cwd = std::env::current_dir()?;
        let roots = [cwd.clone()];
        let directory = self
            .current_dir
            .as_deref()
            .map(|dir| resolve_lexical_path(&cwd, dir))
            .transpose()
            .map_err(RuntimeInputError::from)?;
        let context = runtime_context(
            directory.as_deref().unwrap_or(&cwd),
            &roots,
            None,
            &[],
            &self.system,
        )?;
        let mut env = EnvironmentSpec::inherit_core();
        for (key, value) in self.variables {
            env = env.with_var(key, value)?;
        }
        let mut entries = Vec::with_capacity(self.paths.len() + 1);
        entries.push(FilesystemRule::new(PathSelector::runtime(), Access::Read));
        if self.temp == Temp::Private {
            entries.push(FilesystemRule::new(
                PathSelector::tmpdir(),
                Access::ReadWrite,
            ));
        }
        for (path, access) in self.paths {
            let selector = if path.is_absolute() {
                PathSelector::absolute(path)?
            } else {
                PathSelector::workspace(path)?
            };
            entries.push(FilesystemRule::new(selector, access));
        }
        let fs = FilesystemPolicy::restricted(entries);
        let mut net = NetworkPolicy::disabled();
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
        let context = checked_context(&policy, context.with_temp(self.temp), directory.is_some())?;
        let (effective, ceiling) = bind_policy(&policy, &env, &roots, PermissionMode::Disabled)?;
        Ok(Sandbox(Arc::new(RuntimeState {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: std::sync::Mutex::default(),
            policy,
            effective,
            ceiling,
            context,
            template: None,
            system: self.system,
            temp: self.temp,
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
}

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
}
