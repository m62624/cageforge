// SPDX-License-Identifier: Apache-2.0

//! Synchronous launches. A runtime binds one immutable policy to its host paths.
//! Per-command plans retain the exact argv through preflight and native launch.

mod access;
mod options;

use options::{Options, Streams};

pub use access::{
    ApprovalRequest, GrantAuthority, LaunchGrant, LaunchRequest, PermissionChange, PermissionStore,
    RequestBuilder, SessionGrant, SessionRequest,
};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::thread;

use crate::runtime::{bind_policy, checked_context, runtime_context};
use crate::{
    Access, ApprovalConfig, Backend, BackendRequest, BackendSession, ChildCompletion, CommandError,
    CommandRequest, DomainAccess, DomainMode, EffectiveSandbox, EnvironmentSpec, FilesystemPolicy,
    FilesystemRule, GatewayConfig, LinuxGuiMode, NetworkPolicy, PathResolutionContext,
    PathResolutionError, PathSelector, PermissionMode, PolicyCeiling, PreflightAccessError,
    RunError, SandboxChild, SandboxExecutionError, SandboxPolicy, StdioSpec, SystemPaths, Temp,
    resolve_lexical_path,
};
#[cfg(feature = "config")]
use crate::{Config, ProfileFile, ProfileInputs, ResolvedProfile, StdioMode};

const STREAM_LIMIT: usize = 1024 * 1024;

/// A command and literal arguments. Only a fresh inline policy accepts extra grants.
pub struct Command {
    source: CommandSource,
    argv: Vec<OsString>,
    template: bool,
    options: Options,
    once: bool,
}

/// IP transport required by the effective policy. Backend checks still apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkRoute {
    /// Block IP connections. Local IPC has separate rules.
    Offline,
    /// Permit direct IP connections.
    Direct,
    /// Require a proxy-aware client for restricted network access.
    Proxy,
    /// Enforcement belongs to another trusted runtime.
    External,
}

/// The reviewed command, effective policy and runtime context for one launch.
pub struct AuthorizedLaunch {
    approval: Option<LaunchGrant>,
    plan: LaunchPlan,
    effective: EffectiveSandbox,
}

enum CommandSource {
    Inline(SandboxBuilder),
    Bound(Sandbox, Option<Weak<BackendSession>>),
    Rejected,
}

/// One command with the same policy and context used for review.
#[derive(Clone)]
pub struct LaunchPlan {
    pub(crate) session: Option<Weak<BackendSession>>,
    runtime: Sandbox,
    command: CommandRequest,
    streams: Streams,
    terminal: StdioSpec,
    one_shot: Option<Arc<std::sync::atomic::AtomicBool>>,
}

/// An immutable sandbox policy. Each child receives its own native boundary.
#[derive(Clone)]
pub struct Sandbox(Arc<RuntimeState>);

// One projection for command previews in this immutable generation. Only
// the first successful calculation needs to serialize competing readers.
#[derive(Default)]
struct PermissionProjection {
    value: std::sync::OnceLock<crate::PermissionSet>,
    initializing: std::sync::Mutex<()>,
    #[cfg(test)]
    builds: std::sync::atomic::AtomicUsize,
}

struct RuntimeState {
    #[cfg(feature = "config")]
    profile: Option<([u8; 32], crate::ProfileSourceContext)>,
    resolved: PermissionProjection,
    granted: crate::PermissionSet,
    identities: Option<[u8; 32]>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    launchers: std::sync::Mutex<LauncherCache>,
    policy: SandboxPolicy,
    effective: EffectiveSandbox,
    ceiling: PolicyCeiling,
    implicit_ceiling: bool,
    environment: EnvironmentSpec,
    external_owner: Option<crate::ExternalOwner>,
    initial: Arc<SandboxPolicy>,
    context: PathResolutionContext,
    template: Option<CommandRequest>,
    default_directory: Option<PathBuf>,
    system: SystemPaths,
    temp: Temp,
    terminal: StdioSpec,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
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
    approval: ApprovalConfig,
    current_dir: Option<PathBuf>,
    system: SystemPaths,
    temp: Temp,
    linux_gui: LinuxGuiMode,
    #[cfg(target_os = "windows")]
    windows_backend: Option<crate::WindowsBackendMode>,
    paths: Vec<(PathBuf, Access)>,
    domains: Vec<(String, DomainAccess)>,
    network_limits: crate::NetworkLimits,
    ceiling: Option<Box<PolicyCeiling>>,
    composition: Option<Box<EmbeddedPolicy>>,
    policy_configured: bool,
    conflicting: bool,
    variables: Vec<(OsString, OsString)>,
    #[cfg(target_os = "windows")]
    pipes: bool,
    #[cfg(target_os = "windows")]
    sockets: bool,
}

struct EmbeddedPolicy {
    policy: SandboxPolicy,
    environment: EnvironmentSpec,
    context: PathResolutionContext,
    roots: Option<Vec<PathBuf>>,
    ceiling: PolicyCeiling,
    implicit_ceiling: bool,
    external_owner: Option<crate::ExternalOwner>,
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
    /// Native status, including nonzero exits and signals, or a confirmed stop.
    pub status: ChildCompletion,
    /// Native warnings from this launch.
    pub warnings: Vec<crate::LaunchWarning>,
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
    pub(crate) fn once(mut self) -> Self {
        self.once = true;
        self
    }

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

    /// Select a private Linux display for an offline or proxy-routed inline command.
    /// A command already bound to a profile or session rejects this override.
    pub fn linux_gui(self, mode: LinuxGuiMode) -> Self {
        self.adjust(|builder| builder.linux_gui(mode))
    }

    /// Set one network rule on an inline command.
    pub fn net(self, domain: impl Into<String>, access: DomainAccess) -> Self {
        self.adjust(|b| b.net(domain, access))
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

    /// Resolve argv and snapshot the current policy without launching a process.
    /// A subsequent [crate::Session::apply] makes this plan stale.
    pub fn plan(self) -> Result<LaunchPlan, RunError> {
        let (runtime, session) = match self.source {
            CommandSource::Inline(builder) => (builder.build()?, None),
            CommandSource::Bound(runtime, None) => (runtime, None),
            CommandSource::Bound(initial, Some(session)) => {
                let scope = session.upgrade().ok_or(RunError::SessionClosed)?;
                (scope.current_policy(&initial)?, Some(session))
            }
            CommandSource::Rejected => return Err(RunError::LockedProfile),
        };
        let command = if self.template {
            let template = runtime.template().ok_or(CommandError::EmptyProgram)?;
            if self.argv.is_empty() {
                template.clone()
            } else {
                let (program, args) = template.command().clone().into_parts();
                template.with_argv(std::iter::once(program).chain(args).chain(self.argv))?
            }
        } else if let Some(template) = runtime.template() {
            template.with_argv(self.argv)?
        } else {
            let command = CommandRequest::from_argv(self.argv)?
                .with_environment(runtime.environment().clone());
            match &runtime.0.default_directory {
                Some(path) => command.with_working_directory(path)?,
                None => command,
            }
        };
        let mut plan = runtime.command_plan(command, self.options)?;
        plan.terminal = runtime.0.terminal;
        plan.session = session;
        if self.once {
            plan = plan.once();
        }
        Ok(plan)
    }

    /// Starts a supervised process. Use the returned handle to manage streams.
    pub fn spawn(self) -> Result<Child, RunError> {
        self.plan()?.launch()
    }

    /// Start this command and append diagnostic events to a private log.
    /// A successful wait drains the journal. For a command that needs a
    /// grant, use [LaunchRequest::spawn_with_journal].
    pub fn spawn_with_journal(self, journal: crate::TraceJournal) -> Result<Child, RunError> {
        self.plan()?.into_authorized()?.launch_with_journal(journal)
    }

    /// Connects terminal streams unless the profile explicitly closes input.
    /// A confirmed session shutdown can return [`ChildCompletion::Terminated`].
    /// An execution timeout or a failed wait returns an error.
    pub fn status(self) -> Result<ChildCompletion, RunError> {
        Ok(self.plan()?.for_status()?.launch()?.wait()?)
    }

    /// Closes stdin and drains stdout and stderr concurrently, retaining 1 MiB each.
    pub fn output(self) -> Result<Output, RunError> {
        Output::capture(self.plan()?.capture()?.launch()?)
    }
}

impl Output {
    /// Close the child's input pipe and collect up to 1 MiB from each output.
    /// Both output pipes must still belong to the child. They are drained
    /// concurrently until EOF, even if the result has been truncated.
    pub fn capture(mut child: Child) -> Result<Self, RunError> {
        drop(child.take_stdin());
        let stdout = child.take_stdout().ok_or(RunError::MissingPipe)?;
        let stderr = child.take_stderr().ok_or(RunError::MissingPipe)?;
        // Own the child inside the scope so an early return closes the
        // boundary before scoped readers are joined.
        thread::scope(move |scope| {
            let out = thread::Builder::new().spawn_scoped(scope, move || drain(stdout))?;
            let err = thread::Builder::new().spawn_scoped(scope, move || drain(stderr))?;
            let warnings = child.warnings().to_vec();
            let status = child.wait()?;
            let stdout = out.join();
            let stderr = err.join();
            let (stdout, stdout_truncated) = stdout.map_err(|_| RunError::ReaderFailed)??;
            let (stderr, stderr_truncated) = stderr.map_err(|_| RunError::ReaderFailed)??;
            Ok(Output {
                status,
                warnings,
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
        self.approval
            .as_ref()
            .and_then(LaunchGrant::expanded_context)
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
        self,
        backend: &dyn Backend,
        trace: Option<&mut crate::DiagnosticTraceRecorder>,
        observer: &mut dyn FnMut(&crate::LaunchWarning),
    ) -> Result<Child, SandboxExecutionError> {
        if self.plan.session.is_some() {
            return Err(SandboxExecutionError::Prepare {
                source: Box::new(RunError::LockedProfile),
            });
        }
        self.plan
            .consume()
            .map_err(|source| SandboxExecutionError::Prepare {
                source: Box::new(source),
            })?;
        if let Some(grant) = &self.approval {
            grant.validate(&self.plan.command).map_err(|source| {
                SandboxExecutionError::Prepare {
                    source: Box::new(source),
                }
            })?;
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
        self.launch_recorded(None)
    }

    /// Launch this exact plan and record diagnostic events until completion.
    /// Keep the journal outside directories writable by the command.
    pub fn launch_with_journal(self, journal: crate::TraceJournal) -> Result<Child, RunError> {
        self.launch_recorded(Some(journal))
    }

    fn launch_recorded(self, journal: Option<crate::TraceJournal>) -> Result<Child, RunError> {
        self.plan.consume()?;
        if let Some(grant) = &self.approval {
            grant.validate(&self.plan.command)?;
        } else {
            // An adapter can hold an authorized plan while the executable,
            // policy or expiry of a remembered decision changes.
            self.plan.require_preflight()?;
            self.plan.runtime.verify_objects()?;
        }
        if let Some(scope) = &self.plan.session {
            let scope = scope.upgrade().ok_or(RunError::SessionClosed)?;
            return scope.launch_bound(
                self.request(),
                self.context(),
                journal,
                Some(&self.plan.runtime),
                self.approval
                    .as_ref()
                    .and_then(LaunchGrant::expanded_context)
                    .is_some(),
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self
            .approval
            .as_ref()
            .and_then(LaunchGrant::expanded_context)
            .is_none()
        {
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
                journal,
            )?);
        }
        let backend = self.plan.runtime.backend()?;
        Ok(crate::launch_with_journal(
            backend.as_ref(),
            self.request(),
            self.context(),
            journal,
        )?)
    }
}

impl LaunchPlan {
    pub(crate) fn once(mut self) -> Self {
        self.one_shot = Some(Arc::default());
        self
    }

    fn consume(&self) -> Result<(), RunError> {
        if self
            .one_shot
            .as_ref()
            .is_some_and(|guard| guard.swap(true, std::sync::atomic::Ordering::AcqRel))
        {
            return Err(RunError::GrantUsed);
        }
        Ok(())
    }

    /// Selected platform runtime paths.
    pub fn system(&self) -> &SystemPaths {
        &self.runtime.0.system
    }

    /// Scratch space selected for this launch.
    pub fn temp(&self) -> Temp {
        self.runtime.0.temp
    }

    /// The private display choice reviewed for this command and its descendants.
    pub fn linux_gui(&self) -> LinuxGuiMode {
        self.runtime.linux_gui()
    }

    /// Selected engine preference for this plan.
    #[cfg(target_os = "windows")]
    pub fn windows_backend(&self) -> crate::WindowsBackendMode {
        self.runtime.0.config.backend()
    }

    /// Inherit only streams omitted from the command and its profile.
    /// Explicit pipes must be serviced by the caller. An independent
    /// [CommandRequest] already supplies all three modes.
    pub fn terminal(mut self) -> Self {
        let stdio = self.streams.override_modes(self.terminal);
        self.command = self.command.with_stdio(stdio);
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

    /// Read the effective limits for this command without launching a process.
    pub fn effective_policy(&self) -> Result<EffectiveSandbox, RunError> {
        self.effective()
    }

    /// Effective aggregate limits for this command, including all owner limits.
    pub fn network_limits(&self) -> crate::NetworkLimits {
        self.runtime.network_limits()
    }

    /// Return the IP transport after composition and before native checks.
    pub fn network_route(&self) -> NetworkRoute {
        self.runtime.network_route()
    }

    /// List owner limits in composition order, without the implicit approval limit.
    pub fn ceiling_sources(&self) -> impl Iterator<Item = &crate::CeilingSource> {
        let state = &self.runtime.0;
        state
            .ceiling
            .sources()
            .skip(usize::from(state.implicit_ceiling))
    }

    /// Describe the policy without arguments or environment values.
    pub fn explain(&self) -> Result<String, RunError> {
        self.runtime.explain()
    }

    /// Returns the requested sandbox policy for inspection.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.runtime.0.policy
    }

    /// Returns the selected gateway configuration.
    pub fn gateway(&self) -> &GatewayConfig {
        self.runtime.gateway()
    }

    /// Returns the host approval contract.
    pub fn approval(&self) -> ApprovalConfig {
        self.runtime.0.approval
    }

    /// Check native preparation without starting the command or issuing a grant.
    /// With a private Linux display, this prepares the viewer and display services
    /// without opening a visible window.
    /// A session plan must still refer to its live policy when preparation ends.
    pub fn check(&self) -> Result<(), RunError> {
        self.check_policy(&self.runtime, None)
    }

    pub(crate) fn check_policy(
        &self,
        proposed: &Sandbox,
        packaged: Option<&dyn Backend>,
    ) -> Result<(), RunError> {
        let prepare = |backend: &dyn Backend| -> Result<(), RunError> {
            proposed.verify_objects()?;
            let effective = self.effective_for(proposed)?;
            let request = BackendRequest::new(&self.command, &effective);
            let bound = crate::temp::TempStorage::default().bind(request, proposed.context())?;
            backend.check_session_policy(bound.request(request), &bound.context)?;
            Ok(())
        };
        let isolated = !self.runtime.same_version(proposed);
        if let Some(scope) = &self.session {
            let scope = scope.upgrade().ok_or(RunError::SessionClosed)?;
            return scope.check_bound(&self.runtime, isolated, prepare);
        }
        if let Some(backend) = packaged {
            return prepare(backend);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !isolated {
            return prepare(
                self.runtime
                    .shared_backend(LauncherLifetime::Configuration)?
                    .as_ref(),
            );
        }
        prepare(self.runtime.backend()?.as_ref())
    }

    #[cfg(feature = "config")]
    pub(crate) fn check_on(&self, packaged: &dyn Backend) -> Result<(), RunError> {
        self.check_policy(&self.runtime, Some(packaged))
    }

    #[cfg(any(
        target_os = "windows",
        all(feature = "config", any(target_os = "linux", target_os = "macos"))
    ))]
    fn check_request_target(&self, request: &LaunchRequest) -> Result<(), RunError> {
        if !std::ptr::eq(self.policy(), request.policy()) || self.command() != request.command() {
            return Err(RunError::ForeignGrant);
        }
        Ok(())
    }

    /// CLI-only native check for a standalone command with explicit host files.
    /// Keep the resolved profile's gateway and Windows engine on both paths.
    #[cfg(all(
        feature = "config",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    #[doc(hidden)]
    pub fn check_with_helpers(
        &self,
        request: Option<&LaunchRequest>,
        helpers: &crate::NativeHelpers,
    ) -> Result<(), RunError> {
        if self.session.is_some() {
            return Err(RunError::LockedProfile);
        }
        if let Some(request) = request {
            self.check_request_target(request)?;
        }
        let config = self.runtime.0.config.clone().with_helpers(helpers)?;
        let backend = crate::native_sandbox_with(config)?;
        match request {
            Some(request) => request.check_on(Some(backend.as_ref())),
            None => self.check_on(backend.as_ref()),
        }
    }

    /// Check a command against the current policy and any remembered preflight.
    /// This does not grant permissions. If the command needs a new decision,
    /// use [GrantAuthority::approve] and [LaunchRequest::spawn].
    pub fn into_authorized(self) -> Result<AuthorizedLaunch, RunError> {
        self.require_preflight()?;
        Ok(AuthorizedLaunch {
            approval: None,
            effective: self.effective()?,
            plan: self,
        })
    }

    fn require_preflight(&self) -> Result<(), RunError> {
        if matches!(
            self.approval().mode(),
            PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand
        ) && !self.remembered_preflight()?
        {
            return Err(PreflightAccessError::GrantRequired.into());
        }
        Ok(())
    }

    fn launch(self) -> Result<Child, RunError> {
        self.into_authorized()?.launch()
    }
}

impl NetworkRoute {
    /// Stable spelling for language adapters and policy previews.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::External => "external",
        }
    }
}

impl RuntimeState {
    fn for_environment(&self, env: &EnvironmentSpec) -> Result<EffectiveSandbox, RunError> {
        if self.environment == *env {
            return Ok(self.effective.clone());
        }
        Ok(self.effective.with_environment(env))
    }
}

impl Sandbox {
    /// The gateway settings used by the native backend, including after approval.
    pub fn gateway(&self) -> &GatewayConfig {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            self.0.config.network_gateway_config()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            &self.0.gateway
        }
    }

    /// Private display mode for future commands. Each launch creates its own
    /// display. Permission changes never transfer a display between commands.
    pub fn linux_gui(&self) -> LinuxGuiMode {
        self.0.effective.linux_gui()
    }

    /// The host's initial policy, before applying owner limits.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.0.policy
    }

    /// The environment used when building a command from the sandbox.
    pub fn environment(&self) -> &EnvironmentSpec {
        &self.0.environment
    }

    /// The paths used to resolve this policy.
    pub fn context(&self) -> &PathResolutionContext {
        &self.0.context
    }

    /// Aggregate proxy limits after intersecting all owner policies.
    pub fn network_limits(&self) -> crate::NetworkLimits {
        self.0.effective.network().network_limits()
    }

    /// Report the required IP transport. This does not contact a proxy.
    pub fn network_route(&self) -> NetworkRoute {
        let requirements = self.0.effective.network().requirements();
        match requirements.mode() {
            crate::NetworkMode::Disabled => NetworkRoute::Offline,
            crate::NetworkMode::Enabled if requirements.requires_proxy() => NetworkRoute::Proxy,
            crate::NetworkMode::Enabled => NetworkRoute::Direct,
            crate::NetworkMode::External => NetworkRoute::External,
        }
    }

    #[cfg(test)]
    pub(crate) fn projection_builds(&self) -> usize {
        self.0
            .resolved
            .builds
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn same_version(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Configure a policy before choosing an execution lifetime.
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::default()
    }

    pub(crate) fn bound_command(
        self,
        program: OsString,
        scope: Option<Weak<BackendSession>>,
    ) -> Command {
        Command {
            source: CommandSource::Bound(self, scope),
            argv: vec![program],
            template: false,
            options: Options::default(),
            once: false,
        }
    }

    pub(crate) fn bound_template(
        self,
        scope: Option<Weak<BackendSession>>,
    ) -> Result<Command, RunError> {
        self.template().ok_or(CommandError::EmptyProgram)?;
        Ok(Command {
            source: CommandSource::Bound(self, scope),
            argv: Vec::new(),
            template: true,
            options: Options::default(),
            once: false,
        })
    }

    /// Start from the configured program, arguments and defaults.
    pub fn template_command(&self) -> Result<Command, RunError> {
        self.clone().bound_template(None)
    }

    /// Builds a command using the immutable host policy.
    pub fn command(&self, program: impl Into<OsString>) -> Command {
        self.clone().bound_command(program.into(), None)
    }

    /// The command template from a trusted profile, if any.
    pub fn template(&self) -> Option<&CommandRequest> {
        self.0.template.as_ref()
    }

    /// Bind an independent command. All invocation fields come from the request.
    /// The sandbox still supplies the policy, mandatory limits and path base.
    /// Use [Self::template_command] to keep the configured command instead.
    pub fn plan(&self, command: &CommandRequest) -> Result<LaunchPlan, RunError> {
        self.command_plan(command.clone(), Options::default())
    }

    pub(crate) fn command_plan(
        &self,
        command: CommandRequest,
        options: Options,
    ) -> Result<LaunchPlan, RunError> {
        LaunchPlan {
            session: None,
            runtime: self.clone(),
            streams: options.streams,
            terminal: command.stdio(),
            one_shot: None,
            command,
        }
        .configure(options)
    }

    /// Resolves a trusted profile, preserving the approval requirement until launch.
    /// `cwd` provides the base for relative paths and grants no access by itself.
    #[cfg(feature = "config")]
    pub fn from_profile(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
    ) -> Result<Self, RunError> {
        Self::from_profile_with_ceiling(profile, cwd, minimal, None)
    }

    /// Bind a profile and an independent host limit to the same sandbox.
    #[cfg(feature = "config")]
    pub fn from_profile_with_ceiling(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        ceiling: Option<&PolicyCeiling>,
    ) -> Result<Self, RunError> {
        Self::bind_profile(profile, cwd, minimal, ceiling, None)
    }

    #[cfg(feature = "config")]
    pub(crate) fn bind_profile(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        ceiling: Option<&PolicyCeiling>,
        _helpers: Option<&crate::NativeHelpers>,
    ) -> Result<Self, RunError> {
        let inputs = ProfileInputs::resolve_with_ceiling(profile, cwd, minimal, ceiling)?;
        Self::from_inputs(inputs, _helpers)
    }

    #[cfg(feature = "config")]
    pub(super) fn from_inputs(
        inputs: ProfileInputs<'_>,
        _helpers: Option<&crate::NativeHelpers>,
    ) -> Result<Self, RunError> {
        let (profile, context, effective, ceiling) = inputs.into_components();
        let [cwd] = context.workspace_roots() else {
            return Err(RunError::MissingBase);
        };
        let mut template = profile.command().cloned();
        if let Some(command) = template.as_mut()
            && let Some(path) = command.working_directory()
            && !path.is_absolute()
        {
            let bound = resolve_lexical_path(cwd, path).map_err(crate::RuntimeInputError::from)?;
            *command = command.clone().with_working_directory(bound)?;
        }
        Ok(Self(Arc::new(RuntimeState {
            profile: Some((*profile.document_digest(), profile.source_context().clone())),
            resolved: Default::default(),
            granted: crate::PermissionSet::new(),
            identities: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: std::sync::Mutex::default(),
            initial: Arc::new(profile.policy().clone()),
            policy: profile.policy().clone(),
            environment: profile.environment().clone(),
            default_directory: if template.is_none() {
                profile
                    .working_directory()
                    .map(|path| resolve_lexical_path(cwd, path))
                    .transpose()
                    .map_err(crate::RuntimeInputError::from)?
            } else {
                None
            },
            external_owner: None,
            effective,
            ceiling,
            implicit_ceiling: true,
            context,
            template,
            system: profile.system().clone(),
            temp: profile.temp(),
            terminal: StdioSpec::new(
                profile.configured_stdin().unwrap_or(StdioMode::Inherit),
                profile.configured_stdout().unwrap_or(StdioMode::Inherit),
                profile.configured_stderr().unwrap_or(StdioMode::Inherit),
            ),
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            gateway: profile.network_gateway().clone(),
            approval: profile.approval(),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: {
                let config = crate::NativeSandboxConfig::new()
                    .with_network_gateway(profile.network_gateway().clone());
                #[cfg(target_os = "windows")]
                let config = config.with_backend(profile.windows_backend());
                match _helpers {
                    Some(set) => config.with_helpers(set)?,
                    None => config,
                }
            },
        })))
    }

    #[cfg(feature = "config")]
    pub(super) fn prepare_backend(&self) -> Result<(), RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.shared_backend(LauncherLifetime::Configuration)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        self.backend()?;
        Ok(())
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
        let backend = crate::native_sandbox_with(self.0.config.clone())?;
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
        self.policy_configured = true;
        self.system = system;
        self
    }

    /// Set TEMP, TMP and TMPDIR to private storage for each session or standalone command.
    /// On MXC, any writable path requires explicit OS socket access.
    /// See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
    /// For a program that uses a fixed shared folder, grant that path instead.
    /// A shared grant exposes other files there.
    pub fn temp(mut self, temp: Temp) -> Self {
        self.policy_configured = true;
        self.temp = temp;
        self
    }

    /// Select a child directory without granting access or rebasing file rules.
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.policy_configured = true;
        self.current_dir = Some(directory.as_ref().to_owned());
        self
    }

    /// Apply one rule to a file or directory. A deny also covers its descendants.
    /// An initial deny cannot be lifted by [crate::Session::apply]. For a temporary
    /// restriction, use [crate::Session::request] after starting the session.
    ///
    /// Relative paths use the host's working directory when [`Self::build`]
    /// runs. [`Self::current_dir`] changes only the child's working directory.
    pub fn path(mut self, path: impl AsRef<Path>, access: Access) -> Self {
        self.policy_configured = true;
        self.paths.push((path.as_ref().to_owned(), access));
        self
    }

    /// Apply [`Self::path`] to each file or directory in a collection.
    pub fn paths(
        mut self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
        access: Access,
    ) -> Self {
        self.policy_configured = true;
        self.paths
            .extend(paths.into_iter().map(|p| (p.as_ref().to_owned(), access)));
        self
    }

    /// Choose a private display for each Linux command and its descendants.
    ///
    /// The default is [LinuxGuiMode::Disabled]. A private display works
    /// offline or through the proxy. Use [Self::net] to allow destinations.
    /// The display grants no filesystem access and excludes external local IPC.
    /// The owner fixes this choice before approval and [crate::Session::apply]
    /// cannot change it. Other platforms reject an explicit non-disabled mode.
    /// See the [private display boundary](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#private-display-boundary).
    pub fn linux_gui(mut self, mode: LinuxGuiMode) -> Self {
        self.policy_configured = true;
        self.linux_gui = mode;
        self
    }

    /// Disables outbound network access, clearing earlier destinations.
    pub fn offline(mut self) -> Self {
        self.policy_configured = true;
        self.domains.clear();
        self
    }

    /// Set the initial aggregate proxy limits for each independent session
    /// or one-shot launch. This does not open any network destinations.
    pub fn network_limits(mut self, limits: crate::NetworkLimits) -> Self {
        self.policy_configured = true;
        self.network_limits = limits;
        self
    }

    /// Set a rule on the restricted network. A deny never enables other hosts.
    /// Use `192.168.0.0/24:443` for a subnet and `192.168.0.42/32:443` to
    /// exclude one address with [`DomainAccess::Deny`]. See the
    /// [CIDR rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules).
    /// An explicit deny here blocks later approval. To keep a host closed
    /// until approval, omit it from the allowlist and enable on-demand requests.
    pub fn net(mut self, domain: impl Into<String>, access: DomainAccess) -> Self {
        self.policy_configured = true;
        self.domains.push((domain.into(), access));
        self
    }

    /// Overrides one environment variable.
    pub fn env(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.policy_configured = true;
        self.variables.push((name.into(), value.into()));
        self
    }

    /// Delegates named pipes to the sandbox token and pipe ACLs.
    #[cfg(target_os = "windows")]
    pub fn windows_os_pipes(mut self) -> Self {
        self.policy_configured = true;
        self.pipes = true;
        self
    }

    /// Delegates pathname sockets to Windows without changing IP access.
    #[cfg(target_os = "windows")]
    pub fn windows_os_sockets(mut self) -> Self {
        self.policy_configured = true;
        self.sockets = true;
        self
    }

    /// Select the Windows backend before checking policy support.
    /// Auto never retries a rejected policy on another backend.
    /// ACL and the MXC proxy require Windows setup.
    /// Both engines check proxy access for the command and its children.
    /// **Warning:** ACL can start large projects more slowly than MXC.
    /// See [Windows backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) and [ACL warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).
    #[cfg(target_os = "windows")]
    pub fn windows_backend(mut self, mode: crate::WindowsBackendMode) -> Self {
        self.windows_backend = Some(mode);
        self
    }

    /// Initializes the native backend with host-provided helper paths.
    /// The supplied gateway settings apply to each session and independent launch.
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
        // Explicit native resources must be valid even for a plan-only caller.
        crate::native_sandbox_with(config.clone())?;
        Arc::get_mut(&mut runtime.0)
            .expect("new configuration has a single owner")
            .config = config;
        Ok(runtime)
    }

    /// Apply a mandatory owner limit to every command and session.
    /// Multiple owner limits intersect. They never grant access on their own.
    pub fn ceiling(mut self, ceiling: &PolicyCeiling) -> Self {
        self.ceiling = PolicyCeiling::intersection(
            self.ceiling
                .into_iter()
                .map(|value| *value)
                .chain([ceiling.clone()]),
        )
        .map(Box::new);
        self
    }

    /// Bind existing policy inputs and their validated host context.
    /// Do not combine this with other policy setters or with another ceiling.
    pub fn composition(
        mut self,
        input: crate::CompositionRequest<'_>,
        context: &PathResolutionContext,
    ) -> Self {
        self.conflicting |= self.composition.is_some();
        self.composition = Some(Box::new(EmbeddedPolicy {
            policy: input.policy().clone(),
            environment: input.environment().clone(),
            ceiling: input.ceiling().clone(),
            implicit_ceiling: false,
            context: context.clone(),
            roots: input.workspace_roots().map(<[_]>::to_vec),
            external_owner: input.external_owner().cloned(),
        }));
        self
    }

    /// Select host approval. The default disables additional access.
    /// On-demand modes allow [crate::Session::request] to propose changes within
    /// the owner's limits. Explicit denies in the initial policy still apply.
    pub fn approval(mut self, mode: PermissionMode) -> Self {
        self.approval = self.approval.with_mode(mode);
        self
    }

    /// Set the approval deadline and the longest lifetime the host may grant.
    pub fn approval_config(mut self, approval: ApprovalConfig) -> Self {
        self.approval = approval;
        self
    }

    /// Composes the host-owned restrictions without starting a command.
    pub fn build(mut self) -> Result<Sandbox, RunError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if self.helpers.is_some() {
            return self.build_with(crate::NativeSandboxConfig::new());
        }
        if let Some(input) = self.composition.take() {
            if self.conflicting || self.policy_configured || self.ceiling.is_some() {
                return Err(RunError::LockedProfile);
            }
            return self.embedded(*input);
        }
        let cwd = std::env::current_dir()?;
        let roots = [cwd.clone()];
        let directory = self
            .current_dir
            .map(|path| {
                resolve_lexical_path(&cwd, &path).map_err(|error| match error {
                    PathResolutionError::Empty => CommandError::EmptyWorkingDirectory,
                    PathResolutionError::ContainsNul => CommandError::WorkingDirectoryContainsNul,
                    PathResolutionError::ParentTraversal => {
                        CommandError::WorkingDirectoryParentTraversal { path }
                    }
                })
            })
            .transpose()?;
        let context = runtime_context(
            directory.as_deref().unwrap_or(&cwd),
            &roots,
            None,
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
            for (domain, access) in self.domains {
                net = net.with_domain(domain, access)?;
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
        let policy = SandboxPolicy::new(fs, net.with_network_limits(self.network_limits))
            .with_linux_gui(self.linux_gui);
        let context = checked_context(&policy, context.with_temp(self.temp), directory.is_some())?;
        let (effective, ceiling) = bind_policy(
            &policy,
            &env,
            &roots,
            self.approval.mode(),
            self.ceiling.map(|value| *value),
            &context,
        )?;
        let state = EmbeddedPolicy {
            policy,
            environment: env,
            context,
            roots: Some(roots.to_vec()),
            ceiling,
            implicit_ceiling: true,
            external_owner: None,
        };
        Ok(Self::finish(
            state,
            effective,
            directory,
            self.system,
            self.approval,
            {
                #[cfg(target_os = "windows")]
                {
                    self.windows_backend.unwrap_or_default()
                }
                #[cfg(not(target_os = "windows"))]
                {
                    crate::WindowsBackendMode::default()
                }
            },
        ))
    }

    fn embedded(self, mut input: EmbeddedPolicy) -> Result<Sandbox, RunError> {
        if let Some(roots) = &input.roots
            && roots.iter().any(|root| {
                !input
                    .context
                    .workspace_roots()
                    .iter()
                    .any(|bound| crate::paths_equal(root, bound))
            })
        {
            return Err(RunError::AccessConflict);
        }
        input.context = checked_context(&input.policy, input.context, true)?;
        input.ceiling = crate::runtime::resolve_limit(input.ceiling, &input.context)?;
        let effective = crate::runtime::compose_bound(
            &input.policy,
            &input.environment,
            &input.ceiling,
            input.roots.as_deref(),
            input.external_owner.as_ref(),
        )?;
        effective
            .path_context(&input.context)
            .map_err(crate::RuntimeInputError::from)?;
        let system = SystemPaths::Custom(input.context.minimal_paths().to_vec());
        Ok(Self::finish(
            input,
            effective,
            None,
            system,
            self.approval,
            {
                #[cfg(target_os = "windows")]
                {
                    self.windows_backend.unwrap_or_default()
                }
                #[cfg(not(target_os = "windows"))]
                {
                    crate::WindowsBackendMode::default()
                }
            },
        ))
    }

    fn finish(
        input: EmbeddedPolicy,
        effective: EffectiveSandbox,
        default_directory: Option<PathBuf>,
        system: SystemPaths,
        approval: ApprovalConfig,
        _windows: crate::WindowsBackendMode,
    ) -> Sandbox {
        let EmbeddedPolicy {
            policy,
            context,
            environment,
            ceiling,
            implicit_ceiling,
            external_owner,
            ..
        } = input;
        let temp = context.temp();
        Sandbox(Arc::new(RuntimeState {
            #[cfg(feature = "config")]
            profile: None,
            resolved: Default::default(),
            granted: crate::PermissionSet::new(),
            identities: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            launchers: std::sync::Mutex::default(),
            initial: Arc::new(policy.clone()),
            policy,
            effective,
            environment,
            external_owner,
            ceiling,
            implicit_ceiling,
            context,
            template: None,
            default_directory,
            system,
            temp,
            terminal: StdioSpec::inherited(),
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            gateway: GatewayConfig::default(),
            approval,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            config: {
                let config = crate::NativeSandboxConfig::new();
                #[cfg(target_os = "windows")]
                let config = config.with_backend(_windows);
                config
            },
        }))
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

    /// Verify the helpers distributed with an application against this build's
    /// release hashes. This never downloads files or selects a managed cache.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub fn packaged_helpers(directory: &Path) -> Result<crate::NativeHelpers, crate::HelperError> {
        Self::helpers().resolve_packaged(directory)
    }

    /// Start offline with standard system paths. Grant project access explicitly.
    /// For example, `.path(".", Access::Read)` allows reads in the launch directory.
    pub fn command(program: impl Into<OsString>) -> Command {
        Command {
            source: CommandSource::Inline(Self::builder()),
            argv: vec![program.into()],
            template: false,
            options: Options::default(),
            once: false,
        }
    }

    /// Starts a reusable policy with core environment variables only.
    pub fn builder() -> SandboxBuilder {
        Sandbox::builder()
    }

    /// Load a trusted in-memory document. Use [ProfileFile::with_base] for relative paths.
    #[cfg(feature = "config")]
    pub fn from_toml(source: &str) -> Result<ProfileFile, RunError> {
        Ok(ProfileFile::new(Config::from_toml(source)?))
    }

    /// Reads the selected trusted document exactly once.
    #[cfg(feature = "config")]
    pub fn from_file(path: impl AsRef<Path>) -> Result<ProfileFile, RunError> {
        Ok(ProfileFile::new(Config::from_file(path)?))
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

    #[cfg(feature = "config")]
    #[test]
    fn terminal_keeps_explicit_profile_streams_without_changing_library_defaults() {
        use StdioMode::{Inherit, Null, Pipe};
        let profile = crate::Config::from_toml(
            "[profiles.batch.command]\nprogram='tool'\nstdio.stdin='pipe'\nstdio.stderr='null'",
        )
        .unwrap()
        .resolve("batch")
        .unwrap();
        let runtime =
            Sandbox::from_profile(&profile, &std::env::current_dir().unwrap(), None).unwrap();
        let plan = runtime.command("replacement").plan().unwrap();
        assert_eq!(plan.command().stdio(), StdioSpec::new(Pipe, Pipe, Null));
        assert_eq!(
            plan.clone().terminal().command().stdio(),
            StdioSpec::new(Pipe, Inherit, Null)
        );
        assert_eq!(
            plan.clone().for_status().unwrap().command().stdio(),
            StdioSpec::inherited()
        );
        assert_eq!(
            plan.capture().unwrap().command().stdio(),
            StdioSpec::captured()
        );
    }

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
