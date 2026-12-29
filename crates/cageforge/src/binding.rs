// SPDX-License-Identifier: Apache-2.0

//! Shared ownership and grant checks for the two packaged language bindings.
//! Only this adapter translates references in managed runtimes to Rust moves.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use crate::{
    Access, Backend, Child, GrantAuthority, LaunchGrant, LaunchPlan, LaunchRequest,
    PermissionScope, PermissionSet, PermissionStore, ProfileSourceContext, RequestBuilder,
    ResolvedProfile, RunError, Sandbox, Session, SessionGrant, SessionRequest, TraceJournal,
};

#[derive(Clone)]
pub struct Runtime {
    owner: Owner,
    pub source: ProfileSourceContext,
}

#[derive(Clone)]
enum Owner {
    Sandbox(Sandbox, Arc<Package>),
    Session(Arc<Session>),
}

pub struct Request {
    pub source: ProfileSourceContext,
    target: Target,
    backend: RequestBackend,
}

// A managed reference can survive explicit close, including in an exception
// traceback. Only an unused independent launch still needs the package pins.
#[derive(Clone)]
enum RequestBackend {
    OneShot(Arc<Mutex<Option<Arc<Package>>>>),
    Session,
}

// Defer selection for a preflight profile until the first authorized launch
// or an explicit start. A declined standalone launch needs no native setup.
struct Package {
    directory: PathBuf,
    gateway: crate::GatewayConfig,
    windows: crate::WindowsBackendMode,
    loaded: OnceLock<Arc<dyn Backend>>,
    helpers: Option<crate::NativeHelpers>,
}

enum Target {
    Launch(Box<LaunchRequest>),
    Session(SessionRequest),
}

pub struct Grant(Mutex<Option<Decision>>);

enum Decision {
    Launch(LaunchGrant),
    Session(SessionGrant),
}

#[derive(Clone, Default)]
pub struct Rules {
    pub paths: Vec<(PathBuf, Access)>,
    pub domains: Vec<(String, crate::DomainAccess)>,
    pub offline: bool,
    pub network_limits: Option<crate::NetworkLimits>,
    pub reason: Option<String>,
}

#[derive(Clone, Default)]
pub struct CommandOptions {
    pub argv: Vec<String>,
    pub native_argv: Option<Vec<std::ffi::OsString>>,
    pub command: Option<crate::CommandRequest>,
    pub base: Option<crate::EnvironmentBase>,
    pub filters: Vec<(String, crate::EnvironmentFilterAction)>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, Option<String>)>,
    pub stdin: Option<crate::StdioMode>,
    pub stdout: Option<crate::StdioMode>,
    pub stderr: Option<crate::StdioMode>,
    pub timeout: Option<crate::TimeoutPolicy>,
}

/// Classify an explicitly selected helper directory consistently in both bindings.
pub fn helper_report(error: &crate::HelperError) -> crate::DiagnosticReport {
    use crate::{
        DiagnosticCategory, DiagnosticReport, DiagnosticStage, HelperError, OwnerDirectoryError,
    };

    let report = DiagnosticReport::new(
        DiagnosticCategory::Setup,
        error.code(),
        DiagnosticStage::Prepare,
        error.to_string(),
    );
    let HelperError::Permissions(_, source) = error else {
        return report;
    };
    let mut report = report.with_cause(&crate::owner_directory_diagnostic_report(source));
    let hint = match source {
        OwnerDirectoryError::OwnerMismatch if cfg!(windows) => {
            "Use a directory owned by the current user. Create it from a non-elevated terminal."
        }
        OwnerDirectoryError::OwnerMismatch => "Use a directory owned by the current user.",
        OwnerDirectoryError::ExcessAccess => {
            "Use a private directory where other users cannot change the helpers."
        }
        _ => return report,
    };
    report.hint = Some(hint.into());
    report
}

// Keep selector spelling consistent across bindings, including globs that
// cannot be represented by a native JVM Path on Windows.
pub fn ceiling_paths(layer: &crate::CeilingLayer) -> Vec<(&'static str, Option<&Path>, Access)> {
    use crate::FilesystemTarget;
    fn scope(selector: &crate::PathSelector) -> (&'static str, Option<&Path>) {
        let kind = if selector.is_absolute_scope() {
            "absolute"
        } else if selector.is_workspace_scope() {
            "workspace"
        } else if selector.is_runtime_scope() {
            "runtime"
        } else if selector.is_tmpdir_scope() {
            "tmpdir"
        } else if selector.is_slash_tmp_scope() {
            "slash_tmp"
        } else {
            "root"
        };
        (kind, selector.path())
    }
    let mut paths = Vec::new();
    for rule in layer.policy().filesystem().entries() {
        let (kind, path) = match rule.target() {
            FilesystemTarget::Glob(glob) => (
                if glob.is_absolute() {
                    "absolute_glob"
                } else {
                    "workspace_glob"
                },
                Some(Path::new(glob.as_str())),
            ),
            FilesystemTarget::Scope(selector) => scope(selector),
        };
        paths.push((kind, path, rule.access()));
        for subpath in rule.read_only_subpaths() {
            let (kind, path) = scope(subpath);
            paths.push((kind, path, Access::Read));
        }
    }
    paths
}

impl Package {
    fn get(&self) -> Result<&Arc<dyn Backend>, RunError> {
        if let Some(backend) = self.loaded.get() {
            return Ok(backend);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(helpers) = &self.helpers {
            let config = crate::NativeSandboxConfig::new()
                .with_network_gateway(self.gateway.clone())
                .with_helpers(helpers)?;
            #[cfg(target_os = "windows")]
            let config = config.with_backend(self.windows);
            let backend = crate::native_sandbox_with(config)?;
            return Ok(self.loaded.get_or_init(|| backend.into()));
        }
        let backend = crate::packaged_sandbox_with_backend(
            &self.directory,
            self.gateway.clone(),
            self.windows,
        )?;
        Ok(self.loaded.get_or_init(|| backend.into()))
    }
}

impl Runtime {
    pub fn new(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
    ) -> Result<Self, RunError> {
        Self::new_with_ceiling(profile, cwd, minimal, directory, None)
    }

    pub fn new_with_ceiling(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
        ceiling: Option<&crate::PolicyCeiling>,
    ) -> Result<Self, RunError> {
        Self::new_with_helpers(profile, cwd, minimal, directory, ceiling, None)
    }

    pub fn new_with_helpers(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
        ceiling: Option<&crate::PolicyCeiling>,
        helpers: Option<&crate::NativeHelpers>,
    ) -> Result<Self, RunError> {
        Self::new_checked(profile, cwd, minimal, directory, ceiling, helpers, |_| {
            Ok(())
        })
    }

    /// Validate the composed values against the binding's numeric types before
    /// extracting helpers or opening a backend. Compose the policy just once.
    pub fn new_checked<E: From<RunError>>(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
        ceiling: Option<&crate::PolicyCeiling>,
        helpers: Option<&crate::NativeHelpers>,
        check: impl FnOnce(&Sandbox) -> Result<(), E>,
    ) -> Result<Self, E> {
        let sandbox = Sandbox::from_profile_with_ceiling(profile, cwd, minimal, ceiling)?;
        check(&sandbox)?;
        let backend = Arc::new(Package {
            directory: directory.into(),
            helpers: helpers.cloned(),
            gateway: profile.network_gateway().clone(),
            windows: profile.windows_backend(),
            loaded: OnceLock::new(),
        });
        if !matches!(
            profile.approval().mode(),
            crate::PermissionMode::Preflight | crate::PermissionMode::PreflightAndOnDemand
        ) {
            backend.get()?;
        }
        Ok(Self {
            owner: Owner::Sandbox(sandbox, backend),
            source: profile.source_context().clone(),
        })
    }

    pub fn start(&self) -> Result<Self, RunError> {
        let Owner::Sandbox(sandbox, package) = &self.owner else {
            return Err(RunError::ScopeMismatch);
        };
        let session = sandbox.start_on(package.get()?.clone())?;
        Ok(Self {
            owner: Owner::Session(Arc::new(session)),
            source: self.source.clone(),
        })
    }

    pub fn session(&self) -> Result<&Session, RunError> {
        match &self.owner {
            Owner::Session(session) => Ok(session),
            Owner::Sandbox(..) => Err(RunError::SessionClosed),
        }
    }

    pub fn plan(&self, options: CommandOptions) -> Result<LaunchPlan, RunError> {
        let argv = options
            .native_argv
            .unwrap_or_else(|| options.argv.into_iter().map(Into::into).collect());
        let settings = crate::launch::Options {
            cwd: options.cwd,
            env: options
                .env
                .into_iter()
                .map(|(key, value)| (key.into(), value.map(Into::into)))
                .collect(),
            streams: crate::launch::Streams {
                stdin: options.stdin,
                stdout: options.stdout,
                stderr: options.stderr,
            },
            timeout: options.timeout,
        };
        let command = if let Some(command) = options.command {
            command
        } else if let Some(base) = options.base {
            let mut env = match base {
                crate::EnvironmentBase::All => crate::EnvironmentSpec::inherit_all(),
                crate::EnvironmentBase::Core => crate::EnvironmentSpec::inherit_core(),
                crate::EnvironmentBase::None => crate::EnvironmentSpec::empty(),
            };
            for (pattern, action) in options.filters {
                env = env.with_filter(pattern, action)?;
            }
            crate::CommandRequest::from_argv(argv)?.with_environment(env)
        } else {
            let mut argv = argv.into_iter();
            let builder = match (&self.owner, argv.next()) {
                (Owner::Session(s), Some(program)) => s.command(program),
                (Owner::Session(s), None) => s.template_command()?,
                (Owner::Sandbox(s, _), Some(program)) => s.one_shot().command(program),
                (Owner::Sandbox(s, _), None) => s.one_shot().template_command()?,
            };
            let mut builder = builder.args(argv);
            builder.options = settings;
            return builder.plan();
        };
        match &self.owner {
            Owner::Session(s) => s.plan_with(command, settings),
            Owner::Sandbox(s, _) => s.command_plan(command, settings).map(LaunchPlan::once),
        }
    }

    pub fn network_route(&self) -> Result<crate::NetworkRoute, RunError> {
        match &self.owner {
            Owner::Sandbox(s, _) => Ok(s.network_route()),
            Owner::Session(s) => s.network_route(),
        }
    }

    pub fn network_limits(&self) -> Result<crate::NetworkLimits, RunError> {
        match &self.owner {
            Owner::Sandbox(s, _) => Ok(s.network_limits()),
            Owner::Session(s) => s.network_limits(),
        }
    }

    pub fn network_usage(&self) -> Result<crate::NetworkUsage, RunError> {
        self.session()?.network_usage()
    }

    pub fn gateway(&self) -> Result<crate::GatewayConfig, RunError> {
        match &self.owner {
            Owner::Sandbox(s, _) => Ok(s.gateway().clone()),
            Owner::Session(s) => s.gateway().cloned(),
        }
    }

    pub fn explain(&self) -> Result<String, RunError> {
        match &self.owner {
            Owner::Session(s) => s.explain(),
            Owner::Sandbox(s, _) => s.explain(),
        }
    }

    pub fn check(&self, plan: &LaunchPlan) -> Result<(), RunError> {
        match &self.owner {
            Owner::Sandbox(_, package) => plan.check_on(package.get()?.as_ref()),
            Owner::Session(_) => plan.check(),
        }
    }

    pub fn output(
        &self,
        plan: LaunchPlan,
        journal: Option<TraceJournal>,
    ) -> Result<crate::Output, RunError> {
        crate::launch::capture_output(self.launch(plan.capture()?, journal)?)
    }

    pub fn status(
        &self,
        plan: LaunchPlan,
        journal: Option<TraceJournal>,
    ) -> Result<(crate::ChildCompletion, Vec<crate::LaunchWarning>), RunError> {
        let mut child = self.launch(plan.for_status()?, journal)?;
        let warnings = child.warnings().to_vec();
        Ok((child.wait()?, warnings))
    }

    pub fn launch(
        &self,
        plan: LaunchPlan,
        journal: Option<TraceJournal>,
    ) -> Result<Child, RunError> {
        if let Owner::Session(s) = &self.owner
            && !plan
                .session
                .as_ref()
                .is_some_and(|owner| owner.ptr_eq(&Arc::downgrade(&s.scope)))
        {
            return Err(RunError::ScopeMismatch);
        }
        let launch = plan.into_authorized()?;
        let backend = match &self.owner {
            Owner::Sandbox(_, package) => Some(package.get()?.as_ref()),
            Owner::Session(_) => None,
        };
        launch.launch_on(backend, journal)
    }

    // None means future commands. An empty argv selects the profile command.
    pub fn request(&self, argv: Option<CommandOptions>, rules: Rules) -> Result<Request, RunError> {
        let target = match argv {
            None => {
                let limits = rules.network_limits;
                let mut change = rules.apply(self.session()?.request());
                if let Some(limits) = limits {
                    change = change.network_limits(limits);
                }
                Target::Session(change.build()?)
            }
            Some(_) if rules.network_limits.is_some() => return Err(RunError::ScopeMismatch),
            Some(argv) => {
                Target::Launch(Box::new(rules.apply(self.plan(argv)?.request()).build()?))
            }
        };
        Ok(Request {
            source: self.source.clone(),
            target,
            backend: match &self.owner {
                Owner::Sandbox(_, package) => {
                    RequestBackend::OneShot(Arc::new(Mutex::new(Some(package.clone()))))
                }
                Owner::Session(_) => RequestBackend::Session,
            },
        })
    }

    pub fn apply(&self, grant: &Grant) -> Result<(), RunError> {
        let session = self.session()?;
        let Decision::Session(decision) = grant.take()? else {
            return Err(RunError::ScopeMismatch);
        };
        session.apply(decision)
    }
}

impl Rules {
    fn apply<T>(self, mut builder: RequestBuilder<T>) -> RequestBuilder<T> {
        for (p, a) in self.paths {
            builder = builder.path(p, a);
        }
        if self.offline {
            builder = builder.offline();
        }
        for (domain, access) in self.domains {
            builder = builder.net(domain, access);
        }
        if let Some(reason) = self.reason {
            builder = builder.reason(reason);
        }
        builder
    }
}

impl Request {
    pub fn current_network_limits(&self) -> crate::NetworkLimits {
        match &self.target {
            Target::Launch(r) => r.current_network_limits(),
            Target::Session(r) => r.current_network_limits(),
        }
    }

    pub fn proposed_network_limits(&self) -> crate::NetworkLimits {
        match &self.target {
            Target::Launch(r) => r.proposed_network_limits(),
            Target::Session(r) => r.proposed_network_limits(),
        }
    }

    pub fn current_route(&self) -> crate::NetworkRoute {
        match &self.target {
            Target::Launch(r) => r.current_route(),
            Target::Session(r) => r.current_route(),
        }
    }

    pub fn proposed_route(&self) -> crate::NetworkRoute {
        match &self.target {
            Target::Launch(r) => r.proposed_route(),
            Target::Session(r) => r.proposed_route(),
        }
    }

    pub fn check(&self) -> Result<(), RunError> {
        match &self.target {
            Target::Launch(r) => match &self.backend {
                RequestBackend::Session => r.check(),
                RequestBackend::OneShot(slot) => {
                    let package = slot
                        .lock()
                        .map_err(|_| RunError::GrantUsed)?
                        .clone()
                        .ok_or(RunError::GrantUsed)?;
                    r.check_on(Some(package.get()?.as_ref()))
                }
            },
            Target::Session(r) => r.check(),
        }
    }

    pub fn proposed_permissions(&self) -> Result<PermissionSet, RunError> {
        match &self.target {
            Target::Launch(r) => r.proposed_permissions(),
            Target::Session(r) => r.proposed_permissions(),
        }
    }
    pub fn current_permissions(&self) -> Result<PermissionSet, RunError> {
        match &self.target {
            Target::Launch(r) => r.current_permissions(),
            Target::Session(r) => r.current_permissions(),
        }
    }
    pub fn scopes(&self) -> Vec<PermissionScope> {
        match &self.target {
            Target::Launch(r) => r.scopes(),
            Target::Session(r) => r.scopes(),
        }
    }
    pub fn proposed(&self) -> &crate::SandboxPolicy {
        match &self.target {
            Target::Launch(r) => r.proposed_policy(),
            Target::Session(r) => r.proposed_policy(),
        }
    }
    pub fn current(&self) -> &crate::SandboxPolicy {
        match &self.target {
            Target::Launch(r) => r.policy(),
            Target::Session(r) => r.policy(),
        }
    }
    pub fn revoked(&self) -> &PermissionSet {
        match &self.target {
            Target::Launch(r) => r.revoked(),
            Target::Session(r) => r.revoked(),
        }
    }
    pub fn additional(&self) -> &PermissionSet {
        match &self.target {
            Target::Launch(r) => r.additional(),
            Target::Session(r) => r.additional(),
        }
    }
    pub fn changes(&self) -> &[crate::PermissionChange] {
        match &self.target {
            Target::Launch(r) => r.changes(),
            Target::Session(r) => r.changes(),
        }
    }
    pub fn is_session(&self) -> bool {
        matches!(self.target, Target::Session(_))
    }
    pub fn command(&self) -> Result<&LaunchRequest, RunError> {
        match &self.target {
            Target::Launch(r) => Ok(r),
            Target::Session(_) => Err(RunError::ScopeMismatch),
        }
    }
    pub fn reason(&self) -> Option<&str> {
        match &self.target {
            Target::Launch(r) => r.reason(),
            Target::Session(r) => r.reason(),
        }
    }
    pub fn review_json(&self) -> Result<String, RunError> {
        match &self.target {
            Target::Launch(r) => r.review_json(),
            Target::Session(r) => r.review_json(),
        }
    }
    pub fn permissions(&self) -> &PermissionSet {
        match &self.target {
            Target::Launch(r) if r.changes().is_empty() => r.permissions().capabilities(),
            Target::Launch(r) => r.additional(),
            Target::Session(r) => r.additional(),
        }
    }

    pub fn with_expiry(&self, expiry: u64) -> Result<Self, RunError> {
        Ok(Self {
            source: self.source.clone(),
            target: Target::Launch(Box::new(self.command()?.with_expiry(expiry)?)),
            backend: self.backend.clone(),
        })
    }

    pub fn narrow(&self, mut subset: PermissionSet) -> Result<Self, RunError> {
        let target = match &self.target {
            Target::Launch(r) => {
                if r.changes().is_empty() {
                    for process in r.permissions().capabilities().child_processes() {
                        subset = subset.with_child_process(process.clone());
                    }
                }
                Target::Launch(Box::new(r.narrow(subset)?))
            }
            Target::Session(r) => Target::Session(r.narrow(subset)?),
        };
        Ok(Self {
            source: self.source.clone(),
            target,
            backend: self.backend.clone(),
        })
    }

    pub fn approve(&self, scope: PermissionScope) -> Result<Grant, RunError> {
        let host = GrantAuthority::new();
        Ok(Grant(Mutex::new(Some(match &self.target {
            Target::Launch(r) => Decision::Launch(host.approve(r.as_ref(), scope)?),
            Target::Session(r) => Decision::Session(host.approve(r, scope)?),
        }))))
    }

    pub fn get(&self, store: &PermissionStore) -> Result<Option<Grant>, RunError> {
        Ok(store
            .get(self.command()?)?
            .map(|g| Grant(Mutex::new(Some(Decision::Launch(g))))))
    }
    pub fn put(&self, store: &PermissionStore, grant: &Grant) -> Result<(), RunError> {
        let request = self.command()?;
        // Reserve the decision during persistence. No guard spans file I/O.
        let decision = grant.take()?;
        let result = match &decision {
            Decision::Launch(g) => store.put(g, request),
            Decision::Session(_) => Err(RunError::ScopeMismatch),
        };
        *grant.0.lock().map_err(|_| RunError::GrantUsed)? = Some(decision);
        result
    }
    // Consume the independent package lease with its matching decision, even
    // when opening a journal or validating streams failed before native entry.
    // A foreign decision must never invalidate an unrelated request.
    fn take_launch(&self, grant: &Grant) -> Result<(LaunchGrant, Option<Arc<Package>>), RunError> {
        let request = self.command()?;
        let Decision::Launch(g) = grant.take()? else {
            return Err(RunError::ScopeMismatch);
        };
        if !request.owns_grant(&g) {
            return Err(RunError::ForeignGrant);
        }
        let package = match &self.backend {
            RequestBackend::Session => None,
            RequestBackend::OneShot(slot) => Some(
                slot.lock()
                    .map_err(|_| RunError::GrantUsed)?
                    .take()
                    .ok_or(RunError::GrantUsed)?,
            ),
        };
        Ok((g, package))
    }

    pub fn discard_launch(&self, grant: &Grant) -> Result<(), RunError> {
        drop(self.take_launch(grant)?);
        Ok(())
    }

    pub fn spawn(&self, grant: &Grant, journal: Option<TraceJournal>) -> Result<Child, RunError> {
        let (decision, package) = self.take_launch(grant)?;
        let launch = self.command()?.prepare_grant(decision)?;
        let backend = package.as_ref().map(|p| p.get()).transpose()?;
        launch.launch_on(backend.map(Arc::as_ref), journal)
    }

    pub fn run(
        &self,
        grant: &Grant,
        journal: Option<TraceJournal>,
    ) -> Result<crate::Output, RunError> {
        if self.command()?.command().stdio() != crate::StdioSpec::captured() {
            self.discard_launch(grant)?;
            return Err(RunError::IncompatibleStreams);
        }
        crate::launch::capture_output(self.spawn(grant, journal)?)
    }
}

impl Grant {
    pub fn launch_expiry(&self) -> Result<Option<u64>, RunError> {
        self.with_launch(LaunchGrant::expires_at)
    }

    /// Read the scope of an unused launch grant without consuming it.
    pub fn launch_scope(&self) -> Result<PermissionScope, RunError> {
        self.with_launch(LaunchGrant::scope)
    }

    fn with_launch<T>(&self, read: impl FnOnce(&LaunchGrant) -> T) -> Result<T, RunError> {
        let guard = self.0.lock().map_err(|_| RunError::GrantUsed)?;
        match guard.as_ref() {
            Some(Decision::Launch(grant)) => Ok(read(grant)),
            Some(Decision::Session(_)) => Err(RunError::ScopeMismatch),
            None => Err(RunError::GrantUsed),
        }
    }

    // No mutex survives admission. In particular it cannot be held over a
    // native launch, host decision, wait or session publication.
    fn take(&self) -> Result<Decision, RunError> {
        self.0
            .lock()
            .map_err(|_| RunError::GrantUsed)?
            .take()
            .ok_or(RunError::GrantUsed)
    }
}
