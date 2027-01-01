// SPDX-License-Identifier: Apache-2.0

//! Shared ownership and grant checks for the two packaged language bindings.
//! Only this adapter translates references in managed runtimes to Rust moves.

mod command;
mod profile;
mod windows_setup;

pub use command::{CommandOptions, OUTPUT, Operation, SPAWN, STATUS};
pub use profile::{BindingProfile, profile_base, resolve_profile, review_linux_gui};
pub use windows_setup::BindingWindowsSetupStatus;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use cageforge::{
    Access, Cageforge, Child, GrantAuthority, LaunchGrant, LaunchRequest, PermissionScope,
    PermissionSet, PermissionStore, ProfileInputs, ProfileSourceContext, RequestBuilder,
    ResolvedProfile, RunError, Sandbox, Session, SessionGrant, SessionRequest, StdioMode,
    TraceJournal,
};

#[derive(Clone)]
pub struct Runtime {
    owner: Owner,
    closed_input: bool,
    pub source: ProfileSourceContext,
}

#[derive(Clone)]
enum Owner {
    Sandbox(Sandbox),
    Session(Arc<Session>),
}

pub struct Request {
    pub source: ProfileSourceContext,
    target: Target,
    // Each narrowed review has its own identity. All aliases of the same
    // standalone command share admission, including failed attempts.
    identity: Arc<()>,
    once: Option<Arc<AtomicBool>>,
}

enum Target {
    Launch(Box<LaunchRequest>),
    Session(SessionRequest),
}

pub struct Grant(Mutex<Option<Decision>>);

enum Decision {
    Launch(LaunchGrant, Arc<()>),
    Session(SessionGrant),
}

#[derive(Clone, Default)]
pub struct Rules {
    pub paths: Vec<(PathBuf, Access)>,
    pub domains: Vec<(String, cageforge::DomainAccess)>,
    pub offline: bool,
    pub network_limits: Option<cageforge::NetworkLimits>,
    pub reason: Option<String>,
}

/// Classify an explicitly selected helper directory consistently in both bindings.
pub fn helper_report(error: &cageforge::HelperError) -> cageforge::DiagnosticReport {
    use cageforge::{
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
    let mut report = report.with_cause(&cageforge::owner_directory_diagnostic_report(source));
    let hint = match source {
        OwnerDirectoryError::OwnerMismatch if cfg!(target_os = "windows") => {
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
pub fn ceiling_paths(
    layer: &cageforge::CeilingLayer,
) -> Vec<(&'static str, Option<&Path>, Access)> {
    use cageforge::FilesystemTarget;
    fn scope(selector: &cageforge::PathSelector) -> (&'static str, Option<&Path>) {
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

impl Runtime {
    pub fn new_with_helpers(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
        ceiling: Option<&cageforge::PolicyCeiling>,
        helpers: Option<&cageforge::NativeHelpers>,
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
        ceiling: Option<&cageforge::PolicyCeiling>,
        helpers: Option<&cageforge::NativeHelpers>,
        check: impl FnOnce(cageforge::NetworkLimits) -> Result<(), E>,
    ) -> Result<Self, E> {
        let inputs = ProfileInputs::resolve_with_ceiling(profile, cwd, minimal, ceiling)
            .map_err(RunError::from)?;
        check(inputs.network_limits())?;
        let packaged;
        let selected = match helpers {
            Some(helpers) => helpers,
            None => {
                packaged = Cageforge::packaged_helpers(directory).map_err(RunError::from)?;
                &packaged
            }
        };
        let sandbox = inputs.into_sandbox(selected)?;
        Ok(Self {
            owner: Owner::Sandbox(sandbox),
            closed_input: profile.configured_stdin() == Some(StdioMode::Null),
            source: profile.source_context().clone(),
        })
    }

    pub fn start(&self) -> Result<Self, RunError> {
        let Owner::Sandbox(sandbox) = &self.owner else {
            return Err(RunError::ScopeMismatch);
        };
        let session = sandbox.start()?;
        Ok(Self {
            owner: Owner::Session(Arc::new(session)),
            closed_input: self.closed_input,
            source: self.source.clone(),
        })
    }

    pub fn session(&self) -> Result<&Session, RunError> {
        match &self.owner {
            Owner::Session(session) => Ok(session),
            Owner::Sandbox(..) => Err(RunError::SessionClosed),
        }
    }

    pub fn linux_gui(&self) -> Result<cageforge::LinuxGuiMode, RunError> {
        match &self.owner {
            Owner::Sandbox(s) => Ok(s.linux_gui()),
            Owner::Session(s) => s.linux_gui(),
        }
    }

    pub fn network_route(&self) -> Result<cageforge::NetworkRoute, RunError> {
        match &self.owner {
            Owner::Sandbox(s) => Ok(s.network_route()),
            Owner::Session(s) => s.network_route(),
        }
    }

    pub fn network_limits(&self) -> Result<cageforge::NetworkLimits, RunError> {
        match &self.owner {
            Owner::Sandbox(s) => Ok(s.network_limits()),
            Owner::Session(s) => s.network_limits(),
        }
    }

    pub fn network_usage(&self) -> Result<cageforge::NetworkUsage, RunError> {
        self.session()?.network_usage()
    }

    pub fn gateway(&self) -> Result<cageforge::GatewayConfig, RunError> {
        match &self.owner {
            Owner::Sandbox(s) => Ok(s.gateway().clone()),
            Owner::Session(s) => s.gateway().cloned(),
        }
    }

    pub fn explain(&self) -> Result<String, RunError> {
        match &self.owner {
            Owner::Session(s) => s.explain(),
            Owner::Sandbox(s) => s.explain(),
        }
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
            identity: Arc::new(()),
            once: matches!(&self.owner, Owner::Sandbox(_)).then(Arc::default),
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
    pub fn current_network_limits(&self) -> cageforge::NetworkLimits {
        match &self.target {
            Target::Launch(r) => r.current_network_limits(),
            Target::Session(r) => r.current_network_limits(),
        }
    }

    pub fn proposed_network_limits(&self) -> cageforge::NetworkLimits {
        match &self.target {
            Target::Launch(r) => r.proposed_network_limits(),
            Target::Session(r) => r.proposed_network_limits(),
        }
    }

    pub fn current_route(&self) -> cageforge::NetworkRoute {
        match &self.target {
            Target::Launch(r) => r.current_route(),
            Target::Session(r) => r.current_route(),
        }
    }

    pub fn proposed_route(&self) -> cageforge::NetworkRoute {
        match &self.target {
            Target::Launch(r) => r.proposed_route(),
            Target::Session(r) => r.proposed_route(),
        }
    }

    pub fn check(&self) -> Result<(), RunError> {
        match &self.target {
            Target::Launch(_)
                if self
                    .once
                    .as_ref()
                    .is_some_and(|used| used.load(Ordering::Acquire)) =>
            {
                Err(RunError::GrantUsed)
            }
            Target::Launch(r) => r.check(),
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

    pub fn proposed(&self) -> &cageforge::SandboxPolicy {
        match &self.target {
            Target::Launch(r) => r.proposed_policy(),
            Target::Session(r) => r.proposed_policy(),
        }
    }

    pub fn current(&self) -> &cageforge::SandboxPolicy {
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

    pub fn changes(&self) -> &[cageforge::PermissionChange] {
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
            identity: Arc::new(()),
            once: self.once.clone(),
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
            identity: Arc::new(()),
            once: self.once.clone(),
        })
    }

    pub fn approve(&self, scope: PermissionScope) -> Result<Grant, RunError> {
        let host = GrantAuthority::new();
        Ok(Grant(Mutex::new(Some(match &self.target {
            Target::Launch(r) => {
                Decision::Launch(host.approve(r.as_ref(), scope)?, self.identity.clone())
            }
            Target::Session(r) => Decision::Session(host.approve(r, scope)?),
        }))))
    }

    pub fn get(&self, store: &PermissionStore) -> Result<Option<Grant>, RunError> {
        Ok(store
            .get(self.command()?)?
            .map(|g| Grant(Mutex::new(Some(Decision::Launch(g, self.identity.clone()))))))
    }

    pub fn put(&self, store: &PermissionStore, grant: &Grant) -> Result<(), RunError> {
        let request = self.command()?;
        // Reserve the decision during persistence. No guard spans file I/O.
        let decision = grant.take()?;
        let result = match &decision {
            Decision::Launch(g, _) => store.put(g, request),
            Decision::Session(_) => Err(RunError::ScopeMismatch),
        };
        *grant.0.lock().map_err(|_| RunError::GrantUsed)? = Some(decision);
        result
    }
    // A foreign grant is spent, but cannot invalidate an unrelated command.
    // Rust rechecks the original approval when the matching command starts.
    fn take_launch(&self, grant: &Grant) -> Result<LaunchGrant, RunError> {
        self.command()?;
        let Decision::Launch(g, identity) = grant.take()? else {
            return Err(RunError::ScopeMismatch);
        };
        if !Arc::ptr_eq(&self.identity, &identity) {
            return Err(RunError::ForeignGrant);
        }
        if self
            .once
            .as_ref()
            .is_some_and(|used| used.swap(true, Ordering::AcqRel))
        {
            return Err(RunError::GrantUsed);
        }
        Ok(g)
    }

    pub fn discard_launch(&self, grant: &Grant) -> Result<(), RunError> {
        drop(self.take_launch(grant)?);
        Ok(())
    }

    pub fn spawn(&self, grant: &Grant, journal: Option<TraceJournal>) -> Result<Child, RunError> {
        let decision = self.take_launch(grant)?;
        match journal {
            Some(journal) => self.command()?.spawn_with_journal(decision, journal),
            None => self.command()?.spawn(decision),
        }
    }

    pub fn run(
        &self,
        grant: &Grant,
        journal: Option<TraceJournal>,
    ) -> Result<cageforge::Output, RunError> {
        if self.command()?.command().stdio() != cageforge::StdioSpec::captured() {
            self.discard_launch(grant)?;
            return Err(RunError::IncompatibleStreams);
        }
        cageforge::Output::capture(self.spawn(grant, journal)?)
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
            Some(Decision::Launch(grant, _)) => Ok(read(grant)),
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

#[cfg(test)]
mod tests;
