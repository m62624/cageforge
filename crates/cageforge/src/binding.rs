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
    backend: Arc<Package>,
    sandbox: Sandbox,
    scope: Option<Arc<Session>>,
    pub source: ProfileSourceContext,
}

pub struct Request {
    pub source: ProfileSourceContext,
    target: Target,
    backend: Arc<Package>,
}

// Defer selection for a preflight profile until the first authorized launch
// or an explicit start. A declined standalone launch needs no native setup.
struct Package {
    directory: PathBuf,
    gateway: crate::GatewayConfig,
    windows: crate::WindowsBackendMode,
    loaded: OnceLock<Arc<dyn Backend>>,
}

impl Package {
    fn get(&self) -> Result<&Arc<dyn Backend>, RunError> {
        if let Some(backend) = self.loaded.get() {
            return Ok(backend);
        }
        let backend = crate::packaged_sandbox_with_backend(
            &self.directory,
            self.gateway.clone(),
            self.windows,
        )?;
        Ok(self.loaded.get_or_init(|| backend.into()))
    }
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
    pub domains: Vec<String>,
    pub reason: Option<String>,
}

impl Runtime {
    pub fn new(
        profile: &ResolvedProfile,
        cwd: &Path,
        minimal: Option<&Path>,
        directory: &Path,
    ) -> Result<Self, RunError> {
        let sandbox = Sandbox::from_profile(profile, cwd, minimal)?;
        let backend = Arc::new(Package {
            directory: directory.into(),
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
            backend,
            sandbox,
            scope: None,
            source: profile.source_context().clone(),
        })
    }

    pub fn start(&self) -> Result<Self, RunError> {
        let scope = self.sandbox.start_on(self.backend.get()?.clone())?;
        Ok(Self {
            scope: Some(Arc::new(scope)),
            ..self.clone()
        })
    }

    pub fn session(&self) -> Result<&Session, RunError> {
        self.scope.as_deref().ok_or(RunError::SessionClosed)
    }

    pub fn plan(&self, argv: Vec<String>) -> Result<LaunchPlan, RunError> {
        let argv = argv.into_iter().map(Into::into).collect();
        match &self.scope {
            Some(s) => s.plan(argv),
            None => self.sandbox.plan(argv),
        }
    }

    pub fn launch(
        &self,
        plan: LaunchPlan,
        journal: Option<TraceJournal>,
    ) -> Result<Child, RunError> {
        plan.into_authorized()?
            .launch_on(Some(self.backend.get()?.as_ref()), journal)
    }

    // None means future commands. An empty argv selects the profile command.
    pub fn request(&self, argv: Option<Vec<String>>, rules: Rules) -> Result<Request, RunError> {
        let target = match argv {
            None => Target::Session(rules.apply(self.session()?.request()).build()?),
            Some(argv) => {
                Target::Launch(Box::new(rules.apply(self.plan(argv)?.request()).build()?))
            }
        };
        Ok(Request {
            source: self.source.clone(),
            target,
            backend: self.backend.clone(),
        })
    }

    pub fn extend(&self, grant: &Grant) -> Result<(), RunError> {
        let session = self.session()?;
        let Decision::Session(decision) = grant.take()? else {
            return Err(RunError::ScopeMismatch);
        };
        session.extend(decision)
    }
}

impl Rules {
    fn apply<T>(self, mut builder: RequestBuilder<T>) -> RequestBuilder<T> {
        for (p, a) in self.paths {
            builder = builder.path(p, a);
        }
        for domain in self.domains {
            builder = builder.net(domain);
        }
        if let Some(reason) = self.reason {
            builder = builder.reason(reason);
        }
        builder
    }
}

impl Request {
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
            Target::Launch(r) if r.additional().is_empty() => r.permissions().capabilities(),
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
                if r.additional().is_empty() {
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
        let guard = grant.0.lock().map_err(|_| RunError::GrantUsed)?;
        match guard.as_ref() {
            Some(Decision::Launch(g)) => store.put(g, request),
            Some(Decision::Session(_)) => Err(RunError::ScopeMismatch),
            None => Err(RunError::GrantUsed),
        }
    }
    pub fn spawn(&self, grant: &Grant, journal: Option<TraceJournal>) -> Result<Child, RunError> {
        let request = self.command()?;
        let Decision::Launch(g) = grant.take()? else {
            return Err(RunError::ScopeMismatch);
        };
        request
            .authorize(g)?
            .launch_on(Some(self.backend.get()?.as_ref()), journal)
    }
    pub fn run(&self, grant: &Grant) -> Result<crate::Output, RunError> {
        crate::launch::capture_output(self.spawn(grant, None)?)
    }
}

impl Grant {
    /// Read the scope of an unused launch grant without consuming it.
    pub fn launch_scope(&self) -> Result<PermissionScope, RunError> {
        let guard = self.0.lock().map_err(|_| RunError::GrantUsed)?;
        match guard.as_ref() {
            Some(Decision::Launch(grant)) => Ok(grant.scope()),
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
