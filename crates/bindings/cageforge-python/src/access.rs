// SPDX-License-Identifier: Apache-2.0

//! Distinct command and session request types share conversion code.
//! The native request retains the immutable target and owns every decision.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
};

use cageforge::{PermissionChange, RunError};
use cageforge_bindings_core::{Grant, Request, Rules};
use pyo3::prelude::{
    Bound, PyErr, PyModule, PyModuleMethods, PyRefMut, PyResult, Python, pyclass, pymethods,
};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::{
    Cageforge, GrantId, RuntimeState, SandboxProcess,
    command::{Command, Output},
    error::{
        attach_diagnostic_report, configuration_diagnostic_error, escalation_model_error,
        initialization_diagnostic_error, launch_error, permission_error, runtime_input_error,
        store_error,
    },
    open_journal,
    options::{
        Access, DomainAccess, DomainMode, EnvironmentBase, EnvironmentFilterAction,
        FilesystemOperation, Integer, LinuxGuiMode, LocalNetworkAccess, NetworkMode, NetworkRoute,
        PermissionScope, RequestTarget, StdioMode, Target, TimeoutMode,
    },
    permission_scope, permission_set_from_parts,
    review::NetworkLimits,
    session::snapshot,
};

/// A change for future commands in one session.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct SessionBuilder {
    owner: Arc<RuntimeState>,
    rules: Rules,
}

/// A review of a single fully configured invocation.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct LaunchBuilder {
    command: Command,
    rules: Rules,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct SessionRequest {
    pub(super) inner: Request,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct LaunchRequest {
    pub(super) inner: Request,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct SessionGrant {
    pub(super) inner: Grant,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct LaunchGrant {
    pub(super) inner: Grant,
}

/// The effective permissions, route and proxy limits include the owner's restrictions.
/// The requested_* fields describe the input policy before applying those restrictions.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
struct PolicyReview {
    permissions: PermissionSet,
    linux_gui: LinuxGuiMode,
    route: NetworkRoute,
    network_limits: NetworkLimits,
    requested_network_mode: NetworkMode,
    requested_domain_mode: DomainMode,
    requested_local_network_access: LocalNetworkAccess,
    requested_domains: Vec<(String, DomainAccess)>,
}

/// Resolved capabilities. A list copied from a review grants no authority.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub(super) struct PermissionSet {
    filesystem: Vec<(FilesystemOperation, PathBuf)>,
    network: Vec<String>,
    programs: Vec<String>,
}

/// Effective change to one filesystem object.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
struct PathChange {
    path: PathBuf,
    before: Access,
    after: Access,
}

/// Effective change to one destination.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
struct DomainChange {
    domain: String,
    before: DomainAccess,
    after: DomainAccess,
}

/// Total proxy limits before and after this session change.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
struct NetworkLimitsChange {
    before: NetworkLimits,
    after: NetworkLimits,
}

/// Changes to review together. Offline affects IP networking as a whole.
#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
struct PermissionChanges {
    inner: Vec<PermissionChange>,
}

macro_rules! request_builder {
    ($builder:ident, $request:ident $(, $extra:item)*) => {
        #[gen_stub_pymethods]
        #[pymethods]
        impl $builder {
            /// Propose one path rule. It has no effect before host approval.
            fn path(
                mut slf: PyRefMut<'_, Self>,
                path: PathBuf,
                access: Access,
            ) -> PyRefMut<'_, Self> {
                slf.rules.paths.push((path, access.0));
                slf
            }

            /// Propose the same access for these paths in one atomic decision.
            fn paths(
                mut slf: PyRefMut<'_, Self>,
                paths: Vec<PathBuf>,
                access: Access,
            ) -> PyRefMut<'_, Self> {
                slf.rules
                    .paths
                    .extend(paths.into_iter().map(|p| (p, access.0)));
                slf
            }

            /// Request a host, IP or CIDR, such as `192.168.0.16/28:443`.
            /// Use a port range or omit the port for all ports. Wildcards are invalid.
            /// The whole expansion must fit the ceiling. ALLOW and DENY both need approval.
            fn net(
                mut slf: PyRefMut<'_, Self>,
                domain: String,
                access: DomainAccess,
            ) -> PyRefMut<'_, Self> {
                slf.rules.domains.push((domain, access.0));
                slf
            }

            $($extra)*

            /// Request that all IP networking be disabled. Running commands stay unchanged.
            fn offline(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
                slf.rules.offline = true;
                slf
            }

            /// Supply up to 160 characters for the trusted review UI.
            #[pyo3(signature=(text=None))]
            fn reason(mut slf: PyRefMut<'_, Self>, text: Option<String>) -> PyRefMut<'_, Self> {
                slf.rules.reason = text;
                slf
            }

            /// Freeze the target and calculate the permission changes.
            /// This fails before approval if the initial policy explicitly denies
            /// the requested access or the owner's limits exclude it.
            fn build(&self, py: Python<'_>) -> PyResult<$request> {
                self.prepare(py).map(|inner| $request { inner })
            }
        }
    };
}

impl SessionBuilder {
    pub(super) fn new(owner: &Cageforge) -> PyResult<Self> {
        Ok(Self {
            owner: snapshot(owner)?,
            rules: Rules::default(),
        })
    }

    fn prepare(&self, py: Python<'_>) -> PyResult<Request> {
        py.detach(|| self.owner.request(None, self.rules.clone()))
            .map_err(runtime_error)
    }
}
request_builder!(
    SessionBuilder,
    SessionRequest,
    /// Propose a replacement for both session limits. None removes a cap
    /// if allowed by the owner. Approval and apply preserve the counters.
    fn network_limits<'py>(
        mut slf: PyRefMut<'py, Self>,
        limits: &NetworkLimits,
    ) -> PyRefMut<'py, Self> {
        slf.rules.network_limits = Some(limits.inner);
        slf
    }
);

impl LaunchBuilder {
    pub(super) fn new(command: Command) -> Self {
        Self {
            command,
            rules: Rules::default(),
        }
    }

    fn prepare(&self, py: Python<'_>) -> PyResult<Request> {
        let (owner, options) = self.command.take()?;
        py.detach(|| owner.request(Some(options), self.rules.clone()))
            .map_err(runtime_error)
    }
}
request_builder!(LaunchBuilder, LaunchRequest);

macro_rules! review {
    ($request:ident, $grant:ident, $target:path, $( $extra:item ),* $(,)?) => {
        #[gen_stub_pymethods]
        #[pymethods]
        impl $request {
            /// Check native compatibility without granting or launching.
            fn check(&self, py: Python<'_>) -> PyResult<()> {
                py.detach(|| self.inner.check()).map_err(runtime_error)
            }

            fn target(&self) -> RequestTarget {
                RequestTarget($target)
            }

            fn scopes(&self) -> Vec<PermissionScope> {
                self.inner.scopes().into_iter().map(PermissionScope).collect()
            }

            /// Effective proxy limits before this request.
            fn current_network_limits(&self) -> NetworkLimits {
                self.inner.current_network_limits().into()
            }

            /// Effective proxy limits after the proposed change.
            fn proposed_network_limits(&self) -> NetworkLimits {
                self.inner.proposed_network_limits().into()
            }

            /// Effective IP network route for the original command or session.
            fn current_route(&self) -> NetworkRoute {
                NetworkRoute(self.inner.current_route())
            }

            /// A Proxy route requires a proxy-aware client.
            fn proposed_route(&self) -> NetworkRoute {
                NetworkRoute(self.inner.proposed_route())
            }

            fn current(&self, py: Python<'_>) -> PyResult<PolicyReview> {
                let permissions = py.detach(|| self.inner.current_permissions()).map_err(runtime_error)?;
                Ok(PolicyReview::new(&permissions, self.inner.current(), self.current_route(), self.current_network_limits()))
            }

            fn proposed(&self, py: Python<'_>) -> PyResult<PolicyReview> {
                let permissions = py.detach(|| self.inner.proposed_permissions()).map_err(runtime_error)?;
                Ok(PolicyReview::new(&permissions, self.inner.proposed(), self.proposed_route(), self.proposed_network_limits()))
            }

            fn additional(&self) -> PermissionSet {
                PermissionSet::new(self.inner.additional())
            }

            fn revoked(&self) -> PermissionSet {
                PermissionSet::new(self.inner.revoked())
            }

            fn changes(&self) -> PermissionChanges {
                PermissionChanges { inner: self.inner.changes().to_vec() }
            }

            /// Review arguments separately. This JSON omits argv and environment values.
            /// For network changes, compare network_request with the effective changes.
            /// dns_reopened lists temporary CIDR denials lifted for DNS answers, if any.
            fn review_json(&self) -> PyResult<String> {
                self.inner.review_json().map_err(runtime_error)
            }

            fn reason(&self) -> Option<&str> {
                self.inner.reason()
            }

            /// Limit a command grant to this Unix timestamp in seconds.
            /// Timed session changes fail with approval_scope_mismatch.
            fn with_expiry(&self, py: Python<'_>, expires_at: Integer) -> PyResult<Self> {
                let inner = py.detach(|| self.inner.with_expiry(expires_at.0)).map_err(runtime_error)?;
                Ok(Self { inner })
            }

            /// Input pairs for narrow. An empty command change reviews the full preflight.
            fn filesystem(&self) -> Vec<(String, String)> {
                self.inner.permissions().filesystem().iter()
                    .map(|f| (f.operation().as_str().to_owned(), f.path().to_owned())).collect()
            }

            fn network(&self) -> Vec<String> {
                self.inner.permissions().network().iter().map(|n| n.endpoint().to_owned()).collect()
            }

            /// Remove additions and return a new request for review.
            fn narrow(&self, py: Python<'_>, filesystem: Vec<(String, PathBuf)>, network: Vec<String>) -> PyResult<Self> {
                let subset = permission_set_from_parts(filesystem, network)?;
                let inner = py.detach(|| self.inner.narrow(subset)).map_err(runtime_error)?;
                Ok(Self { inner })
            }

            fn _approve(&self, py: Python<'_>, scope: &str) -> PyResult<$grant> {
                let scope = permission_scope(scope).map_err(escalation_model_error)?;
                let inner = py.detach(|| self.inner.approve(scope)).map_err(runtime_error)?;
                Ok($grant { inner })
            }

            $($extra)*
        }
    };
}

review!(SessionRequest, SessionGrant, Target::FutureCommands,);

impl LaunchRequest {
    fn command(&self) -> PyResult<&cageforge::CommandRequest> {
        Ok(self.inner.command().map_err(runtime_error)?.command())
    }

    fn failure(&self, error: RunError) -> PyErr {
        match (error, self.inner.command()) {
            (RunError::Execution(e), Ok(req)) => {
                crate::error::launch_diagnostic_error(&self.inner.source, req.command(), &e)
            }
            (e, _) => runtime_error(e),
        }
    }
}

review!(
    LaunchRequest,
    LaunchGrant,
    Target::Command,
    /// Stable identity for store pagination and revocation.
    fn grant_id(&self) -> PyResult<GrantId> {
        Ok(GrantId {
            inner: self
                .inner
                .command()
                .map_err(runtime_error)?
                .permissions()
                .grant_id(),
        })
    },
    /// Whether the executable identity was verified. The profile also limits the scope.
    fn can_remember(&self) -> PyResult<bool> {
        Ok(self.inner.command().map_err(runtime_error)?.can_remember())
    },
    /// Exact arguments. Escape these before showing them to the user.
    fn argv(&self) -> PyResult<Vec<OsString>> {
        Ok(crate::request::arguments(self.command()?))
    },
    fn current_dir(&self) -> PyResult<Option<PathBuf>> {
        Ok(self.command()?.working_directory().map(Path::to_path_buf))
    },
    /// Environment inheritance selected for the reviewed command.
    fn environment_base(&self) -> PyResult<EnvironmentBase> {
        Ok(EnvironmentBase(self.command()?.environment().base()))
    },
    /// Ordered filters applied to the inherited environment.
    fn environment_filters(&self) -> PyResult<Vec<(String, EnvironmentFilterAction)>> {
        Ok(crate::request::environment_filters(
            self.command()?.environment(),
        ))
    },
    /// Final assignments and removals for this command. Values may contain secrets.
    /// Do not log them. None means remove the variable.
    fn environment_overrides(&self) -> PyResult<Vec<(OsString, Option<OsString>)>> {
        Ok(crate::request::environment_overrides(
            self.command()?.environment(),
        ))
    },
    /// Return stdin, stdout and stderr in that order.
    fn stdio(&self) -> PyResult<(StdioMode, StdioMode, StdioMode)> {
        let spec = self.command()?.stdio();
        Ok((
            StdioMode(spec.stdin()),
            StdioMode(spec.stdout()),
            StdioMode(spec.stderr()),
        ))
    },
    /// The selected timeout mode and the limit in milliseconds, if present.
    fn timeout(&self) -> PyResult<(TimeoutMode, Option<u64>)> {
        crate::request::timeout_value(self.command()?.timeout_policy())
    },
    /// Consume this grant and collect output. Review Null, Pipe and Pipe before approval.
    #[pyo3(signature=(grant,*,diagnostic_log=None))]
    fn run(
        &self,
        py: Python<'_>,
        grant: &LaunchGrant,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<Output> {
        let journal = grant.journal(py, &self.inner, diagnostic_log.as_deref())?;
        py.detach(|| self.inner.run(&grant.inner, journal))
            .map(|inner| Output { inner })
            .map_err(|e| self.failure(e))
    },
    /// Consume this grant and start the approved process with its reviewed streams.
    #[pyo3(signature=(grant,*,diagnostic_log=None))]
    fn spawn(
        &self,
        py: Python<'_>,
        grant: &LaunchGrant,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        let journal = grant.journal(py, &self.inner, diagnostic_log.as_deref())?;
        py.detach(|| self.inner.spawn(&grant.inner, journal))
            .map(SandboxProcess::new)
            .map_err(|e| self.failure(e))
    }
);

impl LaunchGrant {
    pub(super) fn new(inner: Grant) -> Self {
        Self { inner }
    }

    fn journal(
        &self,
        py: Python<'_>,
        request: &Request,
        path: Option<&Path>,
    ) -> PyResult<Option<cageforge::TraceJournal>> {
        match open_journal(py, path) {
            Ok(journal) => Ok(journal),
            Err(error) => {
                py.detach(|| request.discard_launch(&self.inner))
                    .map_err(runtime_error)?;
                Err(error)
            }
        }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl LaunchGrant {
    /// The absolute Unix expiry time in seconds, or None for an untimed grant.
    fn expires_at(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        py.detach(|| self.inner.launch_expiry())
            .map_err(runtime_error)
    }

    /// Read the scope before consumption.
    fn scope(&self, py: Python<'_>) -> PyResult<PermissionScope> {
        py.detach(|| self.inner.launch_scope())
            .map(PermissionScope)
            .map_err(runtime_error)
    }
}

impl PolicyReview {
    fn new(
        permissions: &cageforge::PermissionSet,
        policy: &cageforge::SandboxPolicy,
        route: NetworkRoute,
        network_limits: NetworkLimits,
    ) -> Self {
        let net = policy.network();
        Self {
            permissions: PermissionSet::new(permissions),
            linux_gui: LinuxGuiMode(policy.linux_gui()),
            route,
            network_limits,
            requested_network_mode: NetworkMode(net.mode()),
            requested_domain_mode: DomainMode(net.domain_mode()),
            requested_local_network_access: LocalNetworkAccess(net.local_network_access()),
            requested_domains: net
                .domains()
                .iter()
                .map(|r| (r.pattern().to_owned(), DomainAccess(r.access())))
                .collect(),
        }
    }
}

impl PermissionSet {
    pub(super) fn new(permissions: &cageforge::PermissionSet) -> Self {
        Self {
            filesystem: permissions
                .filesystem()
                .iter()
                .map(|c| (FilesystemOperation(c.operation()), PathBuf::from(c.path())))
                .collect(),
            network: permissions
                .network()
                .iter()
                .map(|n| n.endpoint().to_owned())
                .collect(),
            programs: permissions
                .child_processes()
                .iter()
                .map(|p| p.program().to_owned())
                .collect(),
        }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PermissionChanges {
    /// A change to the session limits, or None when both stay the same.
    #[getter]
    fn network_limits(&self) -> Option<NetworkLimitsChange> {
        self.inner.iter().find_map(|c| match c {
            PermissionChange::NetworkLimits { before, after } => Some(NetworkLimitsChange {
                before: (*before).into(),
                after: (*after).into(),
            }),
            _ => None,
        })
    }

    #[getter]
    fn paths(&self) -> Vec<PathChange> {
        self.inner
            .iter()
            .filter_map(|c| match c {
                PermissionChange::Path {
                    path,
                    before,
                    after,
                } => Some(PathChange {
                    path: path.clone(),
                    before: Access(*before),
                    after: Access(*after),
                }),
                _ => None,
            })
            .collect()
    }

    #[getter]
    fn domains(&self) -> Vec<DomainChange> {
        self.inner
            .iter()
            .filter_map(|c| match c {
                PermissionChange::Domain {
                    domain,
                    before,
                    after,
                } => Some(DomainChange {
                    domain: domain.clone(),
                    before: DomainAccess(*before),
                    after: DomainAccess(*after),
                }),
                _ => None,
            })
            .collect()
    }

    #[getter]
    fn offline(&self) -> bool {
        self.inner
            .iter()
            .any(|c| matches!(c, PermissionChange::Offline))
    }
}

pub(super) fn runtime_error(error: RunError) -> PyErr {
    if let RunError::PermissionStore(e) = error {
        return store_error(e);
    }
    if let Some(report) = error.approval_diagnostic() {
        if report.category == cageforge::DiagnosticCategory::Configuration {
            return crate::error::configuration_report(report);
        }
        if matches!(error, RunError::SessionClosed | RunError::CloseTimeout) {
            return attach_diagnostic_report(launch_error(report.render_human()), &report);
        }
        return attach_diagnostic_report(permission_error(report.render_human()), &report);
    }
    match error {
        RunError::Inputs(e) => runtime_input_error(e),
        RunError::Command(e) => {
            crate::error::configuration_report(cageforge::BackendDiagnostic::diagnostic_report(&e))
        }
        RunError::Policy(e) => {
            crate::error::configuration_report(cageforge::BackendDiagnostic::diagnostic_report(&e))
        }
        RunError::Helpers(e) => crate::helpers::helper_error(e),
        RunError::Native(e) => initialization_diagnostic_error(e),
        RunError::Config(e) => configuration_diagnostic_error(e),
        RunError::Execution(e) => {
            let mut report = cageforge::native_diagnostic_report(&e);
            crate::error::windows_advice(&mut report);
            attach_diagnostic_report(launch_error(report.render_human()), &report)
        }
        e => launch_error(e),
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<SessionBuilder>()?;
    module.add_class::<LaunchBuilder>()?;
    module.add_class::<SessionRequest>()?;
    module.add_class::<LaunchRequest>()?;
    module.add_class::<SessionGrant>()?;
    module.add_class::<LaunchGrant>()?;
    module.add_class::<PolicyReview>()?;
    module.add_class::<PermissionSet>()?;
    module.add_class::<PermissionChanges>()?;
    module.add_class::<NetworkLimitsChange>()?;
    module.add_class::<PathChange>()?;
    module.add_class::<DomainChange>()
}
