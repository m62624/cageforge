// SPDX-License-Identifier: Apache-2.0

//! Keep the request and grant types distinct across the Python boundary.

use std::{path::PathBuf, sync::Arc};

use crate::error::{
    attach_diagnostic_report, escalation_model_error, initialization_diagnostic_error,
    launch_error, permission_error, runtime_input_error,
};
use crate::{
    Cageforge, ChildState, RuntimeState, SandboxProcess, open_journal, permission_scope,
    permission_set_from_parts, session::snapshot,
};
use cageforge::{
    Access, RunError,
    binding::{Grant, Request, Rules},
};
use pyo3::{prelude::*, types::PyBytes};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

pub(super) fn runtime_error(error: RunError) -> PyErr {
    if let Some(report) = error.approval_diagnostic() {
        if matches!(error, RunError::SessionClosed | RunError::CloseTimeout) {
            return attach_diagnostic_report(launch_error(report.render_human()), &report);
        }
        return attach_diagnostic_report(permission_error(report.render_human()), &report);
    }
    match error {
        RunError::Inputs(e) => runtime_input_error(e),
        RunError::Native(e) => initialization_diagnostic_error(e),
        RunError::Execution(e) => {
            let mut report = cageforge::native_diagnostic_report(&e);
            crate::error::windows_advice(&mut report);
            attach_diagnostic_report(launch_error(report.render_human()), &report)
        }
        e => launch_error(e),
    }
}

fn operation(value: &str) -> PyResult<Access> {
    match value {
        "read" => Ok(Access::Read),
        "read-write" => Ok(Access::ReadWrite),
        _ => Err(escalation_model_error(
            cageforge::PermissionError::InvalidCapability {
                value: "invalid requested access".into(),
            },
        )),
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<SessionBuilder>()?;
    module.add_class::<LaunchBuilder>()?;
    module.add_class::<SessionRequest>()?;
    module.add_class::<LaunchRequest>()?;
    module.add_class::<SessionGrant>()?;
    module.add_class::<LaunchGrant>()?;
    module.add_class::<Output>()
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
struct Output {
    inner: cageforge::Output,
}

#[gen_stub_pymethods]
#[pymethods]
impl Output {
    #[getter]
    fn exit_code(&self) -> Option<i32> {
        self.inner.status.code()
    }
    #[getter]
    fn stdout<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.stdout)
    }
    #[getter]
    fn stderr<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.stderr)
    }
    #[getter]
    fn stdout_truncated(&self) -> bool {
        self.inner.stdout_truncated
    }
    #[getter]
    fn stderr_truncated(&self) -> bool {
        self.inner.stderr_truncated
    }
}

#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct SessionBuilder {
    owner: Arc<RuntimeState>,

    rules: Rules,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct SessionRequest {
    pub(super) inner: Request,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct SessionGrant {
    pub(super) inner: Grant,
}

impl SessionBuilder {
    pub(super) fn new(owner: &Cageforge) -> PyResult<Self> {
        Ok(Self {
            owner: snapshot(owner)?,
            rules: Rules::default(),
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl SessionBuilder {
    fn path<'py>(
        mut slf: PyRefMut<'py, Self>,
        path: PathBuf,
        access: &str,
    ) -> PyResult<PyRefMut<'py, Self>> {
        slf.rules.paths.push((path, operation(access)?));
        Ok(slf)
    }

    fn paths<'py>(
        mut slf: PyRefMut<'py, Self>,
        paths: Vec<PathBuf>,
        access: &str,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let access = operation(access)?;
        slf.rules
            .paths
            .extend(paths.into_iter().map(|p| (p, access)));
        Ok(slf)
    }

    fn net(mut slf: PyRefMut<'_, Self>, domain: String) -> PyRefMut<'_, Self> {
        slf.rules.domains.push(domain);
        slf
    }

    #[pyo3(signature=(text=None))]
    fn reason(mut slf: PyRefMut<'_, Self>, text: Option<String>) -> PyRefMut<'_, Self> {
        slf.rules.reason = text;
        slf
    }

    fn build(&self, py: Python<'_>) -> PyResult<SessionRequest> {
        let inner = py
            .detach(|| self.owner.request(None, self.rules.clone()))
            .map_err(runtime_error)?;
        Ok(SessionRequest { inner })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl SessionRequest {
    /// Return base and proposed access as JSON. Review command arguments separately.
    fn review_json(&self) -> PyResult<String> {
        self.inner.review_json().map_err(runtime_error)
    }

    fn reason(&self) -> Option<&str> {
        self.inner.reason()
    }

    fn filesystem(&self) -> Vec<(String, String)> {
        self.inner
            .permissions()
            .filesystem()
            .iter()
            .map(|f| (f.operation().as_str().to_owned(), f.path().to_owned()))
            .collect()
    }

    fn network(&self) -> Vec<String> {
        self.inner
            .permissions()
            .network()
            .iter()
            .map(|n| n.endpoint().to_owned())
            .collect()
    }

    fn narrow(
        &self,
        py: Python<'_>,
        filesystem: Vec<(String, String)>,
        network: Vec<String>,
    ) -> PyResult<Self> {
        let subset =
            permission_set_from_parts(filesystem, network).map_err(escalation_model_error)?;
        let inner = py
            .detach(|| self.inner.narrow(subset))
            .map_err(runtime_error)?;
        Ok(Self { inner })
    }

    fn with_expiry(&self, py: Python<'_>, expires_at: u64) -> PyResult<Self> {
        let inner = py
            .detach(|| self.inner.with_expiry(expires_at))
            .map_err(runtime_error)?;
        Ok(Self { inner })
    }

    fn _approve(&self, py: Python<'_>, scope: &str) -> PyResult<SessionGrant> {
        let scope = permission_scope(scope).map_err(escalation_model_error)?;
        let inner = py
            .detach(|| self.inner.approve(scope))
            .map_err(runtime_error)?;
        Ok(SessionGrant { inner })
    }
}

#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct LaunchBuilder {
    owner: Arc<RuntimeState>,
    argv: Vec<String>,
    rules: Rules,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct LaunchRequest {
    pub(super) inner: Request,
}

#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct LaunchGrant {
    pub(super) inner: Grant,
}

impl LaunchBuilder {
    pub(super) fn new(owner: &Cageforge, argv: Option<Vec<String>>) -> PyResult<Self> {
        Ok(Self {
            owner: snapshot(owner)?,
            argv: argv.unwrap_or_default(),
            rules: Rules::default(),
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl LaunchBuilder {
    fn request(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn path<'py>(
        mut slf: PyRefMut<'py, Self>,
        path: PathBuf,
        access: &str,
    ) -> PyResult<PyRefMut<'py, Self>> {
        slf.rules.paths.push((path, operation(access)?));
        Ok(slf)
    }

    fn paths<'py>(
        mut slf: PyRefMut<'py, Self>,
        paths: Vec<PathBuf>,
        access: &str,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let access = operation(access)?;
        slf.rules
            .paths
            .extend(paths.into_iter().map(|p| (p, access)));
        Ok(slf)
    }

    fn net(mut slf: PyRefMut<'_, Self>, domain: String) -> PyRefMut<'_, Self> {
        slf.rules.domains.push(domain);
        slf
    }

    #[pyo3(signature=(text=None))]
    fn reason(mut slf: PyRefMut<'_, Self>, text: Option<String>) -> PyRefMut<'_, Self> {
        slf.rules.reason = text;
        slf
    }

    fn build(&self, py: Python<'_>) -> PyResult<LaunchRequest> {
        let inner = py
            .detach(|| {
                self.owner
                    .request(Some(self.argv.clone()), self.rules.clone())
            })
            .map_err(runtime_error)?;
        Ok(LaunchRequest { inner })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl LaunchRequest {
    /// Return base and proposed access as JSON. Review command arguments separately.
    fn review_json(&self) -> PyResult<String> {
        self.inner.review_json().map_err(runtime_error)
    }

    fn reason(&self) -> Option<&str> {
        self.inner.reason()
    }

    fn filesystem(&self) -> Vec<(String, String)> {
        self.inner
            .permissions()
            .filesystem()
            .iter()
            .map(|f| (f.operation().as_str().to_owned(), f.path().to_owned()))
            .collect()
    }

    fn network(&self) -> Vec<String> {
        self.inner
            .permissions()
            .network()
            .iter()
            .map(|n| n.endpoint().to_owned())
            .collect()
    }

    fn narrow(
        &self,
        py: Python<'_>,
        filesystem: Vec<(String, String)>,
        network: Vec<String>,
    ) -> PyResult<Self> {
        let subset =
            permission_set_from_parts(filesystem, network).map_err(escalation_model_error)?;
        let inner = py
            .detach(|| self.inner.narrow(subset))
            .map_err(runtime_error)?;
        Ok(Self { inner })
    }

    fn with_expiry(&self, py: Python<'_>, expires_at: u64) -> PyResult<Self> {
        let inner = py
            .detach(|| self.inner.with_expiry(expires_at))
            .map_err(runtime_error)?;
        Ok(Self { inner })
    }

    fn _approve(&self, py: Python<'_>, scope: &str) -> PyResult<LaunchGrant> {
        let scope = permission_scope(scope).map_err(escalation_model_error)?;
        let inner = py
            .detach(|| self.inner.approve(scope))
            .map_err(runtime_error)?;
        Ok(LaunchGrant { inner })
    }

    /// Return True if Cageforge verified the executable. The profile still limits the scope.
    fn can_remember(&self) -> PyResult<bool> {
        Ok(self.inner.command().map_err(runtime_error)?.can_remember())
    }

    fn argv(&self) -> PyResult<Vec<String>> {
        let command = self
            .inner
            .command()
            .map_err(runtime_error)?
            .command()
            .command();
        Ok(std::iter::once(command.program())
            .chain(command.args().iter().map(|a| a.as_os_str()))
            .map(|v| v.to_string_lossy().into_owned())
            .collect())
    }
    fn run(&self, py: Python<'_>, grant: &LaunchGrant) -> PyResult<Output> {
        py.detach(|| self.inner.run(&grant.inner))
            .map(|inner| Output { inner })
            .map_err(|e| self.failure(e))
    }
    #[pyo3(signature=(grant,*,diagnostic_log=None))]
    fn spawn(
        &self,
        py: Python<'_>,
        grant: &LaunchGrant,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        let child = py.detach(|| {
            self.inner
                .spawn(&grant.inner, open_journal(diagnostic_log.as_deref())?)
                .map_err(|e| self.failure(e))
        })?;
        Ok(SandboxProcess {
            state: Arc::new(ChildState::new(child)),
        })
    }
}

impl LaunchRequest {
    fn failure(&self, error: RunError) -> PyErr {
        match (error, self.inner.command()) {
            (RunError::Execution(e), Ok(req)) => {
                crate::error::launch_diagnostic_error(&self.inner.source, req.command(), &e)
            }
            (e, _) => runtime_error(e),
        }
    }
}

impl LaunchGrant {
    pub(super) fn new(inner: Grant) -> Self {
        Self { inner }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl LaunchGrant {
    /// Read the scope before launch. Values are launch, session and persistent.
    fn scope(&self, py: Python<'_>) -> PyResult<&'static str> {
        Ok(py
            .detach(|| self.inner.launch_scope())
            .map_err(runtime_error)?
            .as_str())
    }
}
