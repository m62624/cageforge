// SPDX-License-Identifier: Apache-2.0

//! Explicit ownership for repeated and single Python launches.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pyo3::prelude::{Py, PyAny, PyErr, PyRef, PyResult, Python, pyclass, pymethods};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use super::{
    Cageforge, PermissionEscalationRequest, PermissionGrant, RuntimeState, SandboxProcess,
};
use crate::error::{attach_diagnostic_report, launch_error};

#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct Session {
    runtime: Cageforge,
}

#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct OneShot {
    runtime: Mutex<Option<Cageforge>>,
}

impl Session {
    pub(super) fn start(owner: &Cageforge, py: Python<'_>) -> PyResult<Self> {
        let mut state = (*snapshot(owner)?).clone();
        let scope = py
            .detach(|| cageforge::BackendSession::start(state.backend.clone()))
            .map_err(session_error)?;
        state.session = Some(Arc::new(scope));
        Ok(Self {
            runtime: independent(Arc::new(state)),
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Session {
    /// Launch one command in this session.
    #[pyo3(signature = (argv=None, *, diagnostic_log=None))]
    fn launch(
        &self,
        py: Python<'_>,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.runtime.launch(py, argv, diagnostic_log)
    }

    /// Stop all commands in this session. Other sessions remain available.
    fn shutdown(&self, py: Python<'_>) -> PyResult<()> {
        let state = self
            .runtime
            .state
            .lock()
            .map_err(|_| launch_error("session unavailable"))?
            .clone();
        if let Some(state) = state {
            py.detach(move || {
                if let Some(session) = &state.session {
                    session.shutdown().map_err(session_error)?;
                }
                Ok::<_, PyErr>(())
            })?;
            self.runtime.close()?;
        }
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        self.shutdown(py)?;
        Ok(false)
    }
}

impl OneShot {
    pub(super) fn new(owner: &Cageforge) -> PyResult<Self> {
        Ok(Self {
            runtime: Mutex::new(Some(independent(snapshot(owner)?))),
        })
    }

    fn consume(&self) -> PyResult<Cageforge> {
        self.runtime
            .lock()
            .map_err(|_| launch_error("one-shot unavailable"))?
            .take()
            .ok_or_else(|| launch_error("one-shot already used"))
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl OneShot {
    /// Start one process tree and consume this launch.
    #[pyo3(signature = (argv=None, *, diagnostic_log=None))]
    fn launch(
        &self,
        py: Python<'_>,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.consume()?.launch(py, argv, diagnostic_log)
    }

    /// Use the approved additional permissions for this command only.
    #[pyo3(signature = (escalation, grant, argv=None, *, diagnostic_log=None))]
    fn launch_escalated(
        &self,
        py: Python<'_>,
        escalation: &PermissionEscalationRequest,
        grant: &PermissionGrant,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.consume()?
            .launch_escalated(py, escalation, grant, argv, diagnostic_log)
    }
}

fn snapshot(owner: &Cageforge) -> PyResult<Arc<RuntimeState>> {
    owner
        .state
        .lock()
        .map_err(|_| launch_error("runtime unavailable"))?
        .clone()
        .ok_or_else(|| launch_error("runtime is closed"))
}

fn independent(state: Arc<RuntimeState>) -> Cageforge {
    Cageforge {
        state: Arc::new(Mutex::new(Some(state))),
    }
}

fn session_error(error: cageforge::SandboxExecutionError) -> PyErr {
    let mut report = cageforge::native_diagnostic_report(&error);
    super::error::windows_advice(&mut report);
    attach_diagnostic_report(launch_error(report.render_human()), &report)
}
