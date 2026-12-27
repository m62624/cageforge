// SPDX-License-Identifier: Apache-2.0

//! Explicit ownership for repeated and single Python launches.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyo3::prelude::{Py, PyAny, PyRef, PyResult, Python, pyclass, pymethods};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use super::{Cageforge, RuntimeState, SandboxProcess};
use crate::{
    access::{SessionBuilder, SessionGrant, runtime_error},
    command::Command,
    error::launch_error,
    options::Integer,
};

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
        let base = snapshot(owner)?;
        let state = py.detach(|| base.start()).map_err(runtime_error)?;
        Ok(Self {
            runtime: independent(Arc::new(state)),
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Session {
    /// Describe the effective session policy without launching a process.
    fn explain(&self, py: Python<'_>) -> PyResult<String> {
        self.runtime.explain(py)
    }

    /// Review a policy change for future commands in this session.
    fn request(&self) -> PyResult<SessionBuilder> {
        SessionBuilder::new(&self.runtime)
    }

    /// Configure a command. An omitted argv selects the profile command.
    #[pyo3(signature=(argv=None))]
    fn command(&self, argv: Option<Vec<String>>) -> PyResult<Command> {
        Command::new(&self.runtime, argv, false)
    }

    /// Apply one approved change to future commands in this session.
    /// A running service and its children keep their original rights. If it
    /// reported access denied, start it again from this session to use the
    /// new access. Cageforge does not restart it or retry failed operations.
    fn apply(&self, py: Python<'_>, grant: &SessionGrant) -> PyResult<()> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.apply(&grant.inner))
            .map_err(runtime_error)
    }

    /// Report idle only when the session owns no live tree or pending cleanup.
    fn is_idle(&self, py: Python<'_>) -> PyResult<bool> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.session()?.is_idle())
            .map_err(runtime_error)
    }

    /// Wait up to timeout_ms milliseconds without stopping admission. Return False on timeout.
    fn wait_idle(&self, py: Python<'_>, timeout_ms: Integer) -> PyResult<bool> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| {
            state
                .session()?
                .wait_idle(Duration::from_millis(timeout_ms.0))
        })
        .map_err(runtime_error)
    }

    /// Stop accepting launches and wait for admitted commands. Retry on timeout.
    fn close(&self, py: Python<'_>, timeout_ms: Integer) -> PyResult<()> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.session()?.close(Duration::from_millis(timeout_ms.0)))
            .map_err(runtime_error)
    }

    /// Launch one command in this session.
    #[pyo3(signature = (argv=None, *, diagnostic_log=None))]
    fn launch(
        &self,
        py: Python<'_>,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.command(argv)?.spawn(py, diagnostic_log)
    }

    /// Stop all commands in this session. Retry after a cleanup failure.
    /// Repeated shutdown is safe. Other sessions remain available.
    fn shutdown(&self, py: Python<'_>) -> PyResult<()> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.session()?.shutdown())
            .map_err(runtime_error)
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
        self.command(argv)?.spawn(py, diagnostic_log)
    }

    /// Select the only command for this independent run.
    #[pyo3(signature=(argv=None))]
    fn command(&self, argv: Option<Vec<String>>) -> PyResult<Command> {
        Command::new(&self.consume()?, argv, true)
    }
}

pub(super) fn snapshot(owner: &Cageforge) -> PyResult<Arc<RuntimeState>> {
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
