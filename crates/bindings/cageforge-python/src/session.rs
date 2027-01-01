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
    command::{Admission, Command},
    error::launch_error,
    options::Integer,
    request::CommandInput,
};

/// Run multiple commands under one policy. Leaving a `with` block calls `shutdown()`.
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
    /// Effective IP route for new commands, including changes from apply().
    #[getter]
    fn network_route(&self, py: Python<'_>) -> PyResult<crate::options::NetworkRoute> {
        self.runtime.network_route(py)
    }

    /// Current shared proxy limits, including any stricter owner limits.
    #[getter]
    fn network_limits(&self, py: Python<'_>) -> PyResult<crate::review::NetworkLimits> {
        self.runtime.network_limits(py)
    }

    /// Read the session's proxy payload and open connections at one instant.
    #[getter]
    fn network_usage(&self, py: Python<'_>) -> PyResult<crate::review::NetworkUsage> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.network_usage())
            .map(crate::review::NetworkUsage::from)
            .map_err(runtime_error)
    }

    /// Read the current gateway settings without starting a command.
    #[getter]
    fn gateway(&self, py: Python<'_>) -> PyResult<crate::review::GatewayConfig> {
        self.runtime.gateway(py)
    }

    /// The owner's private display mode. Each new command gets its own display.
    #[getter]
    fn linux_gui(&self, py: Python<'_>) -> PyResult<crate::options::LinuxGuiMode> {
        self.runtime.linux_gui(py)
    }

    /// Describe the effective session policy without launching a process.
    fn explain(&self, py: Python<'_>) -> PyResult<String> {
        self.runtime.explain(py)
    }

    /// Review a policy change for future commands in this session.
    ///
    /// With on-demand approval, you can request an unlisted destination
    /// even when the session starts offline. The owner's limits still apply.
    fn request(&self) -> PyResult<SessionBuilder> {
        SessionBuilder::new(&self.runtime)
    }

    /// Bind a CommandRequest or override the template's argv. Omit argv to use the template.
    #[pyo3(signature=(argv=None))]
    fn command(&self, argv: Option<CommandInput>) -> PyResult<Command> {
        Command::new(&self.runtime, argv, Admission::Session)
    }

    /// Apply one approved change to future commands in this session.
    ///
    /// Approval alone leaves the session unchanged. To reopen a port you
    /// closed with `apply()`, request `DomainAccess.ALLOW` for the same
    /// host and port, get a fresh approval and apply the new grant.
    /// An initial deny or owner limit blocks the request at `build()`.
    ///
    /// A new proxy budget preserves usage. Lowering it limits the next
    /// payload chunk and new connections. Running commands cannot use a
    /// raise beyond their original maximum.
    ///
    /// This call keeps the session open. It does not wait for commands to exit.
    /// A script waiting for a signal and any children it starts later keep
    /// the original rights. To use new rights, stop the service when safe and
    /// start it again with `command(argv)`. Cageforge does not retry failed work.
    ///
    /// Use `wait_idle(timeout_ms)` to wait and keep accepting commands.
    /// To end the session, use `close(timeout_ms)` to wait for completion or
    /// `shutdown()` to stop the remaining process trees.
    fn apply(&self, py: Python<'_>, grant: &SessionGrant) -> PyResult<()> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.apply(&grant.inner))
            .map_err(runtime_error)
    }

    /// Check whether all commands and cleanup have finished. Keep the session open.
    fn is_idle(&self, py: Python<'_>) -> PyResult<bool> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| state.session()?.is_idle())
            .map_err(runtime_error)
    }

    /// Wait up to `timeout_ms` milliseconds. Return False on timeout.
    /// The session continues to accept commands.
    fn wait_idle(&self, py: Python<'_>, timeout_ms: Integer) -> PyResult<bool> {
        let state = snapshot(&self.runtime)?;
        py.detach(|| {
            state
                .session()?
                .wait_idle(Duration::from_millis(timeout_ms.0))
        })
        .map_err(runtime_error)
    }

    /// Reject new commands and wait for the others to finish.
    /// On timeout, running commands continue. Retry `close(timeout_ms)` or
    /// call `shutdown()` to stop them. The session still rejects new commands.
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
        argv: Option<CommandInput>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.command(argv)?.spawn(py, diagnostic_log)
    }

    /// Stop the remaining process trees. Leaving the session's `with` block calls this method.
    /// Retry after a cleanup failure.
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
        argv: Option<CommandInput>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.command(argv)?.spawn(py, diagnostic_log)
    }

    /// Bind a CommandRequest or override the template's argv. Omit argv to use the template.
    #[pyo3(signature=(argv=None))]
    fn command(&self, argv: Option<CommandInput>) -> PyResult<Command> {
        Command::new(&self.consume()?, argv, Admission::OneShot)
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
