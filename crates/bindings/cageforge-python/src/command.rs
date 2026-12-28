// SPDX-License-Identifier: Apache-2.0

//! Direct launches and permission reviews share one set of command options.
//! Each OneShot and all builders derived from it share a single admission bit.

use std::{
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use cageforge::{LaunchPlan, RunError, TimeoutPolicy, binding::CommandOptions};
use pyo3::{
    exceptions::PyValueError,
    prelude::{Bound, PyRefMut, PyResult, Python, pyclass, pymethods},
    types::PyBytes,
};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::{
    Cageforge, ChildState, LaunchWarning, ProcessResult, RuntimeState, SandboxProcess,
    access::{LaunchBuilder, runtime_error},
    error::{launch_diagnostic_error, launch_error},
    open_journal,
    options::{Integer, StdioMode},
    session::snapshot,
};

/// Options for one explicit argv or the profile command.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct Command {
    owner: Cageforge,
    options: CommandOptions,
    admission: Admission,
}

#[derive(Clone)]
pub(super) enum Admission {
    Session,
    Single(Arc<AtomicBool>),
    // A detached OneShot owns a separate runtime slot. Taking it consumes
    // all command aliases and releases the slot even on a failed launch.
    OneShot,
}

/// First MiB of each stream and the final native process result.
#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct Output {
    pub(super) inner: cageforge::Output,
}

impl Command {
    pub(super) fn new(
        owner: &Cageforge,
        argv: Option<Vec<String>>,
        admission: Admission,
    ) -> PyResult<Self> {
        snapshot(owner)?;
        Ok(Self {
            owner: Cageforge {
                state: owner.state.clone(),
            },
            options: CommandOptions {
                argv: argv.unwrap_or_default(),
                ..Default::default()
            },
            admission,
        })
    }

    pub(super) fn take(&self) -> PyResult<(Arc<RuntimeState>, CommandOptions)> {
        let owner = match &self.admission {
            Admission::OneShot => self
                .owner
                .state
                .lock()
                .map_err(|_| launch_error("runtime unavailable"))?
                .take()
                .ok_or_else(|| launch_error("one-shot already used"))?,
            Admission::Single(used) if used.swap(true, Ordering::AcqRel) => {
                return Err(launch_error("one-shot already used"));
            }
            _ => snapshot(&self.owner)?,
        };
        Ok((owner, self.options.clone()))
    }

    fn execute<T: Send>(
        &self,
        py: Python<'_>,
        diagnostic_log: Option<PathBuf>,
        run: impl FnOnce(
            &RuntimeState,
            LaunchPlan,
            Option<cageforge::TraceJournal>,
        ) -> Result<T, RunError>
        + Send,
    ) -> PyResult<T> {
        let (runtime, options) = self.take()?;
        let plan = py.detach(|| runtime.plan(options)).map_err(runtime_error)?;
        let command = plan.command().clone();
        let journal = open_journal(py, diagnostic_log.as_deref())?;
        py.detach(|| run(&runtime, plan, journal))
            .map_err(|error| match error {
                RunError::Execution(e) => launch_diagnostic_error(&runtime.source, &command, &e),
                other => runtime_error(other),
            })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Command {
    /// Set the working directory without adding a filesystem grant.
    fn current_dir(mut slf: PyRefMut<'_, Self>, path: PathBuf) -> PyRefMut<'_, Self> {
        slf.options.cwd = Some(path);
        slf
    }

    /// Set a command variable. An empty string keeps the variable present.
    fn env(mut slf: PyRefMut<'_, Self>, name: String, value: String) -> PyRefMut<'_, Self> {
        slf.options.env.push((name, Some(value)));
        slf
    }

    /// Remove one variable for this invocation.
    fn env_remove(mut slf: PyRefMut<'_, Self>, name: String) -> PyRefMut<'_, Self> {
        slf.options.env.push((name, None));
        slf
    }

    fn stdin(mut slf: PyRefMut<'_, Self>, mode: StdioMode) -> PyRefMut<'_, Self> {
        slf.options.stdin = Some(mode.0);
        slf
    }

    fn stdout(mut slf: PyRefMut<'_, Self>, mode: StdioMode) -> PyRefMut<'_, Self> {
        slf.options.stdout = Some(mode.0);
        slf
    }

    fn stderr(mut slf: PyRefMut<'_, Self>, mode: StdioMode) -> PyRefMut<'_, Self> {
        slf.options.stderr = Some(mode.0);
        slf
    }

    /// Set a positive process lifetime in milliseconds. Use wait_timeout for a bounded wait.
    fn timeout_ms(mut slf: PyRefMut<'_, Self>, value: Integer) -> PyResult<PyRefMut<'_, Self>> {
        if value.0 == 0 {
            return Err(PyValueError::new_err("timeout_ms must be positive"));
        }
        slf.options.timeout = Some(TimeoutPolicy::Limit(Duration::from_millis(value.0)));
        Ok(slf)
    }

    /// Use the backend's timeout instead of the profile timeout.
    fn timeout_backend_default(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.options.timeout = Some(TimeoutPolicy::BackendDefault);
        slf
    }

    /// Ask to remove the process time limit for this invocation.
    fn timeout_disabled(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.options.timeout = Some(TimeoutPolicy::Disabled);
        slf
    }

    /// Prepare a review of a snapshot of this command.
    fn request(&self) -> PyResult<LaunchBuilder> {
        snapshot(&self.owner)?;
        Ok(LaunchBuilder::new(Self {
            owner: Cageforge {
                state: self.owner.state.clone(),
            },
            options: self.options.clone(),
            admission: self.admission.clone(),
        }))
    }

    /// Validate a command without starting it or granting permission.
    fn check(&self, py: Python<'_>) -> PyResult<()> {
        let owner = snapshot(&self.owner)?;
        if let Admission::Single(used) = &self.admission
            && used.load(Ordering::Acquire)
        {
            return Err(launch_error("one-shot already used"));
        }
        py.detach(|| owner.check(&owner.plan(self.options.clone())?))
            .map_err(runtime_error)
    }

    /// Start a process with the selected streams and optional trace journal.
    #[pyo3(signature = (*, diagnostic_log=None))]
    pub(super) fn spawn(
        &self,
        py: Python<'_>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        self.execute(py, diagnostic_log, RuntimeState::launch)
            .map(SandboxProcess::new)
    }

    /// Wait without capturing output. A nonzero exit code is a workload result.
    #[pyo3(signature = (*, diagnostic_log=None))]
    fn status(&self, py: Python<'_>, diagnostic_log: Option<PathBuf>) -> PyResult<ProcessResult> {
        self.execute(py, diagnostic_log, RuntimeState::status)
            .map(|(status, warnings)| ProcessResult::completed(Some(status), &warnings))
    }

    /// Close stdin and drain stdout and stderr concurrently. Each retains at most 1 MiB.
    #[pyo3(signature = (*, diagnostic_log=None))]
    fn output(&self, py: Python<'_>, diagnostic_log: Option<PathBuf>) -> PyResult<Output> {
        self.execute(py, diagnostic_log, RuntimeState::output)
            .map(|inner| Output { inner })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Output {
    #[getter]
    fn exit_code(&self) -> Option<i32> {
        self.inner.status.code()
    }

    #[getter]
    fn signal(&self) -> Option<i32> {
        signal(self.inner.status)
    }

    #[getter]
    fn warnings(&self) -> Vec<LaunchWarning> {
        launch_warnings(&self.inner.warnings)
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

impl SandboxProcess {
    pub(super) fn new(child: cageforge::Child) -> Self {
        Self {
            state: Arc::new(ChildState::new(child)),
        }
    }
}

impl ProcessResult {
    pub(super) fn completed(
        status: Option<ExitStatus>,
        warnings: &[cageforge::LaunchWarning],
    ) -> Self {
        Self {
            exit_code: status.and_then(|status| status.code()),
            signal: status.and_then(signal),
            terminated: status.is_none(),
            warnings: launch_warnings(warnings),
        }
    }
}

pub(super) fn launch_warnings(warnings: &[cageforge::LaunchWarning]) -> Vec<LaunchWarning> {
    warnings
        .iter()
        .map(|w| LaunchWarning {
            code: w.code.to_owned(),
            message: w.message.to_owned(),
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn signal(_: ExitStatus) -> Option<i32> {
    None
}
