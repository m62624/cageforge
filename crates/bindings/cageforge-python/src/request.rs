// SPDX-License-Identifier: Apache-2.0

//! Independent command descriptions never retain a sandbox or a grant.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use cageforge::{EnvironmentOverride, EnvironmentSpec, TimeoutPolicy};
use cageforge_bindings_core::CommandOptions;
use pyo3::{
    Borrowed, FromPyObject, PyAny, PyErr, PyResult,
    exceptions::PyValueError,
    prelude::{pyclass, pymethods},
};
use pyo3_stub_gen::{
    PyStubType, TypeInfo,
    derive::{gen_stub_pyclass, gen_stub_pymethods},
};

use crate::{
    access::runtime_error,
    error::configuration_error,
    options::{EnvironmentBase, EnvironmentFilterAction, Integer, StdioMode, Timeout, TimeoutMode},
};

/// A reusable executable, arguments and options. Each setter returns a new request.
///
/// Defaults are the core environment, null stdin, piped output and the backend
/// timeout. Binding this command does not copy the profile's command options.
/// The sandbox still applies its policy and mandatory owner limits.
#[gen_stub_pyclass]
#[derive(Clone)]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
pub(super) struct CommandRequest {
    inner: cageforge::CommandRequest,
    // Remember explicit choices, including PIPE set to its default value.
    // status() must reject explicit pipes instead of silently replacing them.
    stdin: Option<cageforge::StdioMode>,
    stdout: Option<cageforge::StdioMode>,
    stderr: Option<cageforge::StdioMode>,
}

// A missing input selects a template. A sequence is an argv override.
// A complete request is independent of both that template and its defaults.
pub(super) struct CommandInput(pub(super) CommandOptions);

impl PyStubType for CommandInput {
    fn type_output() -> TypeInfo {
        CommandRequest::type_input() | Vec::<OsString>::type_input()
    }
}

impl FromPyObject<'_, '_> for CommandInput {
    type Error = PyErr;

    fn extract(input: Borrowed<'_, '_, PyAny>) -> PyResult<Self> {
        let mut options = CommandOptions::default();
        if let Ok(request) = input.cast::<CommandRequest>() {
            let command = request.get();
            options.command = Some(command.inner.clone());
            options.stdin = command.stdin;
            options.stdout = command.stdout;
            options.stderr = command.stderr;
        } else {
            let argv = input.extract::<Vec<OsString>>()?;
            if argv.is_empty() {
                return Err(runtime_error(cageforge::CommandError::EmptyProgram.into()));
            }
            options.native_argv = Some(argv);
        }
        Ok(Self(options))
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl CommandRequest {
    #[new]
    #[pyo3(signature = (argv, *, environment_base=None))]
    fn new(argv: Vec<OsString>, environment_base: Option<EnvironmentBase>) -> PyResult<Self> {
        let mut inner =
            cageforge::CommandRequest::from_argv(argv).map_err(|e| runtime_error(e.into()))?;
        if let Some(base) = environment_base {
            inner = inner.with_environment(match base.0 {
                cageforge::EnvironmentBase::All => EnvironmentSpec::inherit_all(),
                cageforge::EnvironmentBase::Core => EnvironmentSpec::inherit_core(),
                cageforge::EnvironmentBase::None => EnvironmentSpec::empty(),
            });
        }
        Ok(Self {
            inner,
            stdin: None,
            stdout: None,
            stderr: None,
        })
    }

    /// The executable followed by its arguments, including empty arguments.
    #[getter]
    fn argv(&self) -> Vec<OsString> {
        arguments(&self.inner)
    }

    #[getter]
    fn working_directory(&self) -> Option<PathBuf> {
        self.inner.working_directory().map(Path::to_path_buf)
    }

    #[getter]
    fn base(&self) -> EnvironmentBase {
        EnvironmentBase(self.inner.environment().base())
    }

    #[getter]
    fn filters(&self) -> Vec<(String, EnvironmentFilterAction)> {
        environment_filters(self.inner.environment())
    }

    /// Explicit values and removals. Values can contain secrets.
    #[getter]
    fn overrides(&self) -> Vec<(OsString, Option<OsString>)> {
        environment_overrides(self.inner.environment())
    }

    /// Standard input, output and error, in that order.
    #[getter]
    fn stdio(&self) -> (StdioMode, StdioMode, StdioMode) {
        let spec = self.inner.stdio();
        (
            StdioMode(self.stdin.unwrap_or(spec.stdin())),
            StdioMode(self.stdout.unwrap_or(spec.stdout())),
            StdioMode(self.stderr.unwrap_or(spec.stderr())),
        )
    }

    /// The timeout mode and optional duration in milliseconds.
    #[getter]
    fn timeout(&self) -> PyResult<(TimeoutMode, Option<u64>)> {
        timeout_value(self.inner.timeout_policy())
    }

    fn current_dir(&self, path: PathBuf) -> PyResult<Self> {
        let mut command = self.clone();
        command.inner = command
            .inner
            .with_working_directory(path)
            .map_err(|e| runtime_error(e.into()))?;
        Ok(command)
    }

    fn env(&self, name: OsString, value: OsString) -> PyResult<Self> {
        self.with_environment(self.inner.environment().clone().with_var(name, value))
    }

    fn env_remove(&self, name: OsString) -> PyResult<Self> {
        self.with_environment(self.inner.environment().clone().without_var(name))
    }

    fn env_filter(&self, pattern: String, action: EnvironmentFilterAction) -> PyResult<Self> {
        self.with_environment(
            self.inner
                .environment()
                .clone()
                .with_filter(pattern, action.0),
        )
    }

    fn stdin(&self, mode: StdioMode) -> Self {
        Self {
            stdin: Some(mode.0),
            ..self.clone()
        }
    }

    fn stdout(&self, mode: StdioMode) -> Self {
        Self {
            stdout: Some(mode.0),
            ..self.clone()
        }
    }

    fn stderr(&self, mode: StdioMode) -> Self {
        Self {
            stderr: Some(mode.0),
            ..self.clone()
        }
    }

    /// Set a positive process time limit, independent of approval and wait deadlines.
    fn timeout_ms(&self, value: Integer) -> PyResult<Self> {
        Ok(self.with_timeout(time_limit(value)?))
    }

    fn timeout_backend_default(&self) -> Self {
        self.with_timeout(TimeoutPolicy::BackendDefault)
    }

    fn timeout_disabled(&self) -> Self {
        self.with_timeout(TimeoutPolicy::Disabled)
    }
}

impl CommandRequest {
    fn with_environment(
        &self,
        result: Result<EnvironmentSpec, cageforge::CommandError>,
    ) -> PyResult<Self> {
        let environment = result.map_err(|e| runtime_error(e.into()))?;
        let mut command = self.clone();
        command.inner = command.inner.with_environment(environment);
        Ok(command)
    }

    fn with_timeout(&self, policy: TimeoutPolicy) -> Self {
        let mut command = self.clone();
        command.inner = command.inner.with_timeout_policy(policy);
        command
    }
}

pub(super) fn arguments(request: &cageforge::CommandRequest) -> Vec<OsString> {
    let command = request.command();
    std::iter::once(command.program().to_owned())
        .chain(command.args().iter().cloned())
        .collect()
}

pub(super) fn environment_overrides(spec: &EnvironmentSpec) -> Vec<(OsString, Option<OsString>)> {
    spec.overrides()
        .iter()
        .map(|(name, value)| {
            let value = match value {
                EnvironmentOverride::Set(value) => Some(value.clone()),
                EnvironmentOverride::Remove => None,
            };
            (name.clone(), value)
        })
        .collect()
}

pub(super) fn environment_filters(
    spec: &EnvironmentSpec,
) -> Vec<(String, EnvironmentFilterAction)> {
    spec.filters()
        .iter()
        .map(|(pattern, action)| {
            (
                pattern.as_str().to_owned(),
                EnvironmentFilterAction(*action),
            )
        })
        .collect()
}

pub(super) fn time_limit(value: Integer) -> PyResult<TimeoutPolicy> {
    if value.0 == 0 {
        return Err(PyValueError::new_err("timeout_ms must be positive"));
    }
    Ok(TimeoutPolicy::Limit(Duration::from_millis(value.0)))
}

pub(super) fn timeout_value(policy: TimeoutPolicy) -> PyResult<(TimeoutMode, Option<u64>)> {
    Ok(match policy {
        TimeoutPolicy::BackendDefault => (TimeoutMode(Timeout::BackendDefault), None),
        TimeoutPolicy::Disabled => (TimeoutMode(Timeout::Disabled), None),
        TimeoutPolicy::Limit(d) => (
            TimeoutMode(Timeout::Limit),
            Some(
                u64::try_from(d.as_millis())
                    .map_err(|_| configuration_error("command timeout exceeds integer range"))?,
            ),
        ),
    })
}
