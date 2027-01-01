// SPDX-License-Identifier: Apache-2.0

//! PyO3 implementation of the Cageforge Python binding.
//!
//! This crate owns Python handle translation only. Configuration parsing,
//! policy composition, native backend selection, and process enforcement stay
//! in the public Cageforge crates. Blocking operations run in
//! [`Python::detach`] so callers do not hold the GIL while native code waits
//! or performs stream I/O.

#![deny(missing_docs)]
#![deny(unsafe_code)]

mod access;
mod command;
mod error;
mod grants;
mod helpers;
mod options;
mod policy;
mod process;
mod request;
mod review;
mod session;
mod setup;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use cageforge::ProcessAccessError;
use cageforge_bindings_core::{Runtime as RuntimeState, profile_base, resolve_profile};
use command::Command;
use helpers::{HelperManager, NativeHelpers};
use policy::{PolicyCeiling, SandboxBuilder};
use pyo3::PyTypeInfo;
use pyo3::exceptions::PyException;
use pyo3::prelude::{
    Bound, Py, PyAny, PyAnyMethods, PyErr, PyModuleMethods, PyRef, PyResult, Python, pyclass,
    pyfunction, pymethods, pymodule, wrap_pyfunction,
};
use pyo3::types::PyModule;
use pyo3_stub_gen::create_exception;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pyfunction, gen_stub_pymethods};

use error::{
    attach_diagnostic_report, configuration_diagnostic_error, configuration_error,
    initialization_diagnostic_error, initialization_error, permission_error,
    preflight_permission_error, process_error, runtime_input_error,
};
use request::{CommandInput, CommandRequest};
use session::{OneShot, Session};
use setup::{
    WindowsMaintenanceSettings, WindowsMaintenanceStatus, WindowsProject, WindowsPruneReport,
    WindowsSetupStats, WindowsSetupStatus, WindowsUninstallReport,
};

create_exception!(
    cageforge._cageforge,
    CageforgeError,
    PyException,
    "Base class for errors raised by Cageforge."
);

create_exception!(
    cageforge._cageforge,
    CageforgeConfigurationError,
    CageforgeError,
    "The TOML configuration or runtime context is invalid."
);

create_exception!(
    cageforge._cageforge,
    CageforgeInitializationError,
    CageforgeError,
    "The native Cageforge backend could not be initialized."
);

create_exception!(
    cageforge._cageforge,
    CageforgeLaunchError,
    CageforgeError,
    "The native sandbox process could not be launched."
);

create_exception!(
    cageforge._cageforge,
    CageforgePermissionError,
    CageforgeError,
    "The trusted preflight grant was missing, invalid, expired, or insufficient."
);

create_exception!(
    cageforge._cageforge,
    CageforgeOwnerDirectoryError,
    CageforgePermissionError,
    "The native directory could not be verified under the requested owner policy."
);

create_exception!(
    cageforge._cageforge,
    CageforgeEscalationError,
    CageforgePermissionError,
    "The dynamic permission escalation could not be created or authorized."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStoreError,
    CageforgePermissionError,
    "The host-owned permission store could not complete the requested operation."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStorePathError,
    CageforgeStoreError,
    "The persistent permission store path is invalid."
);

create_exception!(
    cageforge._cageforge,
    CageforgeGrantNotFoundError,
    CageforgeStoreError,
    "The requested persistent permission grant was not found."
);

create_exception!(
    cageforge._cageforge,
    CageforgeListingSnapshotExpiredError,
    CageforgeStoreError,
    "The permission listing changed before the next page was requested."
);

create_exception!(
    cageforge._cageforge,
    CageforgeInvalidGrantIdError,
    CageforgeStoreError,
    "The persistent permission grant ID is invalid."
);

create_exception!(
    cageforge._cageforge,
    CageforgeInvalidCursorError,
    CageforgeStoreError,
    "The persistent permission listing cursor is invalid."
);

create_exception!(
    cageforge._cageforge,
    CageforgeInvalidPageSizeError,
    CageforgeStoreError,
    "The persistent permission page size is invalid."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStoreLockedError,
    CageforgeStoreError,
    "The persistent permission store lock could not be acquired."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStoreReadError,
    CageforgeStoreError,
    "The persistent permission store could not be read."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStoreWriteError,
    CageforgeStoreError,
    "The persistent permission store could not be written."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStoreFormatError,
    CageforgeStoreError,
    "The persistent permission store has an invalid format."
);

create_exception!(
    cageforge._cageforge,
    CageforgeProcessError,
    CageforgeError,
    "A sandbox process lifecycle operation failed."
);

create_exception!(
    cageforge._cageforge,
    CageforgeStreamError,
    CageforgeError,
    "A sandbox standard stream operation failed."
);

create_exception!(
    cageforge._cageforge,
    CageforgeWindowsSetupError,
    CageforgeError,
    "Windows setup provisioning or verification failed."
);

create_exception!(
    cageforge._cageforge,
    UnsupportedPlatformError,
    CageforgeError,
    "The requested Cageforge operation is unavailable on this platform."
);

struct OperationGuard {
    state: Arc<ChildState>,
}

/// One bounded page of persistent-grant metadata.
#[gen_stub_pyclass]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub struct GrantPage {
    /// Page entries.
    #[pyo3(get)]
    pub entries: Vec<GrantSummary>,
    /// Cursor for the next page, if any.
    #[pyo3(get)]
    pub next_cursor: Option<GrantPageCursor>,
}

/// A launched sandbox process and its detached standard streams.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct SandboxProcess {
    state: Arc<ChildState>,
}

struct ChildState {
    child: cageforge::SharedChild,
    lifecycle: Mutex<LifecycleState>,
    no_active_operations: Condvar,
}

/// A reusable resolved Cageforge runtime.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct Cageforge {
    state: Arc<Mutex<Option<Arc<RuntimeState>>>>,
}

/// Safe metadata for one persistent permission grant.
#[gen_stub_pyclass]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub struct GrantSummary {
    /// Stable grant ID.
    #[pyo3(get)]
    pub id: GrantId,
    /// Tool identifier.
    #[pyo3(get)]
    pub tool_id: String,
    /// Tool version.
    #[pyo3(get)]
    pub tool_version: String,
    /// Target platform.
    #[pyo3(get)]
    pub platform: String,
    /// Target architecture.
    #[pyo3(get)]
    pub architecture: String,
    /// Grant scope.
    #[pyo3(get)]
    scope: options::PermissionScope,
    /// Issuance timestamp.
    #[pyo3(get)]
    pub issued_at: u64,
    /// Optional expiration timestamp.
    #[pyo3(get)]
    pub expires_at: Option<u64>,
}

struct LifecycleState {
    phase: ProcessPhase,
    active_operations: usize,
}

#[derive(PartialEq)]
enum ProcessPhase {
    Open,
    Closing,
    RetryClose,
    Closed,
}

/// Stable identity of one exact permission request.
#[gen_stub_pyclass]
#[pyclass(frozen, eq, hash, from_py_object, module = "cageforge._cageforge")]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GrantId {
    inner: cageforge::GrantId,
}

/// Opaque cursor for one permission-store snapshot.
#[gen_stub_pyclass]
#[pyclass(frozen, from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub struct GrantPageCursor {
    inner: cageforge::GrantPageCursor,
}

// Keep native errors typed until the detached operation has released its
// locks. Construct Python exceptions and attach reports only afterwards.
enum ProcessCallError {
    Process(ProcessAccessError),
    Stream(ProcessAccessError),
    Native(cageforge::SandboxExecutionError),
    CloseWithRelated {
        primary: Box<Self>,
        secondary: ProcessAccessError,
    },
}

/// Runtime paths deliberately supplied by the host application.
#[derive(Clone)]
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, skip_from_py_object, module = "cageforge._cageforge")]
pub struct RuntimeContext {
    /// Absolute process current directory.
    pub current_directory: PathBuf,
    /// Optional absolute replacement for the platform minimal path.
    pub minimal_path: Option<PathBuf>,
}

/// An advisory from preparation of this launch.
#[gen_stub_pyclass]
#[derive(Clone)]
#[pyclass(frozen, get_all, skip_from_py_object, module = "cageforge._cageforge")]
pub struct LaunchWarning {
    /// Stable machine-readable identifier.
    pub code: String,
    /// Short user-facing explanation.
    pub message: String,
}

/// The result of a completed sandbox process.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub struct ProcessResult {
    /// The exit code, or `None` when the OS reports signal-style termination.
    pub exit_code: Option<i32>,
    /// Signal number if reported by the operating system.
    pub signal: Option<i32>,
    /// A successful kill confirmed termination without a native status.
    pub terminated: bool,
    /// Preparation warnings for this invocation.
    pub warnings: Vec<LaunchWarning>,
}

/// A structured, non-authoritative permission request for one launch plan.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct PermissionRequest {
    inner: Option<cageforge::PermissionRequest>,
}

/// One typed local-IPC endpoint requested by a preflight plan.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub struct LocalIpcEndpoint {
    /// Unix socket endpoint kind (`unix_socket`).
    pub kind: String,
    /// Validated native endpoint value without the transport prefix.
    pub value: String,
}

/// Result of removing one persistent grant.
#[gen_stub_pyclass]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub struct RevokeResult {
    value: String,
}

/// An opaque trusted-host approval for a permission request.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct PermissionGrant {
    inner: Option<cageforge::PermissionGrant>,
}

/// Host-owned persistent permission grant store.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct PermissionStore {
    // Hold this lock only to acquire or release a live operation reference.
    // The store's own file lock is acquired after this mutex is released.
    inner: Mutex<Option<Arc<cageforge::HostPermissionStore>>>,
    path: PathBuf,
}

/// Explicit Windows setup operations, matching the JVM binding.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct WindowsSetup;

/// Access required on the directory being inspected.
#[pyo3_stub_gen::derive::gen_stub_pyclass_enum]
#[pyclass(eq, frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone, Copy, PartialEq)]
pub enum OwnerDirectoryPolicy {
    /// Other accounts may read and traverse the directory.
    #[pyo3(name = "EXCLUSIVE_WRITE")]
    ExclusiveWrite,
    /// Only trusted principals may access the directory.
    #[pyo3(name = "EXCLUSIVE_ACCESS")]
    ExclusiveAccess,
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        let Ok(mut lifecycle) = self.state.lifecycle.lock() else {
            return;
        };
        lifecycle.active_operations = lifecycle.active_operations.saturating_sub(1);
        if lifecycle.active_operations == 0 {
            self.state.no_active_operations.notify_all();
        }
    }
}

impl ChildState {
    fn new(
        child: Box<dyn cageforge::SandboxChild<Error = cageforge::SandboxExecutionError> + Send>,
    ) -> Self {
        Self {
            child: cageforge::SharedChild::new(child),
            lifecycle: Mutex::new(LifecycleState {
                phase: ProcessPhase::Open,
                active_operations: 0,
            }),
            no_active_operations: Condvar::new(),
        }
    }
}

impl Cageforge {
    fn from_config(
        py: Python<'_>,
        config: cageforge::Config,
        name: Option<&str>,
        context: Option<&RuntimeContext>,
        ceiling: Option<&PolicyCeiling>,
        helpers: Option<&NativeHelpers>,
    ) -> PyResult<Self> {
        let (profile, context) = bind_profile(py, &config, name, context)?;
        // An override is a caller-controlled directory, even if it points
        // to the wheel. An explicit selection always takes precedence.
        let selected;
        let (directory, helpers) = if let Some(set) = helpers {
            (set.inner.directory().to_owned(), Some(set))
        } else if let Some(directory) = native_override()? {
            selected = Self::helpers().directory(directory.clone()).resolve(py)?;
            (directory, Some(&selected))
        } else {
            (wheel_directory(py)?, None)
        };
        let state = py
            .detach(|| {
                RuntimeState::new_with_helpers(
                    &profile,
                    &context.current_directory,
                    context.minimal_path.as_deref(),
                    &directory,
                    ceiling.map(|limit| &limit.inner),
                    helpers.map(|set| &set.inner),
                )
            })
            .map_err(|error| match error {
                cageforge::RunError::Helpers(error) if helpers.is_none() => {
                    helpers::packaged_helper_error(error)
                }
                error => access::runtime_error(error),
            })?;
        Ok(Self {
            state: Arc::new(Mutex::new(Some(Arc::new(state)))),
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Cageforge {
    /// Manage a separate native helper cache. The wheel supplies its own resources.
    #[staticmethod]
    fn helpers() -> HelperManager {
        HelperManager {
            inner: cageforge::Cageforge::helpers(),
        }
    }

    /// Verify the wheel helpers or the managed directory selected by CAGEFORGE_NATIVE_DIR.
    #[staticmethod]
    fn packaged_helpers(py: Python<'_>) -> PyResult<NativeHelpers> {
        resolve_default_helpers(py, helpers::initialization_error)
    }

    /// Build a simple sandbox. Capture the host path base once.
    #[staticmethod]
    #[pyo3(signature = (context=None))]
    fn builder(context: Option<&RuntimeContext>) -> PyResult<SandboxBuilder> {
        SandboxBuilder::new(context)
    }

    /// Effective IP route after applying all owner limits. This does not connect.
    #[getter]
    fn network_route(&self, py: Python<'_>) -> PyResult<options::NetworkRoute> {
        let runtime = session::snapshot(self)?;
        py.detach(|| runtime.network_route())
            .map(options::NetworkRoute)
            .map_err(access::runtime_error)
    }

    /// Aggregate proxy limits for each new session or standalone command.
    #[getter]
    fn network_limits(&self, py: Python<'_>) -> PyResult<review::NetworkLimits> {
        let runtime = session::snapshot(self)?;
        py.detach(|| runtime.network_limits())
            .map(review::NetworkLimits::from)
            .map_err(access::runtime_error)
    }

    /// The private display mode for future Linux commands. Disabled on other systems.
    #[getter]
    fn linux_gui(&self, py: Python<'_>) -> PyResult<options::LinuxGuiMode> {
        let runtime = session::snapshot(self)?;
        py.detach(|| runtime.linux_gui())
            .map(options::LinuxGuiMode)
            .map_err(access::runtime_error)
    }

    /// The resolved gateway limits, including inherited values.
    #[getter]
    fn gateway(&self, py: Python<'_>) -> PyResult<review::GatewayConfig> {
        let runtime = session::snapshot(self)?;
        py.detach(|| runtime.gateway())
            .map(review::GatewayConfig::from)
            .map_err(access::runtime_error)
    }

    /// Describe the base policy and owner restrictions without running a command.
    fn explain(&self, py: Python<'_>) -> PyResult<String> {
        let runtime = session::snapshot(self)?;
        py.detach(|| runtime.explain())
            .map_err(access::runtime_error)
    }

    /// Start an independent session with the selected policy.
    fn start(&self, py: Python<'_>) -> PyResult<Session> {
        Session::start(self, py)
    }

    /// Prepare one command with independent ownership.
    fn one_shot(&self) -> PyResult<OneShot> {
        OneShot::new(self)
    }

    /// Returns validated profile names in deterministic lexical order.
    #[staticmethod]
    fn profile_names(py: Python<'_>, toml: String) -> PyResult<Vec<String>> {
        if toml.is_empty() {
            return Err(configuration_error("TOML must not be empty"));
        }
        py.detach(|| {
            config_from_toml(&toml)
                .map(|config| config.profile_names().map(str::to_owned).collect())
        })
        .map_err(configuration_diagnostic_error)
    }

    /// Inspect a profile without supplying authority for an executable launch.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (toml, profile_name=None, context=None, tool_id="cageforge-python", tool_version=env!("CARGO_PKG_VERSION"), manifest_digest=None, config_digest=None, *, ceiling=None))]
    fn permission_request(
        py: Python<'_>,
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        tool_id: &str,
        tool_version: &str,
        manifest_digest: Option<String>,
        config_digest: Option<String>,
        ceiling: Option<&PolicyCeiling>,
    ) -> PyResult<PermissionRequest> {
        let config = py
            .detach(|| config_from_toml(&toml))
            .map_err(configuration_diagnostic_error)?;
        let (profile, context) = bind_profile(py, &config, profile_name.as_deref(), context)?;
        let identity = cageforge::PreflightIdentity::new(
            tool_id.to_owned(),
            tool_version.to_owned(),
            manifest_digest.unwrap_or_else(|| cageforge::sha256_digest(b"cageforge-python")),
            config_digest.unwrap_or_else(|| py.detach(|| cageforge::Config::source_digest(&toml))),
            cageforge::PlatformId::current().map_err(configuration_error)?,
            std::env::consts::ARCH,
        );
        let inputs = checked_inputs(py, &profile, &context, ceiling)?;
        let plan = py
            .detach(|| inputs.preflight(identity))
            .map_err(preflight_permission_error)?;
        Ok(PermissionRequest {
            inner: Some(plan.request().clone()),
        })
    }

    /// Check profile selection, composition and independent owner limits without launch.
    #[staticmethod]
    #[pyo3(signature = (toml, profile_name=None, context=None, ceiling=None))]
    fn check_toml(
        py: Python<'_>,
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        ceiling: Option<&PolicyCeiling>,
    ) -> PyResult<()> {
        let config = py
            .detach(|| config_from_toml(&toml))
            .map_err(configuration_diagnostic_error)?;
        let (profile, context) = bind_profile(py, &config, profile_name.as_deref(), context)?;
        checked_inputs(py, &profile, &context, ceiling).map(|_| ())
    }

    /// Check a trusted file without preparing native helpers or creating a process.
    /// Relative paths use its parent unless an explicit host context is supplied.
    #[staticmethod]
    #[pyo3(signature = (file, profile_name=None, context=None, ceiling=None))]
    fn check_toml_file(
        py: Python<'_>,
        file: PathBuf,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        ceiling: Option<&PolicyCeiling>,
    ) -> PyResult<()> {
        let config = config_from_file(py, file)?;
        let (profile, context) = bind_profile(py, &config, profile_name.as_deref(), context)?;
        checked_inputs(py, &profile, &context, ceiling).map(|_| ())
    }

    /// Get the selected description. Omit the name to use default_profile.
    #[staticmethod]
    #[pyo3(signature=(toml, profile_name=None))]
    fn profile_description(
        py: Python<'_>,
        toml: &str,
        profile_name: Option<&str>,
    ) -> PyResult<Option<String>> {
        py.detach(|| {
            let config = config_from_toml(toml)?;
            resolve_profile(&config, profile_name)
                .map(|profile| profile.description().map(str::to_owned))
        })
        .map_err(configuration_diagnostic_error)
    }

    /// List the built-in TOML examples in catalog order without starting a sandbox.
    /// Pass any returned name to template_toml() to read that example.
    #[staticmethod]
    fn template_names() -> Vec<&'static str> {
        cageforge::CONFIG_TEMPLATES
            .iter()
            .map(|&(name, _)| name)
            .collect()
    }

    /// Return a complete TOML example without starting a sandbox.
    ///
    /// Call template_names() for the available names.
    /// Names are case-sensitive. Unknown names raise CageforgeConfigurationError.
    #[staticmethod]
    fn template_toml(name: &str) -> PyResult<String> {
        cageforge::CONFIG_TEMPLATES
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, source)| source.to_string())
            .ok_or_else(|| configuration_error("Unknown configuration template"))
    }

    /// Build an offline profile. Pass one (path, access) pair per rule.
    /// On Windows, auto prefers MXC. ACL supports globs and can start large projects more slowly.
    /// See https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility
    /// Use temp="private" for a directory per session policy or standalone command.
    /// After Session.apply(), new commands use a new directory.
    /// A read-write rule for a shared temp path also exposes other files there.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(*, paths=None, system=None, system_paths=None, temp="disabled", description=None, windows_backend="auto", windows_os_pipes=false, windows_os_sockets=false, linux_gui=None))]
    fn config_toml(
        py: Python<'_>,
        paths: Option<Vec<(PathBuf, String)>>,
        system: Option<String>,
        system_paths: Option<Vec<PathBuf>>,
        temp: &str,
        description: Option<String>,
        windows_backend: &str,
        windows_os_pipes: bool,
        windows_os_sockets: bool,
        linux_gui: Option<options::LinuxGuiMode>,
    ) -> PyResult<String> {
        let profile = cageforge_bindings_core::BindingProfile {
            current_dir: None,
            env: Vec::new(),
            paths: paths
                .unwrap_or_default()
                .into_iter()
                .map(|(path, access)| Ok((policy::text(&path, "filesystem.paths")?, access)))
                .collect::<PyResult<_>>()?,
            system,
            system_paths: system_paths
                .map(|paths| {
                    paths
                        .iter()
                        .map(|path| policy::text(path, "filesystem.system"))
                        .collect::<PyResult<_>>()
                })
                .transpose()?,
            temp: temp.into(),
            description,
            linux_gui: linux_gui
                .unwrap_or(options::LinuxGuiMode(cageforge::LinuxGuiMode::Disabled))
                .value()
                .to_owned(),
            windows_backend: windows_backend.into(),
            windows_os_pipes,
            windows_os_sockets,
            domains: Vec::new(),
            network_limits: None,
            approval: Default::default(),
            offline: true,
        };
        py.detach(|| profile.into_toml())
            .map_err(configuration_diagnostic_error)
    }

    /// Resolve an in-memory profile. Supply context for relative path rules.
    #[staticmethod]
    #[pyo3(signature = (toml, profile_name=None, context=None, ceiling=None, *, helpers=None))]
    fn from_toml(
        py: Python<'_>,
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        ceiling: Option<&PolicyCeiling>,
        helpers: Option<&NativeHelpers>,
    ) -> PyResult<Self> {
        let config = py
            .detach(|| config_from_toml(&toml))
            .map_err(configuration_diagnostic_error)?;
        Self::from_config(
            py,
            config,
            profile_name.as_deref(),
            context,
            ceiling,
            helpers,
        )
    }

    /// Resolve a file against its own parent directory or an explicit host context.
    #[staticmethod]
    #[pyo3(signature = (file, profile_name=None, context=None, ceiling=None, *, helpers=None))]
    fn from_toml_file(
        py: Python<'_>,
        file: PathBuf,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        ceiling: Option<&PolicyCeiling>,
        helpers: Option<&NativeHelpers>,
    ) -> PyResult<Self> {
        let config = config_from_file(py, file)?;
        Self::from_config(
            py,
            config,
            profile_name.as_deref(),
            context,
            ceiling,
            helpers,
        )
    }

    /// Returns JSON describing collector availability and file-open evidence on this target.
    #[staticmethod]
    fn trace_support_json() -> PyResult<String> {
        cageforge::DiagnosticTraceSupport::current()
            .to_json()
            .map_err(|error| CageforgeInitializationError::new_err(error.to_string()))
    }

    /// Returns the native resource target selected by this interpreter.
    #[staticmethod]
    fn native_target() -> String {
        native_target_value()
    }

    /// Launch the template, an argv override, or an independent CommandRequest.
    /// A plain argv keeps the template's streams. With `stdin = "null"` in
    /// `command.stdio`, the child reads EOF and `process.has_stdin()` is false.
    /// Use `stdin = "pipe"` only when the host needs to write to the child.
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
        Command::new(self, argv, command::Admission::Single(Arc::default()))
    }

    /// Releases the runtime handle. Existing process objects remain owned by
    /// their own native child boundary.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let runtime = self
            .state
            .lock()
            .map_err(|error| {
                drop(error);
                process_error(ProcessAccessError::RuntimeStateUnavailable)
            })?
            .take();
        py.detach(|| drop(runtime));
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        Python::attach(|py| self.close(py))?;
        Ok(false)
    }
}

impl RuntimeContext {
    fn capture(context: Option<&Self>) -> PyResult<Self> {
        match context {
            Some(ctx) => Ok(ctx.clone()),
            None => Self::new(None, None),
        }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl RuntimeContext {
    #[new]
    #[pyo3(signature = (current_directory=None, minimal_path=None))]
    fn new(current_directory: Option<PathBuf>, minimal_path: Option<PathBuf>) -> PyResult<Self> {
        let current_directory = current_directory
            .or_else(|| std::env::current_dir().ok())
            .ok_or_else(|| configuration_error("cannot determine current directory"))?;
        Ok(Self {
            current_directory: absolute_path(current_directory, "current_directory")?,
            minimal_path: minimal_path
                .map(|path| absolute_path(path, "minimal_path"))
                .transpose()?,
        })
    }
}

fn open_journal(py: Python<'_>, path: Option<&Path>) -> PyResult<Option<cageforge::TraceJournal>> {
    py.detach(|| path.map(cageforge::TraceJournal::open).transpose())
        .map_err(|error| {
            let report = cageforge::diagnostic_log_open_report(&error);
            attach_diagnostic_report(
                CageforgeStreamError::new_err(report.render_human()),
                &report,
            )
        })
}

fn permission_set_from_parts(
    filesystem: Vec<(String, PathBuf)>,
    network: Vec<String>,
) -> PyResult<cageforge::PermissionSet> {
    let mut permissions = cageforge::PermissionSet::new();
    for (operation, path) in filesystem {
        let operation = match operation.as_str() {
            "read" => cageforge::FilesystemOperation::Read,
            "write" => cageforge::FilesystemOperation::Write,
            "deny" => cageforge::FilesystemOperation::Deny,
            _ => {
                return Err(error::escalation_model_error(
                    cageforge::PermissionError::InvalidCapability {
                        value: "unknown filesystem operation".to_owned(),
                    },
                ));
            }
        };
        let path = path
            .into_os_string()
            .into_string()
            .map_err(|_| preflight_permission_error(cageforge::PreflightError::PathEncoding))?;
        let capability = cageforge::FilesystemCapability::new(operation, path)
            .map_err(error::escalation_model_error)?;
        permissions = permissions.with_filesystem(capability);
    }
    for endpoint in network {
        let capability =
            cageforge::NetworkCapability::new(endpoint).map_err(error::escalation_model_error)?;
        permissions = permissions.with_network(capability);
    }
    Ok(permissions)
}

fn permission_scope(value: &str) -> Result<cageforge::PermissionScope, cageforge::PermissionError> {
    cageforge::PermissionScope::parse(value)
}

fn closed_permission_error(kind: &str) -> PyErr {
    permission_error(format!("Cageforge {kind} is closed"))
}

fn request_inner(value: &PermissionRequest) -> PyResult<&cageforge::PermissionRequest> {
    value
        .inner
        .as_ref()
        .ok_or_else(|| closed_permission_error("permission request"))
}

fn grant_inner(value: &PermissionGrant) -> PyResult<&cageforge::PermissionGrant> {
    value
        .inner
        .as_ref()
        .ok_or_else(|| closed_permission_error("permission grant"))
}

fn store_inner(value: &PermissionStore) -> PyResult<Arc<cageforge::HostPermissionStore>> {
    let active = value
        .inner
        .lock()
        .map_err(|_| permission_error("permission store unavailable"))?
        .clone();
    active.ok_or_else(|| closed_permission_error("permission store"))
}

fn absolute_path(path: PathBuf, name: &str) -> PyResult<PathBuf> {
    if !path.is_absolute() {
        return Err(configuration_error(format!(
            "{name} must be absolute: {path:?}"
        )));
    }
    Ok(path)
}

fn native_target_value() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn resolve_default_helpers(
    py: Python<'_>,
    exception: fn(cageforge::DiagnosticReport) -> PyErr,
) -> PyResult<NativeHelpers> {
    let inner = if let Some(directory) = native_override()? {
        py.detach(|| {
            cageforge::Cageforge::helpers()
                .directory(directory)
                .resolve()
        })
        .map_err(|error| exception(cageforge_bindings_core::helper_report(&error)))?
    } else {
        let directory = wheel_directory(py)?;
        py.detach(|| cageforge::Cageforge::packaged_helpers(&directory))
            .map_err(|error| exception(helpers::packaged_helper_report(&error)))?
    };
    Ok(NativeHelpers { inner })
}

fn native_override() -> PyResult<Option<PathBuf>> {
    // A managed helper directory follows the same contract as .directory().
    // Only the wheel ships additional package resources such as licenses.
    std::env::var_os("CAGEFORGE_NATIVE_DIR")
        .map(|path| absolute_path(path.into(), "CAGEFORGE_NATIVE_DIR"))
        .transpose()
}

fn wheel_directory(py: Python<'_>) -> PyResult<PathBuf> {
    let module = py
        .import("cageforge._cageforge")
        .map_err(initialization_error)?;
    let filename = module
        .filename()
        .map_err(initialization_error)?
        .extract::<PathBuf>()
        .map_err(initialization_error)?;
    let package_directory = filename
        .parent()
        .ok_or_else(|| initialization_error("extension has no package directory"))?;
    let directory = package_directory.join("native").join(native_target_value());
    py.detach(|| validate_wheel_resources(&directory))
        .map_err(initialization_diagnostic_error)?;
    Ok(directory)
}

fn validate_wheel_resources(directory: &Path) -> Result<(), cageforge::NativeSandboxError> {
    use cageforge::PackagedNativeResource as Resource;
    let resources: &[Resource] = if cfg!(target_os = "linux") {
        &[
            Resource::LinuxHelper,
            Resource::Bubblewrap,
            Resource::BubblewrapDigest,
            Resource::BubblewrapLicense,
        ]
    } else if cfg!(target_os = "macos") {
        &[Resource::MacosHelper]
    } else if cfg!(target_os = "windows") {
        &[Resource::WindowsSetup, Resource::WindowsRunner]
    } else {
        &[]
    };
    for &resource in resources {
        if !directory.join(resource.file_name()).is_file() {
            return Err(cageforge::NativeSandboxError::Initialization {
                source: Box::new(cageforge::NativeResourceError::Unavailable { resource }),
            });
        }
    }
    Ok(())
}

fn config_from_file(py: Python<'_>, file: PathBuf) -> PyResult<cageforge::Config> {
    let file = std::path::absolute(file).map_err(configuration_error)?;
    py.detach(|| cageforge::Config::from_file_reported(&file))
        .map_err(configuration_diagnostic_error)
}

fn config_from_toml(toml: &str) -> Result<cageforge::Config, cageforge::ReportedConfigError> {
    cageforge::Config::from_toml_reported(toml)
}

fn bind_profile(
    py: Python<'_>,
    config: &cageforge::Config,
    name: Option<&str>,
    context: Option<&RuntimeContext>,
) -> PyResult<(cageforge::ResolvedProfile, RuntimeContext)> {
    let profile = py
        .detach(|| resolve_profile(config, name))
        .map_err(configuration_diagnostic_error)?;
    let base = py
        .detach(|| {
            profile_base(
                config,
                &profile,
                context.map(|value| value.current_directory.as_path()),
            )
        })
        .map_err(|error| match error {
            cageforge::RunError::Io(_) => configuration_error("cannot determine current directory"),
            _ => access::runtime_error(error),
        })?;
    let context = RuntimeContext::new(
        Some(base),
        context.and_then(|value| value.minimal_path.clone()),
    )?;
    Ok((profile, context))
}

fn checked_inputs<'a>(
    py: Python<'_>,
    profile: &'a cageforge::ResolvedProfile,
    context: &RuntimeContext,
    ceiling: Option<&PolicyCeiling>,
) -> PyResult<cageforge::ProfileInputs<'a>> {
    py.detach(|| {
        cageforge::ProfileInputs::resolve_with_ceiling(
            profile,
            &context.current_directory,
            context.minimal_path.as_deref(),
            ceiling.map(|c| &c.inner),
        )
    })
    .map_err(runtime_input_error)
}

/// Check an absolute native directory path at the time of the call.
#[gen_stub_pyfunction(module = "cageforge._cageforge")]
#[pyfunction]
fn verify_owner_directory(
    py: Python<'_>,
    path: PathBuf,
    policy: PyRef<'_, OwnerDirectoryPolicy>,
) -> PyResult<()> {
    let policy = match *policy {
        OwnerDirectoryPolicy::ExclusiveWrite => cageforge::OwnerDirectoryPolicy::ExclusiveWrite,
        OwnerDirectoryPolicy::ExclusiveAccess => cageforge::OwnerDirectoryPolicy::ExclusiveAccess,
    };
    py.detach(move || cageforge::open_owner_directory(&path, policy).map(drop))
        .map_err(|error| {
            let report = cageforge::owner_directory_diagnostic_report(&error);
            attach_diagnostic_report(
                CageforgeOwnerDirectoryError::new_err(report.render_human()),
                &report,
            )
        })
}

#[gen_stub_pyfunction(module = "cageforge._cageforge")]
#[pyfunction]
fn native_target() -> String {
    native_target_value()
}

/// Registers the extension module and its structured errors.
#[pymodule]
fn _cageforge(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Cageforge>()?;
    module.add_class::<Session>()?;
    module.add_class::<OneShot>()?;
    module.add_class::<RuntimeContext>()?;
    module.add_class::<SandboxProcess>()?;
    module.add_class::<LaunchWarning>()?;
    module.add_class::<ProcessResult>()?;
    module.add_class::<WindowsMaintenanceSettings>()?;
    module.add_class::<WindowsMaintenanceStatus>()?;
    module.add_class::<WindowsSetup>()?;
    module.add_class::<WindowsProject>()?;
    module.add_class::<WindowsPruneReport>()?;
    module.add_class::<WindowsSetupStats>()?;
    module.add_class::<WindowsSetupStatus>()?;
    module.add_class::<WindowsUninstallReport>()?;
    module.add_class::<PermissionRequest>()?;
    module.add_class::<LocalIpcEndpoint>()?;
    module.add_class::<GrantId>()?;
    module.add_class::<GrantPageCursor>()?;
    module.add_class::<GrantSummary>()?;
    module.add_class::<GrantPage>()?;
    module.add_class::<RevokeResult>()?;
    module.add_class::<PermissionGrant>()?;
    module.add_class::<Command>()?;
    module.add_class::<CommandRequest>()?;
    module.add_class::<command::Output>()?;
    access::register(module)?;
    policy::register(module)?;
    review::register(module)?;
    helpers::register(module)?;
    module.add_class::<PermissionStore>()?;
    module.add_class::<OwnerDirectoryPolicy>()?;
    module.add_function(wrap_pyfunction!(verify_owner_directory, module)?)?;
    module.add(
        "CageforgeOwnerDirectoryError",
        CageforgeOwnerDirectoryError::type_object(module.py()),
    )?;
    module.add_function(wrap_pyfunction!(native_target, module)?)?;
    let exception_type = CageforgeError::type_object(module.py());
    for attr in [
        "diagnostic_json",
        "code",
        "stage",
        "field",
        "category",
        "hint",
    ] {
        exception_type.setattr(attr, module.py().None())?;
    }
    module.add("CageforgeError", exception_type)?;
    module.add(
        "CageforgeConfigurationError",
        CageforgeConfigurationError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeInitializationError",
        CageforgeInitializationError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeLaunchError",
        CageforgeLaunchError::type_object(module.py()),
    )?;
    module.add(
        "CageforgePermissionError",
        CageforgePermissionError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeEscalationError",
        CageforgeEscalationError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStoreError",
        CageforgeStoreError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStorePathError",
        CageforgeStorePathError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeGrantNotFoundError",
        CageforgeGrantNotFoundError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeListingSnapshotExpiredError",
        CageforgeListingSnapshotExpiredError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeInvalidGrantIdError",
        CageforgeInvalidGrantIdError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeInvalidCursorError",
        CageforgeInvalidCursorError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeInvalidPageSizeError",
        CageforgeInvalidPageSizeError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStoreLockedError",
        CageforgeStoreLockedError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStoreReadError",
        CageforgeStoreReadError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStoreWriteError",
        CageforgeStoreWriteError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStoreFormatError",
        CageforgeStoreFormatError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeProcessError",
        CageforgeProcessError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeStreamError",
        CageforgeStreamError::type_object(module.py()),
    )?;
    module.add(
        "CageforgeWindowsSetupError",
        CageforgeWindowsSetupError::type_object(module.py()),
    )?;
    module.add(
        "UnsupportedPlatformError",
        UnsupportedPlatformError::type_object(module.py()),
    )?;
    Ok(())
}

pyo3_stub_gen::define_stub_info_gatherer!(stub_info);
