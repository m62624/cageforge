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

mod process;

mod grants;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use cageforge::{BackendDiagnostic, ProcessAccessError};
use pyo3::PyTypeInfo;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};
use pyo3_stub_gen::create_exception;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pyfunction, gen_stub_pymethods};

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

struct RuntimeState {
    backend: Box<dyn cageforge::DynSandbox>,
    context: cageforge::PathResolutionContext,
    effective: cageforge::EffectiveSandbox,
    profile_command: Option<cageforge::CommandRequest>,
    preflight_required: bool,
    approved_program: Option<String>,
    preflight_plan: Option<cageforge::PreflightPlan>,
    source: cageforge::ProfileSourceContext,
}

struct LifecycleState {
    closing: bool,
    closed: bool,
    active_operations: usize,
}

struct ChildState {
    warnings: Vec<cageforge::LaunchWarning>,
    child: Mutex<Box<dyn cageforge::SandboxChild<Error = cageforge::SandboxExecutionError> + Send>>,
    stdin: Mutex<Option<Box<dyn Write + Send>>>,
    stdout: Mutex<Option<Box<dyn Read + Send>>>,
    stderr: Mutex<Option<Box<dyn Read + Send>>>,
    completed_status: Mutex<Option<Option<i32>>>,
    lifecycle: Mutex<LifecycleState>,
    no_active_operations: Condvar,
}

struct OperationGuard {
    state: Arc<ChildState>,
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

impl ChildState {
    fn new(
        mut child: Box<
            dyn cageforge::SandboxChild<Error = cageforge::SandboxExecutionError> + Send,
        >,
    ) -> Self {
        Self {
            warnings: child.warnings().to_vec(),
            stdin: Mutex::new(child.take_stdin()),
            stdout: Mutex::new(child.take_stdout()),
            stderr: Mutex::new(child.take_stderr()),
            child: Mutex::new(child),
            completed_status: Mutex::new(None),
            lifecycle: Mutex::new(LifecycleState {
                closing: false,
                closed: false,
                active_operations: 0,
            }),
            no_active_operations: Condvar::new(),
        }
    }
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
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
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
}

/// A reusable resolved Cageforge runtime.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct Cageforge {
    state: Arc<Mutex<Option<Arc<RuntimeState>>>>,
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

/// Stable identity of one exact permission request.
#[gen_stub_pyclass]
#[pyclass(frozen, from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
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
    pub scope: String,
    /// Issuance timestamp.
    #[pyo3(get)]
    pub issued_at: u64,
    /// Optional expiration timestamp.
    #[pyo3(get)]
    pub expires_at: Option<u64>,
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

/// A validated permission expansion that must be approved before relaunch.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct PermissionEscalationRequest {
    inner: Option<cageforge::PermissionEscalationPlan>,
}

/// Trusted host capability that can issue an opaque grant.
#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub struct PermissionApprover;

/// Host-owned persistent permission grant store.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct PermissionStore {
    inner: Option<Arc<cageforge::PermissionStore>>,
    path: PathBuf,
}

/// A launched sandbox process and its detached standard streams.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct SandboxProcess {
    state: Arc<ChildState>,
}

/// Explicit Windows setup operations, matching the JVM binding.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub struct WindowsSetup;

fn configuration_error(error: impl ToString) -> PyErr {
    CageforgeConfigurationError::new_err(error.to_string())
}

fn runtime_input_error(error: cageforge::RuntimeInputError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeConfigurationError::new_err(report.render_human()),
        &report,
    )
}

fn configuration_diagnostic_error(error: impl Into<cageforge::ReportedConfigError>) -> PyErr {
    let error = error.into();
    let diagnostic = error.error().diagnostic();
    let report = error.report();
    let exception = CageforgeConfigurationError::new_err(report.render_human());
    Python::attach(|py| {
        let value = exception.value(py);
        let set_result = (|| -> PyResult<()> {
            value.setattr("diagnostic_json", report.to_json().ok())?;
            value.setattr("code", diagnostic.code())?;
            value.setattr("category", diagnostic.category())?;
            value.setattr("hint", diagnostic.hint())?;
            value.setattr(
                "config_path",
                diagnostic
                    .config_path()
                    .map(|path| path.display().to_string()),
            )?;
            value.setattr("profile", diagnostic.profile())?;
            value.setattr(
                "platform",
                diagnostic.platform().map(|platform| platform.as_str()),
            )?;
            value.setattr("field", diagnostic.field())?;
            value.setattr("command", diagnostic.command())?;
            value.setattr("line", diagnostic.location().map(|location| location.line))?;
            value.setattr(
                "column",
                diagnostic.location().map(|location| location.column),
            )?;
            Ok(())
        })();
        if let Err(attribute_error) = set_result {
            return attribute_error;
        }
        exception
    })
}

fn initialization_error(error: impl ToString) -> PyErr {
    CageforgeInitializationError::new_err(error.to_string())
}

fn initialization_diagnostic_error(error: cageforge::NativeSandboxError) -> PyErr {
    let report = cageforge::native_diagnostic_report(&error);
    attach_diagnostic_report(
        CageforgeInitializationError::new_err(report.render_human()),
        &report,
    )
}

fn launch_error(error: impl ToString) -> PyErr {
    CageforgeLaunchError::new_err(error.to_string())
}

fn launch_diagnostic_error(
    source: &cageforge::ProfileSourceContext,
    command: &cageforge::CommandRequest,
    error: &(dyn std::error::Error + 'static),
) -> PyErr {
    let report = cageforge::native_diagnostic_report_with_source(
        source,
        Some(command.command().program()),
        error,
    );
    let command = display_command(command);
    let diagnostic =
        cageforge::config_diagnostic_for_runtime_failure(source, Some(&command), error);
    let exception = CageforgeLaunchError::new_err(report.render_human());
    Python::attach(|py| {
        let value = exception.value(py);
        let set_result = (|| -> PyResult<()> {
            value.setattr("diagnostic_json", report.to_json().ok())?;
            value.setattr("code", diagnostic.code())?;
            value.setattr("category", diagnostic.category())?;
            value.setattr("hint", diagnostic.hint())?;
            value.setattr(
                "config_path",
                diagnostic
                    .config_path()
                    .map(|path| path.display().to_string()),
            )?;
            value.setattr("profile", diagnostic.profile())?;
            value.setattr(
                "platform",
                diagnostic.platform().map(|platform| platform.as_str()),
            )?;
            value.setattr("field", diagnostic.field())?;
            value.setattr("command", diagnostic.command())?;
            value.setattr("line", diagnostic.location().map(|location| location.line))?;
            value.setattr(
                "column",
                diagnostic.location().map(|location| location.column),
            )?;
            Ok(())
        })();
        if let Err(attribute_error) = set_result {
            return attribute_error;
        }
        exception
    })
}

fn permission_error(error: impl ToString) -> PyErr {
    CageforgePermissionError::new_err(error.to_string())
}

fn permission_model_error(error: cageforge::PermissionError) -> PyErr {
    let report = cageforge::permission_diagnostic_report(&error);
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

fn preflight_permission_error(error: cageforge::PreflightError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

fn preflight_permission_access_error(error: cageforge::PreflightAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgePermissionError::new_err(report.render_human()),
        &report,
    )
}

fn preflight_escalation_access_error(error: cageforge::PreflightAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

fn escalation_model_error(error: cageforge::PermissionError) -> PyErr {
    let report = cageforge::permission_diagnostic_report(&error);
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

fn preflight_escalation_error(error: cageforge::PreflightError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeEscalationError::new_err(report.render_human()),
        &report,
    )
}

fn escalation_error(error: impl ToString) -> PyErr {
    CageforgeEscalationError::new_err(error.to_string())
}

fn store_error(error: cageforge::StoreError) -> PyErr {
    let report = cageforge::store_diagnostic_report(&error);
    let message = report.render_human();
    let exception = match error {
        cageforge::StoreError::PathNotAbsolute { .. } => CageforgeStorePathError::new_err(message),
        cageforge::StoreError::GrantNotFound => CageforgeGrantNotFoundError::new_err(message),
        cageforge::StoreError::ListingSnapshotExpired => {
            CageforgeListingSnapshotExpiredError::new_err(message)
        }
        cageforge::StoreError::InvalidGrantId => CageforgeInvalidGrantIdError::new_err(message),
        cageforge::StoreError::InvalidCursor => CageforgeInvalidCursorError::new_err(message),
        cageforge::StoreError::InvalidPageSize { .. } => {
            CageforgeInvalidPageSizeError::new_err(message)
        }
        cageforge::StoreError::StoreLocked { .. } => CageforgeStoreLockedError::new_err(message),
        cageforge::StoreError::Read { .. } => CageforgeStoreReadError::new_err(message),
        cageforge::StoreError::Write { .. } => CageforgeStoreWriteError::new_err(message),
        cageforge::StoreError::Format { .. } => CageforgeStoreFormatError::new_err(message),
        cageforge::StoreError::UnsupportedSchema(_)
        | cageforge::StoreError::Poisoned
        | cageforge::StoreError::GrantMismatch
        | cageforge::StoreError::NonPersistentGrant => CageforgeStoreError::new_err(message),
    };
    attach_diagnostic_report(exception, &report)
}

fn attach_diagnostic_report(exception: PyErr, report: &cageforge::DiagnosticReport) -> PyErr {
    Python::attach(|py| {
        match exception
            .value(py)
            .setattr("diagnostic_json", report.to_json().ok())
        {
            Ok(()) => exception,
            Err(error) => error,
        }
    })
}

fn open_journal(path: Option<&Path>) -> PyResult<Option<cageforge::TraceJournal>> {
    path.map(cageforge::TraceJournal::open)
        .transpose()
        .map_err(|error| {
            let report = cageforge::diagnostic_log_open_report(&error);
            attach_diagnostic_report(
                CageforgeStreamError::new_err(report.render_human()),
                &report,
            )
        })
}

fn process_call_error(error: ProcessCallError) -> PyErr {
    let report = process_call_report(&error);
    let message = report.render_human();
    let exception = if matches!(error, ProcessCallError::Stream(_)) {
        CageforgeStreamError::new_err(message)
    } else {
        CageforgeProcessError::new_err(message)
    };
    attach_diagnostic_report(exception, &report)
}

fn process_call_report(error: &ProcessCallError) -> cageforge::DiagnosticReport {
    match error {
        ProcessCallError::Process(error) | ProcessCallError::Stream(error) => {
            error.diagnostic_report()
        }
        ProcessCallError::Native(error) => cageforge::native_diagnostic_report(error),
        ProcessCallError::CloseWithRelated { primary, secondary } => {
            process_call_report(primary).with_related(secondary.diagnostic_report())
        }
    }
}

fn process_error(error: ProcessAccessError) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeProcessError::new_err(report.render_human()),
        &report,
    )
}

fn display_command(command: &cageforge::CommandRequest) -> String {
    std::iter::once(command.command().program())
        .chain(
            command
                .command()
                .args()
                .iter()
                .map(std::ffi::OsString::as_os_str),
        )
        .map(|part| part.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn permission_set_from_parts(
    filesystem: Vec<(String, String)>,
    network: Vec<String>,
) -> Result<cageforge::PermissionSet, cageforge::PermissionError> {
    let mut permissions = cageforge::PermissionSet::new();
    for (operation, path) in filesystem {
        let operation = match operation.as_str() {
            "read" => cageforge::FilesystemOperation::Read,
            "write" => cageforge::FilesystemOperation::Write,
            "map-executable" => cageforge::FilesystemOperation::MapExecutable,
            _ => {
                return Err(cageforge::PermissionError::InvalidCapability {
                    value: "unknown filesystem operation".to_owned(),
                });
            }
        };
        permissions =
            permissions.with_filesystem(cageforge::FilesystemCapability::new(operation, path)?);
    }
    for endpoint in network {
        permissions = permissions.with_network(cageforge::NetworkCapability::new(endpoint)?);
    }
    Ok(permissions)
}

#[cfg(target_os = "windows")]
fn setup_error(error: impl cageforge::BackendDiagnostic) -> PyErr {
    let report = error.diagnostic_report();
    attach_diagnostic_report(
        CageforgeWindowsSetupError::new_err(report.render_human()),
        &report,
    )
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

fn escalation_inner(
    value: &PermissionEscalationRequest,
) -> PyResult<&cageforge::PermissionEscalationPlan> {
    value
        .inner
        .as_ref()
        .ok_or_else(|| closed_permission_error("permission escalation request"))
}

fn store_inner(value: &PermissionStore) -> PyResult<&Arc<cageforge::PermissionStore>> {
    value
        .inner
        .as_ref()
        .ok_or_else(|| closed_permission_error("permission store"))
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

fn native_directory(module: &Bound<'_, PyModule>) -> PyResult<PathBuf> {
    if let Some(override_path) = std::env::var_os("CAGEFORGE_NATIVE_DIR") {
        let directory = absolute_path(PathBuf::from(override_path), "CAGEFORGE_NATIVE_DIR")?;
        validate_native_resources(&directory)?;
        return Ok(directory);
    }
    let filename = module
        .filename()
        .map_err(initialization_error)?
        .to_str()
        .map_err(|_| initialization_error("extension filename is not valid UTF-8"))?
        .to_owned();
    let package_directory = Path::new(&filename)
        .parent()
        .ok_or_else(|| initialization_error("extension has no package directory"))?;
    let directory = package_directory.join("native").join(native_target_value());
    validate_native_resources(&directory)?;
    Ok(directory)
}

fn validate_native_resources(directory: &Path) -> PyResult<()> {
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
            return Err(initialization_diagnostic_error(
                cageforge::NativeSandboxError::Initialization {
                    source: Box::new(cageforge::NativeResourceError::Unavailable { resource }),
                },
            ));
        }
    }
    Ok(())
}

fn module_native_directory(py: Python<'_>) -> PyResult<PathBuf> {
    let imported = py
        .import("cageforge._cageforge")
        .map_err(initialization_error)?;
    let module = imported
        .cast_into::<PyModule>()
        .map_err(|error| initialization_error(error.to_string()))?;
    native_directory(&module)
}

fn config_from_toml(toml: &str) -> Result<cageforge::Config, cageforge::ReportedConfigError> {
    cageforge::Config::from_toml_reported(toml)
}

fn normalize_toml_source(toml: String) -> String {
    toml.replace("\r\n", "\n").replace('\r', "\n")
}

fn build_preflight_request(
    toml: &str,
    profile_name: Option<&str>,
    context: &(PathBuf, Option<PathBuf>),
    tool_id: String,
    tool_version: String,
    manifest_digest: String,
    config_digest: String,
) -> PyResult<cageforge::PermissionRequest> {
    let config = config_from_toml(toml).map_err(configuration_diagnostic_error)?;
    let profile = resolve_profile(&config, profile_name).map_err(configuration_diagnostic_error)?;
    let inputs = cageforge::ProfileInputs::resolve(&profile, &context.0, context.1.as_deref())
        .map_err(runtime_input_error)?;
    let identity = cageforge::PreflightIdentity::new(
        tool_id,
        tool_version,
        manifest_digest,
        config_digest,
        cageforge::PlatformId::current().map_err(|error| configuration_error(error.to_string()))?,
        std::env::consts::ARCH,
    );
    let plan = inputs
        .preflight(identity)
        .map_err(preflight_permission_error)?;
    Ok(plan.request().clone())
}

fn preflight_identity(
    request: Option<&cageforge::PermissionRequest>,
    toml: &str,
) -> Result<cageforge::PreflightIdentity, String> {
    if let Some(request) = request {
        return Ok(cageforge::PreflightIdentity::new(
            request.tool_id(),
            request.tool_version(),
            request.manifest_digest(),
            request.config_digest(),
            request.platform(),
            request.architecture(),
        ));
    }
    Ok(cageforge::PreflightIdentity::new(
        "cageforge-python",
        env!("CARGO_PKG_VERSION"),
        cageforge::sha256_digest(b"cageforge-python"),
        cageforge::sha256_digest(toml.as_bytes()),
        cageforge::PlatformId::current().map_err(|error| error.to_string())?,
        std::env::consts::ARCH,
    ))
}

fn resolve_profile(
    config: &cageforge::Config,
    profile_name: Option<&str>,
) -> Result<cageforge::ResolvedProfile, cageforge::ReportedConfigError> {
    let platform =
        cageforge::PlatformId::current().map_err(|error| cageforge::ConfigError::InvalidValue {
            profile: profile_name.unwrap_or("default").to_owned(),
            field: "platform".to_owned(),
            value: error.to_string(),
            context: None,
        })?;
    match profile_name {
        Some(name) if !name.is_empty() => config.resolve_for_platform(name, platform),
        _ => config.resolve_default_for_platform(platform),
    }
    .map_err(|error| config.report_error(error))
}

fn command_request(
    state: &RuntimeState,
    argv: Vec<String>,
) -> Result<cageforge::CommandRequest, String> {
    if argv.is_empty() {
        return state
            .profile_command
            .clone()
            .ok_or_else(|| "profile has no command; pass a non-empty argv".to_string());
    }
    match &state.profile_command {
        Some(template) => template.with_argv(argv),
        None => cageforge::CommandRequest::from_argv(argv),
    }
    .map_err(|error| error.to_string())
}

fn status_value(status: Option<std::process::ExitStatus>) -> Option<Option<i32>> {
    status.map(|value| value.code())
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

#[gen_stub_pymethods]
#[pymethods]
impl Cageforge {
    /// Returns validated profile names in deterministic lexical order.
    #[staticmethod]
    fn profile_names(toml: String) -> PyResult<Vec<String>> {
        if toml.is_empty() {
            return Err(configuration_error("TOML must not be empty"));
        }
        let config = config_from_toml(&toml).map_err(configuration_diagnostic_error)?;
        Ok(config.profile_names().map(str::to_owned).collect())
    }

    /// Returns the shared typed preflight request for a TOML profile.
    #[staticmethod]
    #[pyo3(signature = (toml, profile_name=None, context=None, tool_id="cageforge-python", tool_version=env!("CARGO_PKG_VERSION"), manifest_digest=None, config_digest=None))]
    fn permission_request(
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        tool_id: &str,
        tool_version: &str,
        manifest_digest: Option<String>,
        config_digest: Option<String>,
    ) -> PyResult<PermissionRequest> {
        let toml = normalize_toml_source(toml);
        let context = context
            .map(|value| (value.current_directory.clone(), value.minimal_path.clone()))
            .unwrap_or_else(|| {
                (
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                    None,
                )
            });
        let request = build_preflight_request(
            &toml,
            profile_name.as_deref(),
            &context,
            tool_id.to_owned(),
            tool_version.to_owned(),
            manifest_digest.unwrap_or_else(|| cageforge::sha256_digest(b"cageforge-python")),
            config_digest.unwrap_or_else(|| cageforge::sha256_digest(toml.as_bytes())),
        )?;
        Ok(PermissionRequest {
            inner: Some(request),
        })
    }

    /// Checks TOML parsing, profile resolution, and policy composition.
    #[staticmethod]
    #[pyo3(signature = (toml, profile_name=None, context=None))]
    fn check_toml(
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
    ) -> PyResult<()> {
        let context = context
            .map(|value| (value.current_directory.clone(), value.minimal_path.clone()))
            .unwrap_or_else(|| {
                (
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                    None,
                )
            });
        Python::attach(|py| {
            py.detach(move || {
                let config = config_from_toml(&toml).map_err(configuration_diagnostic_error)?;
                let profile = resolve_profile(&config, profile_name.as_deref())
                    .map_err(configuration_diagnostic_error)?;
                cageforge::ProfileInputs::resolve(&profile, &context.0, context.1.as_deref())
                    .map(|_| ())
                    .map_err(runtime_input_error)
            })
        })
    }

    /// Creates a native runtime from TOML and the selected profile.
    #[staticmethod]
    #[pyo3(signature = (toml, profile_name=None, context=None, grant=None, request=None))]
    fn from_toml(
        py: Python<'_>,
        toml: String,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        grant: Option<&PermissionGrant>,
        request: Option<&PermissionRequest>,
    ) -> PyResult<Self> {
        let toml = normalize_toml_source(toml);
        if toml.is_empty() {
            return Err(configuration_error("TOML must not be empty"));
        }
        let context = context
            .map(|value| (value.current_directory.clone(), value.minimal_path.clone()))
            .unwrap_or_else(|| {
                (
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                    None,
                )
            });
        let module_directory = module_native_directory(py)?;
        let grant = grant
            .map(|grant| {
                grant
                    .inner
                    .clone()
                    .ok_or_else(|| closed_permission_error("permission grant"))
            })
            .transpose()?;
        let request = request
            .map(|request| {
                request
                    .inner
                    .clone()
                    .ok_or_else(|| closed_permission_error("permission request"))
            })
            .transpose()?;
        let state = py.detach(move || {
            let config = config_from_toml(&toml).map_err(configuration_diagnostic_error)?;
            let profile = resolve_profile(&config, profile_name.as_deref())
                .map_err(configuration_diagnostic_error)?;
            let inputs =
                cageforge::ProfileInputs::resolve(&profile, &context.0, context.1.as_deref())
                    .map_err(runtime_input_error)?;
            let resolution = inputs.context().clone();
            if profile.approval().mode() == cageforge::PermissionMode::Disabled {
                let backend = cageforge::packaged_sandbox(
                    &module_directory,
                    profile.network_gateway().clone(),
                )
                .map_err(initialization_diagnostic_error)?;
                return Ok::<_, PyErr>(RuntimeState {
                    backend,
                    context: resolution,
                    effective: inputs
                        .into_base()
                        .map_err(preflight_permission_access_error)?,
                    profile_command: profile.command().cloned(),
                    preflight_required: false,
                    approved_program: None,
                    preflight_plan: None,
                    source: profile.source_context().clone(),
                });
            }
            let identity =
                preflight_identity(request.as_ref(), &toml).map_err(configuration_error)?;
            let plan = inputs
                .preflight(identity)
                .map_err(preflight_permission_error)?;
            let mode = profile.approval().mode();
            let requires_grant = matches!(
                mode,
                cageforge::PermissionMode::Preflight
                    | cageforge::PermissionMode::PreflightAndOnDemand
            );
            let effective = match grant {
                Some(grant) => plan
                    .authorize(grant)
                    .map_err(preflight_permission_error)?
                    .effective()
                    .clone(),
                None => inputs
                    .into_base()
                    .map_err(preflight_permission_access_error)?,
            };
            let approved_program = profile
                .command()
                .map(|command| command.command().program().to_string_lossy().into_owned());
            let backend =
                cageforge::packaged_sandbox(&module_directory, profile.network_gateway().clone())
                    .map_err(initialization_diagnostic_error)?;
            Ok::<_, PyErr>(RuntimeState {
                backend,
                context: resolution,
                effective,
                profile_command: profile.command().cloned(),
                preflight_required: requires_grant,
                approved_program,
                preflight_plan: Some(plan),
                source: profile.source_context().clone(),
            })
        })?;
        Ok(Self {
            state: Arc::new(Mutex::new(Some(Arc::new(state)))),
        })
    }

    /// Reads a TOML file and creates a runtime using its parent directory.
    #[staticmethod]
    #[pyo3(signature = (file, profile_name=None, context=None, grant=None, request=None))]
    fn from_toml_file(
        py: Python<'_>,
        file: PathBuf,
        profile_name: Option<String>,
        context: Option<&RuntimeContext>,
        grant: Option<&PermissionGrant>,
        request: Option<&PermissionRequest>,
    ) -> PyResult<Self> {
        let file = absolute_path(file, "file")?;
        let source_file = file.clone();
        let source = py
            .detach(move || std::fs::read_to_string(&source_file))
            .map_err(configuration_error)?;
        let context = context
            .map(|value| (value.current_directory.clone(), value.minimal_path.clone()))
            .or_else(|| file.parent().map(|parent| (parent.to_path_buf(), None)))
            .map(|(current_directory, minimal_path)| RuntimeContext {
                current_directory,
                minimal_path,
            });
        let result = Self::from_toml(py, source, profile_name, context.as_ref(), grant, request);
        if let Err(error) = &result
            && error.is_instance_of::<CageforgeConfigurationError>(py)
        {
            let value = error.value(py);
            let config_path = value.getattr("config_path")?;
            if config_path.is_none() {
                value.setattr("config_path", file.to_string_lossy().as_ref())?;
            }
        }
        result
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

    /// Launches the profile command, or an explicit argv when supplied.
    #[pyo3(signature = (argv=None, *, diagnostic_log=None))]
    fn launch(
        &self,
        py: Python<'_>,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        let argv = argv.unwrap_or_default();
        let state = Arc::clone(&self.state);
        let runtime = {
            let guard = state
                .lock()
                .map_err(|_| launch_error("runtime is poisoned"))?;
            Arc::clone(
                guard
                    .as_ref()
                    .ok_or_else(|| launch_error("runtime is closed"))?,
            )
        };
        let child = py.detach(move || {
            let request = command_request(&runtime, argv).map_err(launch_error)?;
            if runtime.preflight_required {
                let program = request.command().program().to_string_lossy();
                if runtime.approved_program.as_deref() != Some(program.as_ref()) {
                    return Err(preflight_permission_access_error(
                        cageforge::PreflightAccessError::CommandMismatch,
                    ));
                }
            }
            let backend_request = cageforge::BackendRequest::new(&request, &runtime.effective);
            let source = runtime.source.clone();
            let journal = open_journal(diagnostic_log.as_deref())?;
            let child = cageforge::launch_with_journal(
                runtime.backend.as_ref(),
                backend_request,
                &runtime.context,
                journal,
            )
            .map_err(|error| launch_diagnostic_error(&source, &request, &error))?;
            Ok::<_, PyErr>(ChildState::new(child))
        })?;
        Ok(SandboxProcess {
            state: Arc::new(child),
        })
    }

    /// Creates an additional-permission request for a future relaunch.
    #[pyo3(signature = (filesystem, network, reason))]
    fn request_escalation(
        &self,
        py: Python<'_>,
        filesystem: Vec<(String, String)>,
        network: Vec<String>,
        reason: String,
    ) -> PyResult<PermissionEscalationRequest> {
        let runtime = {
            let state = self
                .state
                .lock()
                .map_err(|_| escalation_error("runtime is poisoned"))?;
            Arc::clone(
                state
                    .as_ref()
                    .ok_or_else(|| escalation_error("runtime is closed"))?,
            )
        };
        let plan = runtime.preflight_plan.clone().ok_or_else(|| {
            preflight_escalation_access_error(cageforge::PreflightAccessError::EscalationDisabled)
        })?;
        py.detach(move || {
            let additional =
                permission_set_from_parts(filesystem, network).map_err(escalation_model_error)?;
            let escalation = plan
                .request_escalation(additional, reason)
                .map_err(preflight_escalation_error)?;
            Ok(PermissionEscalationRequest {
                inner: Some(escalation),
            })
        })
    }

    /// Relaunches the profile in a new sandbox after a trusted escalation
    /// grant. The existing sandbox, if any, is never widened or modified.
    #[pyo3(signature = (escalation, grant, argv=None, *, diagnostic_log=None))]
    fn launch_escalated(
        &self,
        py: Python<'_>,
        escalation: &PermissionEscalationRequest,
        grant: &PermissionGrant,
        argv: Option<Vec<String>>,
        diagnostic_log: Option<PathBuf>,
    ) -> PyResult<SandboxProcess> {
        let runtime = {
            let state = self
                .state
                .lock()
                .map_err(|_| escalation_error("runtime is poisoned"))?;
            Arc::clone(
                state
                    .as_ref()
                    .ok_or_else(|| escalation_error("runtime is closed"))?,
            )
        };
        let escalation = escalation_inner(escalation)?.clone();
        let grant = grant_inner(grant)?.clone();
        let argv = argv.unwrap_or_default();
        let child = py.detach(move || {
            let authorized = escalation
                .authorize(grant)
                .map_err(preflight_escalation_error)?;
            let request = command_request(&runtime, argv).map_err(escalation_error)?;
            if runtime.preflight_required {
                let program = request.command().program().to_string_lossy();
                if runtime.approved_program.as_deref() != Some(program.as_ref()) {
                    return Err(preflight_escalation_access_error(
                        cageforge::PreflightAccessError::CommandMismatch,
                    ));
                }
            }
            let context = authorized
                .context()
                .cloned()
                .unwrap_or_else(|| runtime.context.clone());
            let backend_request = cageforge::BackendRequest::new(&request, authorized.effective());
            let source = runtime.source.clone();
            let journal = open_journal(diagnostic_log.as_deref())?;
            let child = cageforge::launch_with_journal(
                runtime.backend.as_ref(),
                backend_request,
                &context,
                journal,
            )
            .map_err(|error| launch_diagnostic_error(&source, &request, &error))?;
            Ok::<_, PyErr>(ChildState::new(child))
        })?;
        Ok(SandboxProcess {
            state: Arc::new(child),
        })
    }

    /// Releases the runtime handle. Existing process objects remain owned by
    /// their own native child boundary.
    fn close(&self) -> PyResult<()> {
        let runtime = self
            .state
            .lock()
            .map_err(|error| {
                drop(error);
                process_error(ProcessAccessError::RuntimeStateUnavailable)
            })?
            .take();
        drop(runtime);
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
        self.close()?;
        Ok(false)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl WindowsSetup {
    /// Returns whether this interpreter runs on Windows.
    #[staticmethod]
    fn is_supported() -> bool {
        cfg!(target_os = "windows")
    }

    /// Installs or reconciles the owner-scoped Windows boundary.
    #[staticmethod]
    fn install(py: Python<'_>) -> PyResult<()> {
        windows_setup_call(py, WindowsSetupOperation::Install)
    }

    /// Returns `"missing"`, `"stale"`, or `"ready"` without provisioning.
    #[staticmethod]
    fn status(py: Python<'_>) -> PyResult<String> {
        windows_setup_status(py)
    }

    /// Verifies the complete owner-scoped Windows setup.
    #[staticmethod]
    fn verify(py: Python<'_>) -> PyResult<()> {
        windows_setup_call(py, WindowsSetupOperation::Verify)
    }

    /// Removes the owner-scoped Windows boundary.
    #[staticmethod]
    fn uninstall(py: Python<'_>) -> PyResult<()> {
        windows_setup_call(py, WindowsSetupOperation::Uninstall)
    }
}

enum WindowsSetupOperation {
    Install,
    Verify,
    Uninstall,
}

fn windows_setup_call(py: Python<'_>, operation: WindowsSetupOperation) -> PyResult<()> {
    if !cfg!(target_os = "windows") {
        return Err(UnsupportedPlatformError::new_err(
            "Windows setup is available only on Windows",
        ));
    }
    let native_directory = module_native_directory(py)?;
    py.detach(move || {
        #[cfg(target_os = "windows")]
        {
            let setup_config = cageforge::WindowsSetupConfig::new()
                .with_setup_helper_path(native_directory.join("cageforge-windows-setup.exe"))
                .map_err(setup_error)?
                .with_command_runner_path(
                    native_directory.join("cageforge-windows-command-runner.exe"),
                )
                .map_err(setup_error)?;
            let setup = cageforge::WindowsSetup::new(setup_config);
            match operation {
                WindowsSetupOperation::Install => setup.install().map(|_| ()),
                WindowsSetupOperation::Verify => setup.verify().map(|_| ()),
                WindowsSetupOperation::Uninstall => setup.uninstall(),
            }
            .map_err(setup_error)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            let _ = operation;
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    })
}

fn windows_setup_status(py: Python<'_>) -> PyResult<String> {
    if !cfg!(target_os = "windows") {
        return Err(UnsupportedPlatformError::new_err(
            "Windows setup is available only on Windows",
        ));
    }
    let native_directory = module_native_directory(py)?;
    py.detach(move || {
        #[cfg(target_os = "windows")]
        {
            let setup_config = cageforge::WindowsSetupConfig::new()
                .with_setup_helper_path(native_directory.join("cageforge-windows-setup.exe"))
                .map_err(setup_error)?
                .with_command_runner_path(
                    native_directory.join("cageforge-windows-command-runner.exe"),
                )
                .map_err(setup_error)?;
            match cageforge::WindowsSetup::new(setup_config)
                .status()
                .map_err(setup_error)?
            {
                cageforge::WindowsSetupStatus::Missing { .. } => Ok("missing".to_string()),
                cageforge::WindowsSetupStatus::Stale { .. } => Ok("stale".to_string()),
                cageforge::WindowsSetupStatus::Ready(_) => Ok("ready".to_string()),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    })
}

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
    module.add_class::<RuntimeContext>()?;
    module.add_class::<SandboxProcess>()?;
    module.add_class::<LaunchWarning>()?;
    module.add_class::<ProcessResult>()?;
    module.add_class::<WindowsSetup>()?;
    module.add_class::<PermissionRequest>()?;
    module.add_class::<LocalIpcEndpoint>()?;
    module.add_class::<GrantId>()?;
    module.add_class::<GrantPageCursor>()?;
    module.add_class::<GrantSummary>()?;
    module.add_class::<GrantPage>()?;
    module.add_class::<RevokeResult>()?;
    module.add_class::<PermissionGrant>()?;
    module.add_class::<PermissionEscalationRequest>()?;
    module.add_class::<PermissionApprover>()?;
    module.add_class::<PermissionStore>()?;
    module.add_class::<OwnerDirectoryPolicy>()?;
    module.add_function(wrap_pyfunction!(verify_owner_directory, module)?)?;
    module.add(
        "CageforgeOwnerDirectoryError",
        CageforgeOwnerDirectoryError::type_object(module.py()),
    )?;
    module.add_function(wrap_pyfunction!(native_target, module)?)?;
    let exception_type = CageforgeError::type_object(module.py());
    exception_type.setattr("diagnostic_json", module.py().None())?;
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
