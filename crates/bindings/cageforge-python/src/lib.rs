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

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

#[cfg(target_os = "linux")]
use std::time::Duration;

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

fn resolve_workspace_roots(
    current_directory: &Path,
    declarations: &[PathBuf],
) -> Result<Vec<PathBuf>, cageforge::PathResolutionError> {
    declarations
        .iter()
        .map(|declaration| cageforge::resolve_lexical_path(current_directory, declaration))
        .collect()
}

fn platform_root(current_directory: &Path) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let _ = current_directory;
        PathBuf::from("/")
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .and_then(|system_root| system_root.parent().map(Path::to_path_buf))
            .filter(|root| root.is_absolute())
            .or_else(|| current_directory.ancestors().last().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from(r"C:\"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

fn platform_minimal_root(current_directory: &Path) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let _ = current_directory;
        PathBuf::from("/usr")
    }
    #[cfg(target_os = "windows")]
    {
        platform_root(current_directory).join(r"Windows\System32")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        current_directory.to_path_buf()
    }
}

fn runtime_context(
    current_directory: &Path,
    workspace_roots: &[PathBuf],
    minimal_path: Option<&Path>,
    executable_roots: &[PathBuf],
) -> Result<cageforge::PathResolutionContext, cageforge::PolicyError> {
    let mut context = cageforge::PathResolutionContext::new()
        .with_root(platform_root(current_directory))?
        .with_minimal_path(
            minimal_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| platform_minimal_root(current_directory)),
        )?
        .with_current_directory(current_directory.to_path_buf())?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        context = context
            .with_tmpdir(std::env::temp_dir())?
            .with_slash_tmp(PathBuf::from("/tmp"))?;
    }
    #[cfg(target_os = "linux")]
    {
        for path in cageforge::linux_minimal_runtime_aliases() {
            context = context.with_minimal_path(path)?;
        }
    }
    #[cfg(target_os = "windows")]
    {
        context = context.with_tmpdir(std::env::temp_dir())?;
    }
    for root in workspace_roots {
        context = context.with_workspace_root(root.clone())?;
    }
    for root in executable_roots {
        context = context.with_executable_root(root.clone())?;
    }
    Ok(context)
}

fn runtime_inputs(
    profile: &cageforge::ResolvedProfile,
    current_directory: &Path,
    minimal_path: Option<&Path>,
) -> Result<
    (
        cageforge::PathResolutionContext,
        cageforge::EffectiveSandbox,
    ),
    cageforge::RuntimeInputError,
> {
    let (context, effective, _, _) =
        runtime_inputs_with_ceiling(profile, current_directory, minimal_path)?;
    Ok((context, effective))
}

fn runtime_inputs_with_ceiling(
    profile: &cageforge::ResolvedProfile,
    current_directory: &Path,
    minimal_path: Option<&Path>,
) -> Result<
    (
        cageforge::PathResolutionContext,
        cageforge::EffectiveSandbox,
        cageforge::EnvironmentSpec,
        cageforge::PolicyCeiling,
    ),
    cageforge::RuntimeInputError,
> {
    let workspace_roots = resolve_workspace_roots(current_directory, profile.workspace_roots())?;
    let context = runtime_context(
        current_directory,
        &workspace_roots,
        minimal_path,
        profile.executable_roots(),
    )?;
    let environment = profile
        .command()
        .map(|command| command.environment().clone())
        .unwrap_or_default();
    let ceiling_policy = if matches!(
        profile.approval().mode(),
        cageforge::PermissionMode::OnDemand | cageforge::PermissionMode::PreflightAndOnDemand
    ) {
        cageforge::SandboxPolicy::full_access()
            .with_windows_named_pipe_mode(profile.policy().network().windows_named_pipe_mode())?
    } else {
        profile.policy().clone()
    };
    let mut ceiling = cageforge::PolicyCeiling::new(ceiling_policy, environment.clone());
    if !workspace_roots.is_empty() {
        ceiling = ceiling.with_workspace_roots(workspace_roots.clone())?;
    }
    let mut composition =
        cageforge::CompositionRequest::new(profile.policy(), &environment, &ceiling);
    if !workspace_roots.is_empty() {
        composition = composition.with_workspace_roots(workspace_roots)?;
    }
    let effective = cageforge::compose(composition)?;
    Ok((context, effective, environment, ceiling))
}

fn native_backend(
    native_directory: &Path,
    network_gateway: cageforge::GatewayConfig,
) -> Result<Box<dyn cageforge::DynSandbox>, cageforge::NativeSandboxError> {
    #[cfg(target_os = "linux")]
    {
        let config = cageforge::NativeSandboxConfig::new()
            .with_system_then_bundled_bubblewrap()
            .with_resource_directory(native_directory.to_path_buf())
            .with_hardening_helper_path(native_directory.join("cageforge-linux-helper"))
            .with_network_gateway(network_gateway)
            .with_default_timeout(Duration::from_secs(300))
            .map_err(|source| cageforge::NativeSandboxError::Initialization {
                source: Box::new(source),
            })?;
        return cageforge::native_sandbox_with(config);
    }
    #[cfg(target_os = "macos")]
    {
        let config = cageforge::NativeSandboxConfig::new()
            .with_helper_executable(native_directory.join("cageforge-macos-helper"))
            .map_err(|source| cageforge::NativeSandboxError::Initialization {
                source: Box::new(source),
            })?
            .with_network_gateway(network_gateway);
        return cageforge::native_sandbox_with(config);
    }
    #[cfg(target_os = "windows")]
    {
        let setup = cageforge::WindowsSetupConfig::new()
            .with_setup_helper_path(native_directory.join("cageforge-windows-setup.exe"))
            .map_err(|source| cageforge::NativeSandboxError::Initialization {
                source: Box::new(source),
            })?
            .with_command_runner_path(native_directory.join("cageforge-windows-command-runner.exe"))
            .map_err(|source| cageforge::NativeSandboxError::Initialization {
                source: Box::new(source),
            })?;
        return cageforge::native_sandbox_with(
            cageforge::NativeSandboxConfig::new()
                .with_setup(setup)
                .with_network_gateway(network_gateway),
        );
    }
    #[allow(unreachable_code)]
    {
        let _ = native_directory;
        let _ = network_gateway;
        Err(cageforge::NativeSandboxError::UnsupportedPlatform {
            target_os: std::env::consts::OS,
        })
    }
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
    let (resolution, effective, environment, ceiling) =
        runtime_inputs_with_ceiling(&profile, &context.0, context.1.as_deref())
            .map_err(runtime_input_error)?;
    let identity = cageforge::PreflightIdentity::new(
        tool_id,
        tool_version,
        manifest_digest,
        config_digest,
        cageforge::PlatformId::current().map_err(|error| configuration_error(error.to_string()))?,
        std::env::consts::ARCH,
    );
    let plan = cageforge::PreflightPlan::from_policy_with_ceiling(
        profile.policy(),
        &resolution,
        effective,
        &environment,
        &ceiling,
        identity,
    )
    .map_err(preflight_permission_error)?;
    if let Some(command) = profile.command() {
        return plan
            .with_process_program(command.command().program().to_string_lossy().into_owned())
            .map(|plan| plan.request().clone())
            .map_err(preflight_permission_error);
    }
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
    let mut parts = argv.into_iter();
    let Some(program) = parts.next() else {
        return Err("command argv must not be empty".to_string());
    };
    let spec = cageforge::CommandSpec::new(program)
        .and_then(|spec| spec.with_args(parts))
        .map_err(|error| error.to_string())?;
    let mut request =
        cageforge::CommandRequest::new(spec).with_stdio(cageforge::StdioSpec::captured());
    if let Some(template) = &state.profile_command {
        request = request
            .with_environment(template.environment().clone())
            .with_stdio(template.stdio())
            .with_timeout_policy(template.timeout_policy());
        if let Some(directory) = template.working_directory() {
            request = request
                .with_working_directory(directory.to_path_buf())
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(request)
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
                runtime_inputs(&profile, &context.0, context.1.as_deref())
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
            let (resolution, effective, environment, ceiling) =
                runtime_inputs_with_ceiling(&profile, &context.0, context.1.as_deref())
                    .map_err(runtime_input_error)?;
            if profile.approval().mode() == cageforge::PermissionMode::Disabled {
                let backend = native_backend(&module_directory, profile.network_gateway().clone())
                    .map_err(initialization_diagnostic_error)?;
                return Ok::<_, PyErr>(RuntimeState {
                    backend,
                    context: resolution,
                    effective: effective.clone(),
                    profile_command: profile.command().cloned(),
                    preflight_required: false,
                    approved_program: None,
                    preflight_plan: None,
                    source: profile.source_context().clone(),
                });
            }
            let identity =
                preflight_identity(request.as_ref(), &toml).map_err(configuration_error)?;
            let plan = cageforge::PreflightPlan::from_policy_with_ceiling(
                profile.policy(),
                &resolution,
                effective.clone(),
                &environment,
                &ceiling,
                identity,
            )
            .map_err(preflight_permission_error)?;
            let plan = if let Some(command) = profile.command() {
                plan.with_process_program(
                    command.command().program().to_string_lossy().into_owned(),
                )
                .map_err(preflight_permission_error)?
            } else {
                plan
            };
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
                None if !requires_grant => effective,
                None => {
                    return Err(preflight_permission_access_error(
                        cageforge::PreflightAccessError::GrantRequired,
                    ));
                }
            };
            let approved_program = profile
                .command()
                .map(|command| command.command().program().to_string_lossy().into_owned());
            let backend = native_backend(&module_directory, profile.network_gateway().clone())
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
            let mut child = cageforge::launch_with_journal(
                runtime.backend.as_ref(),
                backend_request,
                &runtime.context,
                journal,
            )
            .map_err(|error| launch_diagnostic_error(&source, &request, &error))?;
            Ok::<_, PyErr>(ChildState {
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
            })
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
            let mut child = cageforge::launch_with_journal(
                runtime.backend.as_ref(),
                backend_request,
                &context,
                journal,
            )
            .map_err(|error| launch_diagnostic_error(&source, &request, &error))?;
            Ok::<_, PyErr>(ChildState {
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
            })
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
impl PermissionRequest {
    /// Returns the stable JSON representation used by host adapters.
    fn json(&self) -> PyResult<String> {
        serde_json::to_string(request_inner(self)?).map_err(permission_error)
    }

    /// Returns the requesting tool identifier.
    fn tool_id(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.tool_id())
    }
    /// Returns the tool version.
    fn tool_version(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.tool_version())
    }
    /// Returns the selected platform.
    fn platform(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.platform().as_str())
    }
    /// Returns the request digest.
    fn digest(&self) -> PyResult<String> {
        Ok(request_inner(self)?.digest())
    }

    /// Returns the stable ID used by the persistent grant store.
    fn grant_id(&self) -> PyResult<GrantId> {
        Ok(GrantId {
            inner: request_inner(self)?.grant_id(),
        })
    }
    /// Returns filesystem capabilities as `(operation, path)` pairs. Operation
    /// labels are `read`, `write`, `deny`, and `map-executable`.
    fn filesystem(&self) -> PyResult<Vec<(String, String)>> {
        Ok(request_inner(self)?
            .capabilities()
            .filesystem()
            .iter()
            .map(|capability| {
                (
                    capability.operation().as_str().to_owned(),
                    capability.path().to_owned(),
                )
            })
            .collect())
    }
    /// Returns requested network endpoints.
    fn network(&self) -> PyResult<Vec<String>> {
        Ok(request_inner(self)?
            .capabilities()
            .network()
            .iter()
            .map(|capability| capability.endpoint().to_owned())
            .collect())
    }

    /// Returns typed local-IPC endpoint declarations.
    fn local_ipc(&self) -> PyResult<Vec<LocalIpcEndpoint>> {
        Ok(request_inner(self)?
            .capabilities()
            .network()
            .iter()
            .map(|capability| capability.endpoint())
            .filter_map(|endpoint| {
                endpoint
                    .strip_prefix("unix:")
                    .map(|value| LocalIpcEndpoint {
                        kind: "unix_socket".to_owned(),
                        value: value.to_owned(),
                    })
            })
            .collect())
    }

    /// Releases the request and makes later operations fail closed.
    fn close(&mut self) {
        self.inner = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        self.close();
        Ok(false)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PermissionEscalationRequest {
    /// Returns the exact expanded request sent to the trusted host.
    fn json(&self) -> PyResult<String> {
        serde_json::to_string(escalation_inner(self)?.request()).map_err(escalation_error)
    }

    /// Returns the human-readable reason for the requested expansion.
    fn reason(&self) -> PyResult<&str> {
        Ok(escalation_inner(self)?.reason())
    }

    /// Returns additional filesystem capabilities as `(operation, path)`.
    fn filesystem(&self) -> PyResult<Vec<(String, String)>> {
        Ok(escalation_inner(self)?
            .additional()
            .filesystem()
            .iter()
            .map(|capability| {
                (
                    capability.operation().as_str().to_owned(),
                    capability.path().to_owned(),
                )
            })
            .collect())
    }

    /// Returns additional network and local-IPC endpoints.
    fn network(&self) -> PyResult<Vec<String>> {
        Ok(escalation_inner(self)?
            .additional()
            .network()
            .iter()
            .map(|capability| capability.endpoint().to_owned())
            .collect())
    }

    /// Releases the request and makes later operations fail closed.
    fn close(&mut self) {
        self.inner = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        self.close();
        Ok(false)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PermissionApprover {
    /// Creates a session-scoped grant for the complete request.
    #[new]
    fn new() -> Self {
        Self
    }

    /// Approves the complete request through the trusted host capability.
    #[pyo3(signature = (request, scope="session", expires_at=None))]
    fn approve(
        &self,
        request: &PermissionRequest,
        scope: &str,
        expires_at: Option<u64>,
    ) -> PyResult<PermissionGrant> {
        let scope = permission_scope(scope).map_err(permission_model_error)?;
        let request = request_inner(request)?;
        let inner = cageforge::GrantAuthority::new()
            .approve_with(request, request.capabilities().clone(), scope, expires_at)
            .map_err(permission_model_error)?;
        Ok(PermissionGrant { inner: Some(inner) })
    }

    /// Approves all additional capabilities, or an explicit subset, for a
    /// new sandbox relaunch.
    #[pyo3(signature = (request, filesystem=None, network=None, scope="session", expires_at=None))]
    fn approve_escalation(
        &self,
        request: &PermissionEscalationRequest,
        filesystem: Option<Vec<(String, String)>>,
        network: Option<Vec<String>>,
        scope: &str,
        expires_at: Option<u64>,
    ) -> PyResult<PermissionGrant> {
        let request = escalation_inner(request)?;
        let approved = match (filesystem, network) {
            (None, None) => request.additional().clone(),
            (filesystem, network) => permission_set_from_parts(
                filesystem.unwrap_or_default(),
                network.unwrap_or_default(),
            )
            .map_err(escalation_model_error)?,
        };
        let scope = permission_scope(scope).map_err(escalation_model_error)?;
        let inner = cageforge::GrantAuthority::new()
            .approve_escalation(request.request(), approved, scope, expires_at)
            .map_err(escalation_model_error)?;
        Ok(PermissionGrant { inner: Some(inner) })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PermissionStore {
    /// Opens a host-owned permission store at an absolute path.
    #[staticmethod]
    fn open(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        Self::new(py, path)
    }

    /// Opens a host-owned permission store at an absolute path.
    #[new]
    fn new(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let open_path = path.clone();
        let inner =
            py.detach(move || cageforge::PermissionStore::open(open_path).map_err(store_error))?;
        Ok(Self {
            inner: Some(Arc::new(inner)),
            path,
        })
    }

    /// Returns the configured store path.
    fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// Returns a valid persisted grant for the exact request, if present.
    fn get(
        &self,
        py: Python<'_>,
        request: &PermissionRequest,
    ) -> PyResult<Option<PermissionGrant>> {
        let store = store_inner(self)?.clone();
        let request = request_inner(request)?.clone();
        py.detach(move || {
            store
                .get(&request)
                .map(|grant| grant.map(|inner| PermissionGrant { inner: Some(inner) }))
                .map_err(store_error)
        })
    }

    /// Persists a persistent grant after validating it against the request.
    fn put(
        &self,
        py: Python<'_>,
        grant: &PermissionGrant,
        request: &PermissionRequest,
    ) -> PyResult<()> {
        let store = store_inner(self)?.clone();
        let grant = grant_inner(grant)?.clone();
        let request = request_inner(request)?.clone();
        py.detach(move || store.put(&grant, &request).map_err(store_error))
    }

    /// Lists one bounded page of safe persistent-grant summaries.
    #[pyo3(signature = (page_size=50, cursor=None))]
    fn list_page(
        &self,
        py: Python<'_>,
        page_size: usize,
        cursor: Option<&GrantPageCursor>,
    ) -> PyResult<GrantPage> {
        let store = store_inner(self)?.clone();
        let cursor = cursor.map(|value| value.inner.clone());
        py.detach(move || {
            let request =
                cageforge::GrantPageRequest::new(page_size, cursor).map_err(store_error)?;
            let page = store.list_page(request).map_err(store_error)?;
            Ok(GrantPage {
                entries: page
                    .entries()
                    .iter()
                    .map(|entry| GrantSummary {
                        id: GrantId { inner: entry.id },
                        tool_id: entry.tool_id.clone(),
                        tool_version: entry.tool_version.clone(),
                        platform: entry.platform.as_str().to_owned(),
                        architecture: entry.architecture.clone(),
                        scope: format!("{:?}", entry.scope).to_lowercase(),
                        issued_at: entry.issued_at,
                        expires_at: entry.expires_at,
                    })
                    .collect(),
                next_cursor: page
                    .next_cursor()
                    .cloned()
                    .map(|inner| GrantPageCursor { inner }),
            })
        })
    }

    /// Revokes one persistent grant for future launches.
    fn revoke(&self, py: Python<'_>, id: &GrantId) -> PyResult<RevokeResult> {
        let store = store_inner(self)?.clone();
        let id = id.inner;
        py.detach(move || {
            store
                .revoke(id)
                .map(|result| RevokeResult {
                    value: match result {
                        cageforge::RevokeResult::Revoked => "revoked".to_owned(),
                        cageforge::RevokeResult::NotFound => "not-found".to_owned(),
                    },
                })
                .map_err(store_error)
        })
    }

    /// Revokes all persistent grants while retaining the store file.
    fn revoke_all(&self, py: Python<'_>) -> PyResult<()> {
        let store = store_inner(self)?.clone();
        py.detach(move || store.revoke_all().map_err(store_error))
    }

    /// Releases the store and makes later operations fail closed.
    fn close(&mut self) {
        self.inner = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        self.close();
        Ok(false)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PermissionGrant {
    /// Returns the digest of the request this grant authorizes.
    fn request_digest(&self) -> PyResult<&str> {
        Ok(grant_inner(self)?.request_digest())
    }

    /// Returns the grant lifetime as `launch`, `session`, or `persistent`.
    fn scope(&self) -> PyResult<String> {
        Ok(format!("{:?}", grant_inner(self)?.scope()).to_lowercase())
    }

    /// Returns the optional Unix expiration timestamp.
    fn expires_at(&self) -> PyResult<Option<u64>> {
        Ok(grant_inner(self)?.expires_at())
    }

    /// Releases the grant and makes later operations fail closed.
    fn close(&mut self) {
        self.inner = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _ty: Option<Py<PyAny>>,
        _value: Option<Py<PyAny>>,
        _traceback: Option<Py<PyAny>>,
    ) -> PyResult<bool> {
        self.close();
        Ok(false)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl GrantId {
    /// Parses a stable hexadecimal grant ID.
    #[staticmethod]
    fn from_hex(value: &str) -> PyResult<Self> {
        cageforge::GrantId::from_hex(value)
            .map(|inner| Self { inner })
            .map_err(|error| {
                let report = cageforge::permission_diagnostic_report(&error);
                attach_diagnostic_report(
                    CageforgeInvalidGrantIdError::new_err(report.render_human()),
                    &report,
                )
            })
    }

    /// Returns the canonical lowercase hexadecimal ID.
    fn hex(&self) -> String {
        self.inner.to_hex()
    }

    fn __str__(&self) -> String {
        self.hex()
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl GrantPageCursor {
    /// Returns the opaque cursor token.
    fn token(&self) -> String {
        self.inner.to_token()
    }

    /// Parses a cursor token returned by a previous page.
    #[staticmethod]
    fn from_token(value: &str) -> PyResult<Self> {
        cageforge::GrantPageCursor::from_token(value)
            .map(|inner| Self { inner })
            .map_err(store_error)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl RevokeResult {
    /// Returns `revoked` or `not-found`.
    fn value(&self) -> &str {
        &self.value
    }

    fn __str__(&self) -> &str {
        &self.value
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl SandboxProcess {
    /// Advisories for this launch in reporting order.
    #[getter]
    fn warnings(&self) -> Vec<LaunchWarning> {
        self.state
            .warnings
            .iter()
            .map(|warning| LaunchWarning {
                code: warning.code.to_owned(),
                message: warning.message.to_owned(),
            })
            .collect()
    }

    /// Returns the native process identifier.
    fn id(&self, py: Python<'_>) -> PyResult<u32> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let child = state.child.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })?;
            Ok(child.id())
        })
        .map_err(process_call_error)
    }

    /// Returns whether stdin is connected to a pipe.
    fn has_stdin(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stdin)
    }

    /// Returns whether stdout is connected to a pipe.
    fn has_stdout(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stdout)
    }

    /// Returns whether stderr is connected to a pipe.
    fn has_stderr(&self, py: Python<'_>) -> PyResult<bool> {
        stream_present(py, &self.state, StreamKind::Stderr)
    }

    /// Reads up to `size` bytes from stdout.
    fn read_stdout(&self, py: Python<'_>, size: usize) -> PyResult<Py<PyBytes>> {
        read_stream(py, &self.state, StreamKind::Stdout, size)
    }

    /// Reads up to `size` bytes from stderr.
    fn read_stderr(&self, py: Python<'_>, size: usize) -> PyResult<Py<PyBytes>> {
        read_stream(py, &self.state, StreamKind::Stderr, size)
    }

    /// Writes bytes to stdin and returns the number written.
    fn write_stdin(&self, py: Python<'_>, data: Vec<u8>) -> PyResult<usize> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let mut stream = state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take()
                .ok_or_else(|| ProcessCallError::Stream(ProcessAccessError::StreamUnavailable))?;
            let result = stream.write(&data).map_err(|source| {
                ProcessCallError::Stream(ProcessAccessError::WriteFailed { source })
            });
            state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .replace(stream);
            result
        })
        .map_err(process_call_error)
    }

    /// Closes the stdin pipe.
    fn close_stdin(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take();
            Ok(())
        })
        .map_err(process_call_error)
    }

    /// Returns the result without waiting, or `None` while running.
    fn try_wait(&self, py: Python<'_>) -> PyResult<Option<ProcessResult>> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            let mut child = state.child.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })?;
            if let Some(status) = *state.completed_status.lock().map_err(|_| {
                ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
            })? {
                return Ok(Some(ProcessResult { exit_code: status }));
            }
            let status = child.try_wait().map_err(ProcessCallError::Native)?;
            if let Some(value) = status_value(status) {
                *state.completed_status.lock().map_err(|_| {
                    ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                })? = Some(value);
                return Ok(Some(ProcessResult { exit_code: value }));
            }
            Ok(None)
        })
        .map_err(process_call_error)
    }

    /// Waits until the process exits or its configured timeout fires.
    fn wait(&self, py: Python<'_>) -> PyResult<ProcessResult> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            loop {
                {
                    let mut child = state.child.lock().map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })?;
                    if let Some(status) = *state.completed_status.lock().map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })? {
                        return Ok(ProcessResult { exit_code: status });
                    }
                    if let Some(value) =
                        status_value(child.try_wait().map_err(ProcessCallError::Native)?)
                    {
                        *state.completed_status.lock().map_err(|_| {
                            ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                        })? = Some(value);
                        return Ok(ProcessResult { exit_code: value });
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
        .map_err(process_call_error)
    }

    /// Terminates and confirms the complete sandbox boundary.
    fn kill(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            let _operation = begin_operation(&state)?;
            terminate_child(&state)
        })
        .map_err(process_call_error)
    }

    /// Terminates the process if needed and releases its native streams.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        py.detach(move || {
            {
                let mut lifecycle = state.lifecycle.lock().map_err(|_| {
                    ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                })?;
                while lifecycle.closing && !lifecycle.closed {
                    lifecycle = state.no_active_operations.wait(lifecycle).map_err(|_| {
                        ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable)
                    })?;
                }
                if lifecycle.closed {
                    return Ok(());
                }
                lifecycle.closing = true;
            }
            let termination = terminate_child(&state);
            let completion = (|| {
                let mut lifecycle = state
                    .lifecycle
                    .lock()
                    .map_err(|_| ProcessAccessError::ProcessStateUnavailable)?;
                while lifecycle.active_operations != 0 {
                    lifecycle = state
                        .no_active_operations
                        .wait(lifecycle)
                        .map_err(|_| ProcessAccessError::ProcessStateUnavailable)?;
                }
                lifecycle.closed = true;
                lifecycle.closing = false;
                state.no_active_operations.notify_all();
                Ok(())
            })();
            combine_close_results(termination, completion)
        })
        .map_err(process_call_error)
    }

    /// Compatibility alias for `wait()`.
    fn wait_for(&self, py: Python<'_>) -> PyResult<ProcessResult> {
        self.wait(py)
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

#[derive(Clone, Copy)]
enum StreamKind {
    Stdin,
    Stdout,
    Stderr,
}

fn stream_present(py: Python<'_>, state: &Arc<ChildState>, stream: StreamKind) -> PyResult<bool> {
    let state = Arc::clone(state);
    py.detach(move || {
        let _operation = begin_operation(&state)?;
        let present = match stream {
            StreamKind::Stdin => state
                .stdin
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
            StreamKind::Stdout => state
                .stdout
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
            StreamKind::Stderr => state
                .stderr
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .is_some(),
        };
        Ok(present)
    })
    .map_err(process_call_error)
}

fn begin_operation(state: &Arc<ChildState>) -> Result<OperationGuard, ProcessCallError> {
    let mut lifecycle = state
        .lifecycle
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    if lifecycle.closing || lifecycle.closed {
        return Err(ProcessCallError::Process(ProcessAccessError::ProcessClosed));
    }
    lifecycle.active_operations += 1;
    Ok(OperationGuard {
        state: Arc::clone(state),
    })
}

fn terminate_child(state: &Arc<ChildState>) -> Result<(), ProcessCallError> {
    let mut child = state
        .child
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    let mut completed_status = state
        .completed_status
        .lock()
        .map_err(|_| ProcessCallError::Process(ProcessAccessError::ProcessStateUnavailable))?;
    if completed_status.is_some() {
        return Ok(());
    }
    child.kill().map_err(ProcessCallError::Native)?;
    *completed_status = Some(None);
    Ok(())
}

// Preserve independently returned failures without retrying or changing
// either operation. Lifecycle completion follows the termination attempt.
fn combine_close_results(
    termination: Result<(), ProcessCallError>,
    completion: Result<(), ProcessAccessError>,
) -> Result<(), ProcessCallError> {
    match (termination, completion) {
        (Err(primary), Err(secondary)) => Err(ProcessCallError::CloseWithRelated {
            primary: Box::new(primary),
            secondary,
        }),
        (Err(primary), Ok(())) => Err(primary),
        (Ok(()), Err(secondary)) => Err(ProcessCallError::Process(secondary)),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn read_stream(
    py: Python<'_>,
    state: &Arc<ChildState>,
    stream: StreamKind,
    size: usize,
) -> PyResult<Py<PyBytes>> {
    if size == 0 {
        return Ok(PyBytes::new(py, &[]).unbind());
    }
    let state = Arc::clone(state);
    let bytes = py
        .detach(move || {
            let _operation = begin_operation(&state)?;
            let target = match stream {
                StreamKind::Stdout => &state.stdout,
                StreamKind::Stderr => &state.stderr,
                StreamKind::Stdin => {
                    return Err(ProcessCallError::Stream(
                        ProcessAccessError::StreamDirectionUnsupported,
                    ));
                }
            };
            let mut stream = target
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .take()
                .ok_or_else(|| ProcessCallError::Stream(ProcessAccessError::StreamUnavailable))?;
            let result = (|| {
                let mut bytes = vec![0_u8; size];
                let count = stream.read(&mut bytes).map_err(|source| {
                    ProcessCallError::Stream(ProcessAccessError::ReadFailed { source })
                })?;
                bytes.truncate(count);
                Ok::<_, ProcessCallError>(bytes)
            })();
            target
                .lock()
                .map_err(|_| ProcessCallError::Stream(ProcessAccessError::StreamStateUnavailable))?
                .replace(stream);
            result
        })
        .map_err(process_call_error)?;
    Ok(PyBytes::new(py, &bytes).unbind())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_result_retains_independently_returned_failures() {
        // Pure typed results exercise the private presentation contract, not
        // native lifecycle behavior or any mechanism for inducing failure.
        let primary = || {
            ProcessCallError::Native(cageforge::SandboxExecutionError::Kill {
                source: Box::new(std::io::Error::other("fixture")),
            })
        };
        let secondary = || ProcessAccessError::ProcessStateUnavailable;
        let Err(combined) = combine_close_results(Err(primary()), Err(secondary())) else {
            panic!("expected both failures");
        };
        let first = process_call_report(&primary());
        let second = secondary().diagnostic_report();
        let report = process_call_report(&combined);
        assert_eq!(report, first.clone().with_related(second.clone()));
        assert_eq!(report.related.len(), 1);
        Python::initialize();
        Python::attach(|py| {
            let exception = process_call_error(combined);
            assert!(exception.is_instance_of::<CageforgeProcessError>(py));
            let json: String = exception
                .value(py)
                .getattr("diagnostic_json")
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&json).unwrap(),
                serde_json::to_value(&report).unwrap()
            );
        });

        let Err(first_only) = combine_close_results(Err(primary()), Ok(())) else {
            panic!("expected primary failure");
        };
        assert_eq!(process_call_report(&first_only), first);
        let Err(second_only) = combine_close_results(Ok(()), Err(secondary())) else {
            panic!("expected secondary failure");
        };
        assert_eq!(process_call_report(&second_only), second);
        assert!(combine_close_results(Ok(()), Ok(())).is_ok());
        let Err(repeated) = combine_close_results(
            Err(ProcessCallError::Process(secondary())),
            Err(secondary()),
        ) else {
            panic!("expected repeated failures");
        };
        let repeated_report = process_call_report(&repeated);
        assert_eq!(repeated_report.code, repeated_report.related[0].code);
    }
}
