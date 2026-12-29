// SPDX-License-Identifier: Apache-2.0

//! Windows provisioning stays separate from sandbox creation.

#[cfg(target_os = "windows")]
use std::path::Path;
use std::path::PathBuf;

use pyo3::prelude::{PyResult, Python, pyclass, pymethods};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

#[cfg(not(target_os = "windows"))]
use super::UnsupportedPlatformError;
use super::WindowsSetup;
#[cfg(target_os = "windows")]
use super::module_native_directory;
#[cfg(target_os = "windows")]
use crate::error::{setup_check_error, setup_error};

/// Read-only snapshot of this user's Windows ACL maintenance.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub struct WindowsMaintenanceStatus {
    /// Absolute path of the installation's maintenance.toml.
    pub path: PathBuf,
    /// The current settings, or built-in values when the file is absent or invalid.
    pub settings: WindowsMaintenanceSettings,
    /// True if the settings file is absent.
    pub uses_defaults: bool,
    /// The reason automatic cleanup is paused, if the settings are invalid.
    pub issue: Option<String>,
    /// Last completed cleanup in Unix seconds, or None before the first cleanup.
    pub last_cleanup_unix_seconds: Option<u64>,
    /// Number of records left for a later cleanup.
    pub deferred_records: u64,
}

/// Immutable settings shared by all applications using this Windows ACL installation.
/// Start with WindowsSetup.maintenance().settings. Each with_* method returns a new copy.
#[gen_stub_pyclass]
#[pyclass(frozen, from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub struct WindowsMaintenanceSettings {
    #[cfg(target_os = "windows")]
    revision: String,
    /// Whether automatic cleanup is enabled. Manual prune remains available.
    #[pyo3(get)]
    enabled: bool,
    /// Hours between scheduled checks.
    #[pyo3(get)]
    check_interval_hours: u32,
    /// Days to retain unused permissions.
    #[pyo3(get)]
    unused_days: u32,
    /// Soft limit for the ACL database in MiB.
    #[pyo3(get)]
    max_database_mib: u32,
    /// Size goal in MiB, below max_database_mib.
    #[pyo3(get)]
    target_database_mib: u32,
    /// Preferred quiet time in seconds before cleanup.
    #[pyo3(get)]
    idle_seconds: u32,
}

/// Read-only snapshot for the requested Windows backend and network mode.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub struct WindowsSetupStatus {
    /// Installation state: `missing`, `stale` or `ready`.
    pub state: String,
    /// `legacy_acl`, `version`, `owner` or `account_identity` for a stale installation.
    /// For `legacy_acl`, install keeps ACL. Check the hint before switching to MXC.
    pub stale_reason: Option<String>,
    /// Suggested action for stale setup. None for missing or ready setup.
    pub hint: Option<String>,
    /// Verified components (`acl` and/or `mxc`). Empty unless the state is ready.
    pub installed_backends: Vec<String>,
    /// Native selection: `acl` or `mxc`.
    pub selected_backend: String,
    /// True for ACL and for MXC Proxy, even when setup is ready.
    pub requires_setup: bool,
    /// Missing component to install. None for stale state or when no installation is needed.
    pub install_target: Option<String>,
}

/// Permission records from Windows setup removal or a later recovery attempt.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub struct WindowsUninstallReport {
    /// Records resolved, or discarded when explicitly requested. Zero for a preview.
    pub restored: u64,
    /// Records still saved. Retry with WindowsSetup.prune_recovery() when the originals are available.
    pub unresolved: u64,
}

/// A snapshot of the Windows ACL permission journal.
#[gen_stub_pyclass]
#[pyclass(frozen, eq, get_all, module = "cageforge._cageforge")]
#[derive(PartialEq, Eq)]
pub struct WindowsSetupStats {
    /// Size of the primary SQLite file in bytes.
    pub database_bytes: u64,
    /// Distinct filesystem objects with saved permissions.
    pub objects: usize,
    /// True if an imported journal needs a full cleanup before selective pruning.
    pub unassigned: bool,
    /// Project associations ordered by ID.
    pub projects: Vec<WindowsProject>,
}

/// One working directory tracked by Windows ACL setup.
#[gen_stub_pyclass]
#[pyclass(
    frozen,
    eq,
    get_all,
    skip_from_py_object,
    module = "cageforge._cageforge"
)]
#[derive(Clone, PartialEq, Eq)]
pub struct WindowsProject {
    /// Stable project ID to pass to WindowsSetup.prune.
    pub id: String,
    /// Display path. The project ID identifies the directory.
    pub root: PathBuf,
    /// Number of associated policies.
    pub profiles: usize,
}

/// ACL object counts for one prune or preview.
#[gen_stub_pyclass]
#[pyclass(frozen, eq, get_all, module = "cageforge._cageforge")]
#[derive(PartialEq, Eq)]
pub struct WindowsPruneReport {
    /// Objects restored, or eligible for restoration in a preview.
    pub restored: usize,
    /// Objects retained because other policies use them.
    pub shared: usize,
}

enum WindowsSetupOperation {
    Install,
    InstallMxc,
    InstallAcl,
    InstallBoth,
    Verify,
}

#[cfg(target_os = "windows")]
impl From<cageforge::WindowsMaintenanceStatus> for WindowsMaintenanceStatus {
    fn from(status: cageforge::WindowsMaintenanceStatus) -> Self {
        let settings = status.settings();
        Self {
            path: status.path().to_path_buf(),
            settings: WindowsMaintenanceSettings {
                revision: settings.revision().to_owned(),
                enabled: settings.enabled(),
                check_interval_hours: settings.check_interval_hours(),
                unused_days: settings.unused_days(),
                max_database_mib: settings.max_database_mib(),
                target_database_mib: settings.target_database_mib(),
                idle_seconds: settings.idle_seconds(),
            },
            uses_defaults: status.uses_defaults(),
            issue: status.issue().map(str::to_owned),
            last_cleanup_unix_seconds: status.last_cleanup_unix_seconds(),
            deferred_records: status.deferred_records(),
        }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl WindowsMaintenanceSettings {
    /// Toggle automatic cleanup for the whole installation.
    fn with_enabled(&self, enabled: bool) -> Self {
        Self {
            enabled,
            ..self.clone()
        }
    }

    /// Set the interval between checks, in hours.
    fn with_check_interval_hours(&self, hours: u32) -> Self {
        Self {
            check_interval_hours: hours,
            ..self.clone()
        }
    }

    /// Set the retention period for unused permissions, in days.
    fn with_unused_days(&self, days: u32) -> Self {
        Self {
            unused_days: days,
            ..self.clone()
        }
    }

    /// Start size-based cleanup above this many MiB.
    fn with_max_database_mib(&self, mib: u32) -> Self {
        Self {
            max_database_mib: mib,
            ..self.clone()
        }
    }

    /// Set the cleanup goal in MiB. Choose a value below the limit.
    fn with_target_database_mib(&self, mib: u32) -> Self {
        Self {
            target_database_mib: mib,
            ..self.clone()
        }
    }

    /// Prefer cleanup after this many quiet seconds.
    fn with_idle_seconds(&self, seconds: u32) -> Self {
        Self {
            idle_seconds: seconds,
            ..self.clone()
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "WindowsMaintenanceSettings(enabled={}, check_interval_hours={}, unused_days={}, max_database_mib={}, target_database_mib={}, idle_seconds={})",
            if self.enabled { "True" } else { "False" },
            self.check_interval_hours,
            self.unused_days,
            self.max_database_mib,
            self.target_database_mib,
            self.idle_seconds
        )
    }
}

#[cfg(target_os = "windows")]
impl From<WindowsMaintenanceSettings> for cageforge::WindowsMaintenanceSettings {
    fn from(settings: WindowsMaintenanceSettings) -> Self {
        Self::from_revision(&settings.revision)
            .with_enabled(settings.enabled)
            .with_check_interval_hours(settings.check_interval_hours)
            .with_unused_days(settings.unused_days)
            .with_max_database_mib(settings.max_database_mib)
            .with_target_database_mib(settings.target_database_mib)
            .with_idle_seconds(settings.idle_seconds)
    }
}

#[cfg(target_os = "windows")]
impl From<cageforge::WindowsUninstallReport> for WindowsUninstallReport {
    fn from(report: cageforge::WindowsUninstallReport) -> Self {
        Self {
            restored: report.restored,
            unresolved: report.unresolved,
        }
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

    /// Install Windows components. Auto prefers MXC.
    /// ACL can start large projects more slowly than MXC. ACL and both create two accounts.
    /// See https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection
    #[staticmethod]
    #[pyo3(signature=(*, backend="auto"))]
    fn install(py: Python<'_>, backend: &str) -> PyResult<()> {
        let operation = match backend {
            "auto" => WindowsSetupOperation::Install,
            "mxc" => WindowsSetupOperation::InstallMxc,
            "acl" => WindowsSetupOperation::InstallAcl,
            "both" => WindowsSetupOperation::InstallBoth,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "Select auto, mxc, acl or both for Windows setup.",
                ));
            }
        };
        windows_setup_call(py, operation)
    }

    /// Check setup without installing or repairing it. Select auto, acl or mxc.
    /// Set uses_proxy=True for Proxy. Offline and Direct use the default.
    #[staticmethod]
    #[pyo3(signature = (*, backend="auto", uses_proxy=false))]
    fn status(py: Python<'_>, backend: &str, uses_proxy: bool) -> PyResult<WindowsSetupStatus> {
        let mode = cageforge::WindowsBackendMode::named(backend).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("Select auto, acl or mxc for a launch.")
        })?;
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            let status = py
                .detach(move || {
                    cageforge::BindingWindowsSetupStatus::read(&setup, mode, uses_proxy)
                })
                .map_err(setup_check_error)?;
            Ok(WindowsSetupStatus {
                state: status.state.into(),
                stale_reason: status.stale_reason.map(String::from),
                hint: status.hint.map(String::from),
                installed_backends: status
                    .installed_backends
                    .iter()
                    .copied()
                    .map(String::from)
                    .collect(),
                selected_backend: status.selected_backend.into(),
                requires_setup: status.requires_setup,
                install_target: status.install_target.map(String::from),
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (py, mode, uses_proxy);
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    }

    /// Requires a ready setup and allows recovery of interrupted state updates.
    #[staticmethod]
    fn verify(py: Python<'_>) -> PyResult<()> {
        windows_setup_call(py, WindowsSetupOperation::Verify)
    }

    /// Read automatic ACL cleanup settings without changing the installation.
    /// Check issue before editing. See https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance
    #[staticmethod]
    fn maintenance(py: Python<'_>) -> PyResult<WindowsMaintenanceStatus> {
        windows_maintenance(py, None)
    }

    /// Atomically update ACL cleanup for every project in this installation.
    /// Pass a copy of maintenance().settings. If another application has edited
    /// the file, read it again and review the changes before retrying.
    #[staticmethod]
    fn update_maintenance(
        py: Python<'_>,
        settings: WindowsMaintenanceSettings,
    ) -> PyResult<WindowsMaintenanceStatus> {
        windows_maintenance(py, Some(settings))
    }

    /// Return the database size, object count, legacy flag and project IDs with paths.
    #[staticmethod]
    fn stats(py: Python<'_>) -> PyResult<WindowsSetupStats> {
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            let stats = py.detach(move || setup.stats()).map_err(setup_error)?;
            let projects = stats
                .projects
                .into_iter()
                .map(|p| WindowsProject {
                    id: p.id,
                    root: p.root,
                    profiles: p.profiles,
                })
                .collect();
            Ok(WindowsSetupStats {
                database_bytes: stats.database_bytes,
                objects: stats.objects,
                unassigned: stats.unassigned,
                projects,
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = py;
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    }

    /// Select one project ID or all projects. Return restored and shared object counts.
    #[staticmethod]
    #[pyo3(signature = (*, project=None, all=false, dry_run=false))]
    fn prune(
        py: Python<'_>,
        project: Option<String>,
        all: bool,
        dry_run: bool,
    ) -> PyResult<WindowsPruneReport> {
        if project.is_some() == all {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Select project or all=True",
            ));
        }
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            let changes = py
                .detach(move || setup.prune(project.as_deref(), dry_run))
                .map_err(setup_error)?;
            Ok(WindowsPruneReport {
                restored: changes.restored,
                shared: changes.shared,
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (py, dry_run);
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    }

    /// Retry saved permissions from past installations without removing the current setup.
    /// Use dry_run=True to count records. discard=True permanently forgets them without restoring permissions.
    #[staticmethod]
    #[pyo3(signature = (*, discard=false, dry_run=false))]
    fn prune_recovery(
        py: Python<'_>,
        discard: bool,
        dry_run: bool,
    ) -> PyResult<WindowsUninstallReport> {
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            py.detach(move || setup.prune_recovery(discard, dry_run))
                .map(Into::into)
                .map_err(setup_error)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (py, discard, dry_run);
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    }

    /// Remove Windows setup, including any ACL accounts. Stop all sandboxes first.
    /// A repeat call retries saved permissions, even after setup is gone.
    #[staticmethod]
    fn uninstall(py: Python<'_>) -> PyResult<WindowsUninstallReport> {
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            py.detach(move || setup.uninstall())
                .map(Into::into)
                .map_err(setup_error)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = py;
            Err(UnsupportedPlatformError::new_err(
                "Windows setup is available only on Windows",
            ))
        }
    }
}

fn windows_maintenance(
    py: Python<'_>,
    settings: Option<WindowsMaintenanceSettings>,
) -> PyResult<WindowsMaintenanceStatus> {
    #[cfg(target_os = "windows")]
    {
        let setup = windows_setup(&module_native_directory(py)?)?;
        py.detach(move || match settings {
            Some(settings) => setup.update_maintenance(settings.into()),
            None => setup.maintenance(),
        })
        .map(Into::into)
        .map_err(setup_check_error)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (py, settings);
        Err(UnsupportedPlatformError::new_err(
            "Windows setup is available only on Windows",
        ))
    }
}

fn windows_setup_call(py: Python<'_>, operation: WindowsSetupOperation) -> PyResult<()> {
    #[cfg(target_os = "windows")]
    {
        use cageforge::WindowsSetupTarget;
        let setup = windows_setup(&module_native_directory(py)?)?;
        let checking = matches!(operation, WindowsSetupOperation::Verify);
        let result = py.detach(move || match operation {
            WindowsSetupOperation::InstallMxc => {
                setup.install_for(WindowsSetupTarget::Mxc).map(|_| ())
            }
            WindowsSetupOperation::InstallAcl => {
                setup.install_for(WindowsSetupTarget::Acl).map(|_| ())
            }
            WindowsSetupOperation::InstallBoth => {
                setup.install_for(WindowsSetupTarget::Both).map(|_| ())
            }
            WindowsSetupOperation::Install => setup.install().map(|_| ()),
            WindowsSetupOperation::Verify => setup.verify().map(|_| ()),
        });
        if checking {
            result.map_err(setup_check_error)
        } else {
            result.map_err(setup_error)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (py, operation);
        Err(UnsupportedPlatformError::new_err(
            "Windows setup is available only on Windows",
        ))
    }
}

#[cfg(target_os = "windows")]
fn windows_setup(native_directory: &Path) -> PyResult<cageforge::WindowsSetup> {
    let setup_config = cageforge::WindowsSetupConfig::new()
        .with_setup_helper_path(
            native_directory.join(cageforge::PackagedNativeResource::WindowsSetup.file_name()),
        )
        .map_err(setup_error)?
        .with_command_runner_path(
            native_directory.join(cageforge::PackagedNativeResource::WindowsRunner.file_name()),
        )
        .map_err(setup_error)?;
    Ok(cageforge::WindowsSetup::new(setup_config))
}
