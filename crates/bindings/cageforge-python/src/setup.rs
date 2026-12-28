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

type SetupStats = (u64, usize, bool, Vec<(String, PathBuf, usize)>);

enum WindowsSetupOperation {
    Install,
    InstallMxc,
    InstallAcl,
    InstallBoth,
    Verify,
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

    /// Return the database size, object count, legacy flag and project IDs with paths.
    #[staticmethod]
    fn stats(py: Python<'_>) -> PyResult<SetupStats> {
        #[cfg(target_os = "windows")]
        {
            let setup = windows_setup(&module_native_directory(py)?)?;
            let stats = py.detach(move || setup.stats()).map_err(setup_error)?;
            let projects = stats
                .projects
                .into_iter()
                .map(|p| (p.id, p.root, p.profiles))
                .collect();
            Ok((
                stats.database_bytes,
                stats.objects,
                stats.unassigned,
                projects,
            ))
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
    ) -> PyResult<(usize, usize)> {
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
            Ok((changes.restored, changes.shared))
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
