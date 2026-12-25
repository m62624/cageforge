// SPDX-License-Identifier: Apache-2.0

//! Windows provisioning stays separate from sandbox creation.

use super::*;

type SetupStats = (u64, usize, bool, Vec<(String, PathBuf, usize)>);

enum WindowsSetupOperation {
    Install,
    InstallMxc,
    InstallAcl,
    InstallBoth,
    Verify,
    Uninstall,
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

    /// Returns `"missing"`, `"stale"`, or `"ready"` without changing setup state.
    #[staticmethod]
    fn status(py: Python<'_>) -> PyResult<String> {
        windows_setup_status(py)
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
            let dir = module_native_directory(py)?;
            py.detach(move || {
                let stats = windows_setup(&dir)?.stats().map_err(setup_error)?;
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
    ) -> PyResult<(usize, usize)> {
        if project.is_some() == all {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Select project or all=True",
            ));
        }
        #[cfg(target_os = "windows")]
        {
            let dir = module_native_directory(py)?;
            py.detach(move || {
                let changes = windows_setup(&dir)?
                    .prune(project.as_deref(), dry_run)
                    .map_err(setup_error)?;
                Ok((changes.restored, changes.shared))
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

    /// Removes the owner-scoped Windows boundary.
    #[staticmethod]
    fn uninstall(py: Python<'_>) -> PyResult<()> {
        windows_setup_call(py, WindowsSetupOperation::Uninstall)
    }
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
            use cageforge::WindowsSetupTarget;
            let setup = windows_setup(&native_directory)?;
            let install = |target| setup.install_for(target).map(|_| ()).map_err(setup_error);
            match operation {
                WindowsSetupOperation::InstallMxc => install(WindowsSetupTarget::Mxc),
                WindowsSetupOperation::InstallAcl => install(WindowsSetupTarget::Acl),
                WindowsSetupOperation::InstallBoth => install(WindowsSetupTarget::Both),
                WindowsSetupOperation::Install => setup.install().map(|_| ()).map_err(setup_error),
                WindowsSetupOperation::Verify => {
                    setup.verify().map(|_| ()).map_err(setup_check_error)
                }
                WindowsSetupOperation::Uninstall => setup.uninstall().map_err(setup_error),
            }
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
            match windows_setup(&native_directory)?
                .status()
                .map_err(setup_check_error)?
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
