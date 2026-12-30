// SPDX-License-Identifier: Apache-2.0

//! Host-managed helper installations are independent of the installed wheel.
//! Only a verified Rust selection can be passed into a sandbox.

use std::path::PathBuf;

use pyo3::{
    prelude::{Bound, PyErr, PyModule, PyModuleMethods, PyResult, Python, pyclass, pymethods},
    types::{PyBytes, PyBytesMethods},
};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::{CageforgeInitializationError, error::attach_diagnostic_report, options::HelperSource};

/// Select a managed directory. No method changes the installed wheel.
#[gen_stub_pyclass]
#[pyclass(frozen, module = "cageforge._cageforge")]
pub(super) struct HelperManager {
    pub(super) inner: cageforge::HelperManager,
}

/// An absent installation or a verified resource set.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
struct HelperStatus {
    directory: PathBuf,
    verified: Option<NativeHelpers>,
}

/// A verified set for this library version and native target.
#[gen_stub_pyclass]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub(super) struct NativeHelpers {
    pub(super) inner: cageforge::NativeHelpers,
}

#[gen_stub_pymethods]
#[pymethods]
impl HelperManager {
    /// Select an absolute directory for these operations only.
    pub(super) fn directory(&self, path: PathBuf) -> Self {
        Self {
            inner: self.inner.clone().directory(path),
        }
    }

    /// Select a trusted checkout for an explicit build.
    fn source(&self, path: PathBuf) -> Self {
        Self {
            inner: self.inner.clone().source(path),
        }
    }

    /// Supply pins saved independently of the helper directory.
    fn trusted_manifest(&self, data: &Bound<'_, PyBytes>) -> Self {
        Self {
            inner: self.inner.clone().trusted_manifest(data.as_bytes()),
        }
    }

    /// Read pins from an absolute, trusted file outside the selected managed directory.
    fn trusted_manifest_file(&self, py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        py.detach(|| self.inner.clone().trusted_manifest_file(path))
            .map(|inner| Self { inner })
            .map_err(helper_error)
    }

    /// Return the archive URL for this build without downloading anything.
    fn release_url(&self) -> String {
        self.inner.release_url()
    }

    /// Return this build's trusted binary pins if supplied by the packager.
    fn release_manifest<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.inner
            .release_manifest()
            .map(|bytes| PyBytes::new(py, bytes))
    }

    /// Check the SHA-256 digest of one file against this build's trusted pins.
    fn verify_release_file(&self, name: &str, sha256: &str) -> PyResult<()> {
        self.inner
            .verify_release_file(name, sha256)
            .map_err(helper_error)
    }

    /// Check that an existing selection matches this host and remains valid.
    fn validate(&self, py: Python<'_>, helpers: &NativeHelpers) -> PyResult<()> {
        py.detach(|| self.inner.validate(&helpers.inner))
            .map_err(helper_error)
    }

    /// True only for helpers embedded in Rust. Wheels use package resources.
    fn has_embedded(&self) -> bool {
        self.inner.has_embedded()
    }

    /// Return the automatic Rust selection, or None if no source is available.
    fn automatic(&self, py: Python<'_>) -> PyResult<Option<NativeHelpers>> {
        py.detach(|| self.inner.automatic())
            .map(|value| value.map(|inner| NativeHelpers { inner }))
            .map_err(helper_error)
    }

    /// Extract embedded Rust binaries. Wheels have no duplicate embedded set.
    fn embedded(&self, py: Python<'_>) -> PyResult<NativeHelpers> {
        py.detach(|| self.inner.embedded())
            .map(|inner| NativeHelpers { inner })
            .map_err(helper_error)
    }

    /// Permit replacement of an existing managed set during explicit preparation.
    fn replace(&self) -> Self {
        Self {
            inner: self.inner.clone().replace(),
        }
    }

    /// Inspect the selected directory without creating it.
    fn status(&self, py: Python<'_>) -> PyResult<HelperStatus> {
        Ok(
            match py.detach(|| self.inner.status()).map_err(helper_error)? {
                cageforge::HelperStatus::Missing(directory) => HelperStatus {
                    directory,
                    verified: None,
                },
                cageforge::HelperStatus::Verified(inner) => HelperStatus {
                    directory: inner.directory().to_owned(),
                    verified: Some(NativeHelpers { inner }),
                },
            },
        )
    }

    /// Verify an existing set and return its immutable selection.
    pub(super) fn resolve(&self, py: Python<'_>) -> PyResult<NativeHelpers> {
        py.detach(|| self.inner.resolve())
            .map(|inner| NativeHelpers { inner })
            .map_err(helper_error)
    }

    /// Fail if the managed set is missing or invalid.
    fn verify(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.inner.verify()).map_err(helper_error)
    }

    /// Resolve the selected cache without downloading or running Cargo.
    fn prepare(&self, py: Python<'_>) -> PyResult<NativeHelpers> {
        py.detach(|| self.inner.prepare())
            .map(|inner| NativeHelpers { inner })
            .map_err(helper_error)
    }

    /// Explicitly obtain this version's verified archive.
    fn download(&self, py: Python<'_>) -> PyResult<NativeHelpers> {
        py.detach(|| self.inner.download())
            .map(|inner| NativeHelpers { inner })
            .map_err(helper_error)
    }

    /// Explicitly invoke Cargo as an unprivileged user.
    fn build_from_source(&self, py: Python<'_>) -> PyResult<NativeHelpers> {
        py.detach(|| self.inner.build_from_source())
            .map(|inner| NativeHelpers { inner })
            .map_err(helper_error)
    }

    /// Remove only the verified managed set.
    fn remove(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.inner.remove()).map_err(helper_error)
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl NativeHelpers {
    #[getter]
    fn directory(&self) -> PathBuf {
        self.inner.directory().to_owned()
    }

    #[getter]
    fn version(&self) -> &str {
        self.inner.version()
    }

    #[getter]
    fn target(&self) -> &str {
        self.inner.target()
    }

    /// Ordered pairs of component name and SHA-256 digest.
    #[getter]
    fn files(&self) -> Vec<(&str, &str)> {
        self.inner
            .files()
            .iter()
            .map(|file| (file.name(), file.sha256()))
            .collect()
    }

    #[getter]
    fn source(&self) -> HelperSource {
        HelperSource(self.inner.source())
    }

    /// Validate the bytes against the selected pins before returning a private copy.
    fn verified_bytes<'py>(&self, py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = py
            .detach(|| self.inner.verified_bytes(name))
            .map_err(helper_error)?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Verify a SHA-256 digest at handoff to another native API.
    fn check_digest(&self, name: &str, digest: &str) -> PyResult<()> {
        self.inner.check_digest(name, digest).map_err(helper_error)
    }

    /// Export trusted pins. Save them outside the helper directory.
    fn manifest<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.inner.manifest().map_err(helper_error)?,
        ))
    }

    /// Recheck the selected resources against their original pins.
    fn verify(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.inner.verify()).map_err(helper_error)
    }
}

pub(super) fn packaged_helper_report(
    error: &cageforge::HelperError,
) -> cageforge::DiagnosticReport {
    use cageforge::{HelperError, OwnerDirectoryError};

    let mut report = cageforge_bindings_core::helper_report(error);
    let hint = match error {
        HelperError::Permissions(_, OwnerDirectoryError::OwnerMismatch) if cfg!(windows) => {
            "Install the wheel in a virtual environment owned by your account or the built-in Administrators group."
        }
        HelperError::Permissions(_, OwnerDirectoryError::OwnerMismatch) => {
            "Install the wheel in a virtual environment owned by your account or root."
        }
        HelperError::Permissions(_, OwnerDirectoryError::ExcessAccess) if cfg!(windows) => {
            "Other Windows users can change the helpers. Install the wheel in a private virtual environment."
        }
        HelperError::Permissions(_, OwnerDirectoryError::ExcessAccess) => {
            "Use umask 022 or 077, then create a new virtual environment under a directory only you or root can change."
        }
        HelperError::Unsafe(_) | HelperError::Permissions(_, OwnerDirectoryError::ReparsePoint) => {
            "Reinstall the wheel in a private directory. Avoid links in the helper path."
        }
        _ => return report,
    };
    report.hint = Some(hint.into());
    report
}

pub(super) fn packaged_helper_error(error: cageforge::HelperError) -> PyErr {
    initialization_error(packaged_helper_report(&error))
}

pub(super) fn helper_error(error: cageforge::HelperError) -> PyErr {
    initialization_error(cageforge_bindings_core::helper_report(&error))
}

pub(super) fn initialization_error(report: cageforge::DiagnosticReport) -> PyErr {
    attach_diagnostic_report(
        CageforgeInitializationError::new_err(report.render_human()),
        &report,
    )
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<HelperManager>()?;
    module.add_class::<HelperStatus>()?;
    module.add_class::<NativeHelpers>()
}

#[cfg(test)]
mod tests {
    use super::packaged_helper_report;
    use cageforge::{HelperError, OwnerDirectoryError};
    use cageforge_bindings_core::helper_report;

    #[test]
    fn helper_ownership_advice_preserves_the_code_and_distinguishes_other_unsafe_paths() {
        let error = HelperError::Permissions("native".into(), OwnerDirectoryError::OwnerMismatch);
        let report = packaged_helper_report(&error);
        assert_eq!(report.code, "helper_unsafe_path");
        assert_eq!(report.causes[0].code, "owner_directory_owner_mismatch");
        let hint = report.hint.unwrap();
        assert_eq!(hint.contains("Administrators"), cfg!(windows));
        assert_eq!(hint.contains("root"), cfg!(unix));
        let managed = helper_report(&error);
        assert!(managed.hint.unwrap().contains("current user"));
        let unsafe_wheel = packaged_helper_report(&HelperError::Unsafe("native".into()));
        assert!(unsafe_wheel.hint.unwrap().contains("links"));
        let writable = packaged_helper_report(&HelperError::Permissions(
            "native".into(),
            OwnerDirectoryError::ExcessAccess,
        ));
        assert_eq!(writable.causes[0].code, "owner_directory_excess_access");
        assert_eq!(writable.hint.unwrap().contains("umask"), cfg!(unix));
        let denied = helper_report(&HelperError::Permissions(
            "native".into(),
            OwnerDirectoryError::ExcessAccess,
        ));
        assert_eq!(denied.code, report.code);
        assert_eq!(denied.causes[0].code, "owner_directory_excess_access");
        assert!(denied.hint.unwrap().contains("private directory"));
        let unsafe_path = helper_report(&HelperError::Unsafe("native".into()));
        assert!(unsafe_path.hint.is_none());
        assert!(unsafe_path.causes.is_empty());
    }
}
