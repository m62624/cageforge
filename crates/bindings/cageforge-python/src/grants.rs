// SPDX-License-Identifier: Apache-2.0

//! Python methods for permission requests, approvals, pages and revocation.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pyo3::prelude::{Py, PyAny, PyRef, PyResult, Python, pymethods};
use pyo3_stub_gen::derive::gen_stub_pymethods;

use super::{
    CageforgeInvalidGrantIdError, GrantId, GrantPage, GrantPageCursor, GrantSummary,
    LocalIpcEndpoint, PermissionGrant, PermissionRequest, PermissionStore, RevokeResult,
    grant_inner, permission_scope, request_inner, store_inner,
};
use crate::access::PermissionSet;
use crate::error::{
    attach_diagnostic_report, permission_error, permission_model_error, store_error,
};
use crate::options::{Integer, PermissionScope};

#[gen_stub_pymethods]
#[pymethods]
impl PermissionRequest {
    fn _approve(&self, scope: &str) -> PyResult<PermissionGrant> {
        let scope = permission_scope(scope).map_err(permission_model_error)?;
        let inner = cageforge::GrantAuthority::new()
            .approve(request_inner(self)?, scope)
            .map_err(super::access::runtime_error)?;
        Ok(PermissionGrant { inner: Some(inner) })
    }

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

    /// Architecture of the target used for this request.
    fn architecture(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.architecture())
    }

    /// Manifest identity supplied by the host or the binding.
    fn manifest_digest(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.manifest_digest())
    }

    /// Configuration identity supplied by the host or computed from normalized TOML.
    fn config_digest(&self) -> PyResult<&str> {
        Ok(request_inner(self)?.config_digest())
    }

    /// The owner's private Linux display mode covered by this request.
    fn linux_gui(&self) -> PyResult<crate::options::LinuxGuiMode> {
        let display = request_inner(self)?.private_display();
        Ok(crate::options::LinuxGuiMode(
            cageforge_bindings_core::review_linux_gui(display),
        ))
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
    /// labels are `read`, `write`, and `deny`.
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
impl PermissionStore {
    fn _get_launch(
        &self,
        py: Python<'_>,
        request: &super::access::LaunchRequest,
    ) -> PyResult<Option<super::access::LaunchGrant>> {
        let _active = store_inner(self)?;
        py.detach(|| {
            let store = cageforge::PermissionStore::open(&self.path)?;
            request.inner.get(&store)
        })
        .map(|g| g.map(super::access::LaunchGrant::new))
        .map_err(super::access::runtime_error)
    }

    fn _put_launch(
        &self,
        py: Python<'_>,
        grant: &super::access::LaunchGrant,
        request: &super::access::LaunchRequest,
    ) -> PyResult<()> {
        let _active = store_inner(self)?;
        py.detach(|| {
            let store = cageforge::PermissionStore::open(&self.path)?;
            request.inner.put(&store, &grant.inner)
        })
        .map_err(super::access::runtime_error)
    }

    /// Opens a host-owned permission store at an absolute path.
    #[staticmethod]
    fn open(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        Self::new(py, path)
    }

    /// Opens a host-owned permission store at an absolute path.
    #[new]
    fn new(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let open_path = path.clone();
        let inner = py
            .detach(move || cageforge::HostPermissionStore::open(open_path))
            .map_err(store_error)?;
        Ok(Self {
            inner: Mutex::new(Some(Arc::new(inner))),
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
        let store = store_inner(self)?;
        let request = request_inner(request)?.clone();
        py.detach(move || store.get(&request))
            .map(|grant| grant.map(|inner| PermissionGrant { inner: Some(inner) }))
            .map_err(store_error)
    }

    /// Persists a persistent grant after validating it against the request.
    fn put(
        &self,
        py: Python<'_>,
        grant: &PermissionGrant,
        request: &PermissionRequest,
    ) -> PyResult<()> {
        let store = store_inner(self)?;
        let grant = grant_inner(grant)?.clone();
        let request = request_inner(request)?.clone();
        py.detach(move || store.put(&grant, &request))
            .map_err(store_error)
    }

    /// Lists one bounded page of safe persistent-grant summaries.
    #[pyo3(signature = (page_size=50, cursor=None))]
    fn list_page(
        &self,
        py: Python<'_>,
        page_size: usize,
        cursor: Option<&GrantPageCursor>,
    ) -> PyResult<GrantPage> {
        let store = store_inner(self)?;
        let cursor = cursor.map(|value| value.inner.clone());
        let request = cageforge::GrantPageRequest::new(page_size, cursor).map_err(store_error)?;
        let page = py
            .detach(move || store.list_page(request))
            .map_err(store_error)?;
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
                    scope: PermissionScope(entry.scope),
                    issued_at: entry.issued_at,
                    expires_at: entry.expires_at,
                })
                .collect(),
            next_cursor: page
                .next_cursor()
                .cloned()
                .map(|inner| GrantPageCursor { inner }),
        })
    }

    /// Revokes one persistent grant for future launches.
    fn revoke(&self, py: Python<'_>, id: &GrantId) -> PyResult<RevokeResult> {
        let store = store_inner(self)?;
        let id = id.inner;
        py.detach(move || store.revoke(id))
            .map(|result| RevokeResult {
                value: match result {
                    cageforge::RevokeResult::Revoked => "revoked".to_owned(),
                    cageforge::RevokeResult::NotFound => "not-found".to_owned(),
                },
            })
            .map_err(store_error)
    }

    /// Revokes all persistent grants while retaining the store file.
    fn revoke_all(&self, py: Python<'_>) -> PyResult<()> {
        let store = store_inner(self)?;
        py.detach(move || store.revoke_all()).map_err(store_error)
    }

    /// Releases the store and makes later operations fail closed.
    fn close(&self) -> PyResult<()> {
        self.inner
            .lock()
            .map_err(|_| permission_error("permission store unavailable"))?
            .take();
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
impl PermissionGrant {
    /// Returns the digest of the request this grant authorizes.
    fn request_digest(&self) -> PyResult<&str> {
        Ok(grant_inner(self)?.request_digest())
    }

    /// Returns the grant lifetime as `launch`, `session`, or `persistent`.
    fn scope(&self) -> PyResult<PermissionScope> {
        Ok(PermissionScope(grant_inner(self)?.scope()))
    }

    /// Returns the optional Unix expiration timestamp.
    fn expires_at(&self) -> PyResult<Option<u64>> {
        Ok(grant_inner(self)?.expires_at())
    }

    /// Unix timestamp in seconds when the host issued this grant.
    fn issued_at(&self) -> PyResult<u64> {
        Ok(grant_inner(self)?.issued_at())
    }

    /// The approved capabilities, which may be a subset of the request.
    fn approved(&self) -> PyResult<PermissionSet> {
        Ok(PermissionSet::new(grant_inner(self)?.approved()))
    }

    /// Check the request identity and subset. Expiration is checked separately.
    fn matches(&self, request: &PermissionRequest) -> PyResult<bool> {
        Ok(grant_inner(self)?.matches(request_inner(request)?))
    }

    /// Check expiration at a Unix timestamp in seconds.
    fn is_valid_at(&self, unix_seconds: Integer) -> PyResult<bool> {
        Ok(grant_inner(self)?.is_valid_at(unix_seconds.0))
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
