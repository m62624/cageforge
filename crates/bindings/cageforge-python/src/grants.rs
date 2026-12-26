// SPDX-License-Identifier: Apache-2.0

//! Python methods for permission requests, approvals, pages and revocation.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::{Py, PyAny, PyRef, PyResult, Python, pymethods};
use pyo3_stub_gen::derive::gen_stub_pymethods;

use super::{
    CageforgeInvalidGrantIdError, GrantId, GrantPage, GrantPageCursor, GrantSummary,
    LocalIpcEndpoint, PermissionApprover, PermissionEscalationRequest, PermissionGrant,
    PermissionRequest, PermissionStore, RevokeResult, escalation_inner, grant_inner,
    permission_scope, permission_set_from_parts, request_inner, store_inner,
};
use crate::error::{
    attach_diagnostic_report, escalation_error, escalation_model_error, permission_error,
    permission_model_error, store_error,
};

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
