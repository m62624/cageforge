// SPDX-License-Identifier: Apache-2.0

//! Read-only policy snapshots. No live owner, environment values or runtime handles.

use std::{
    ffi::OsString,
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
};

use pyo3::{
    exceptions::{PyOverflowError, PyValueError},
    prelude::{Bound, PyModule, PyModuleMethods, PyResult, pyclass, pymethods},
};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::{
    options::{
        Access, Builtin, DomainAccess, DomainMode, EnvironmentBase, EnvironmentFilterAction,
        FilesystemMode, Integer, LocalNetworkAccess, NetworkMode, SystemPaths, Temp,
        UnixSocketMode, WindowsNamedPipeMode,
    },
    request::environment_filters,
};

/// A mandatory declaration. Check source before interpreting an area's normalized defaults.
/// Paths contain the selector kind, its optional path or pattern and the access mode.
/// Explicit custom system paths appear among the read-only rules.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub(super) struct CeilingLayer {
    source: CeilingSource,
    filesystem_mode: FilesystemMode,
    paths: Vec<(String, Option<PathBuf>, Access)>,
    protected_relative_paths: Vec<PathBuf>,
    glob_scan_max_depth: Option<usize>,
    system: Option<SystemPaths>,
    temp: Option<Temp>,
    network_mode: NetworkMode,
    network_limits: NetworkLimits,
    domain_mode: DomainMode,
    domains: Vec<(String, DomainAccess)>,
    local_network_access: LocalNetworkAccess,
    unix_socket_mode: UnixSocketMode,
    unix_sockets: Vec<(PathBuf, DomainAccess)>,
    windows_named_pipe_mode: WindowsNamedPipeMode,
    environment_base: EnvironmentBase,
    environment_filters: Vec<(String, EnvironmentFilterAction)>,
    removed_variables: Vec<OsString>,
}

/// Name, base directory and areas explicitly controlled by one owner.
#[gen_stub_pyclass]
#[derive(Clone)]
#[pyclass(frozen, get_all, skip_from_py_object, module = "cageforge._cageforge")]
struct CeilingSource {
    name: Option<String>,
    base_directory: Option<PathBuf>,
    filesystem: bool,
    network: bool,
    local_ipc: bool,
    environment: bool,
}

/// Total proxy payload bytes and concurrent connections. Use positive
/// integers up to 2**64 - 1 bytes and 2**32 - 1 connections. None leaves
/// that resource unlimited by this layer.
/// A session request replaces both fields. Keep the existing value for
/// any field that should stay unchanged.
#[gen_stub_pyclass]
#[pyclass(frozen, eq, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NetworkLimits {
    pub(super) inner: cageforge::NetworkLimits,
}

/// A snapshot of proxy payload admitted in both directions and currently
/// open ingress connections. Limits can change without resetting usage.
#[gen_stub_pyclass]
#[pyclass(frozen, eq, get_all, module = "cageforge._cageforge")]
#[derive(PartialEq, Eq)]
pub(super) struct NetworkUsage {
    bytes: u64,
    connections: usize,
}

/// Effective gateway settings. Durations are milliseconds.
/// An unlimited relay has relay_byte_limit set to None.
#[gen_stub_pyclass]
#[pyclass(frozen, get_all, module = "cageforge._cageforge")]
pub(super) struct GatewayConfig {
    handshake_timeout_ms: u128,
    dns_timeout_ms: u128,
    connect_timeout_ms: u128,
    response_header_timeout_ms: u128,
    relay_idle_timeout_ms: u128,
    max_concurrent_connections: usize,
    max_requests_per_connection: usize,
    max_resolved_addresses: usize,
    http_header_bytes: usize,
    relay_byte_limit: Option<u64>,
}

impl From<&cageforge::CeilingLayer> for CeilingLayer {
    fn from(layer: &cageforge::CeilingLayer) -> Self {
        let fs = layer.policy().filesystem();
        let net = layer.policy().network();
        let env = layer.environment();
        let system = match layer.system() {
            Some(cageforge::SystemPaths::Standard) => Some(SystemPaths(Builtin::Standard)),
            Some(cageforge::SystemPaths::Minimal) => Some(SystemPaths(Builtin::Minimal)),
            Some(cageforge::SystemPaths::Custom(_)) | None => None,
        };
        Self {
            source: layer.source().into(),
            filesystem_mode: FilesystemMode(fs.mode()),
            paths: cageforge_bindings_core::ceiling_paths(layer)
                .into_iter()
                .map(|(kind, path, mode)| {
                    (kind.to_owned(), path.map(Path::to_path_buf), Access(mode))
                })
                .collect(),
            protected_relative_paths: fs.protected_relative_paths().to_vec(),
            glob_scan_max_depth: fs.glob_scan_max_depth().map(|depth| depth.get()),
            system,
            temp: layer.temp().map(Temp),
            network_mode: NetworkMode(net.mode()),
            network_limits: net.network_limits().into(),
            domain_mode: DomainMode(net.domain_mode()),
            domains: net
                .domains()
                .iter()
                .map(|rule| (rule.pattern().to_owned(), DomainAccess(rule.access())))
                .collect(),
            local_network_access: LocalNetworkAccess(net.local_network_access()),
            unix_socket_mode: UnixSocketMode(net.unix_socket_mode()),
            unix_sockets: net
                .unix_sockets()
                .iter()
                .map(|rule| (rule.path().to_owned(), DomainAccess(rule.access())))
                .collect(),
            windows_named_pipe_mode: WindowsNamedPipeMode(net.windows_named_pipe_mode()),
            environment_base: EnvironmentBase(env.base()),
            environment_filters: environment_filters(env),
            removed_variables: env
                .overrides()
                .iter()
                .filter(|(_, value)| matches!(value, cageforge::EnvironmentOverride::Remove))
                .map(|(name, _)| name.clone())
                .collect(),
        }
    }
}

impl From<&cageforge::CeilingSource> for CeilingSource {
    fn from(source: &cageforge::CeilingSource) -> Self {
        Self {
            name: source.name().map(str::to_owned),
            base_directory: source.base_directory().map(Path::to_path_buf),
            filesystem: source.filesystem(),
            network: source.network(),
            local_ipc: source.local_ipc(),
            environment: source.environment(),
        }
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl NetworkLimits {
    #[new]
    #[pyo3(signature = (bytes=None, connections=None))]
    fn new(bytes: Option<Integer>, connections: Option<Integer>) -> PyResult<Self> {
        let bytes = bytes
            .map(|value| {
                NonZeroU64::new(value.0)
                    .ok_or_else(|| PyValueError::new_err("bytes must be positive"))
            })
            .transpose()?;
        let connections = connections
            .map(|value| {
                let count = u32::try_from(value.0).map_err(|_| {
                    PyOverflowError::new_err("connections exceeds the 32-bit limit")
                })?;
                NonZeroU32::new(count)
                    .ok_or_else(|| PyValueError::new_err("connections must be positive"))
            })
            .transpose()?;
        Ok(cageforge::NetworkLimits { bytes, connections }.into())
    }

    #[getter]
    fn bytes(&self) -> Option<u64> {
        self.inner.bytes.map(NonZeroU64::get)
    }

    #[getter]
    fn connections(&self) -> Option<u32> {
        self.inner.connections.map(NonZeroU32::get)
    }
}

impl From<cageforge::NetworkLimits> for NetworkLimits {
    fn from(inner: cageforge::NetworkLimits) -> Self {
        Self { inner }
    }
}

impl From<cageforge::NetworkUsage> for NetworkUsage {
    fn from(usage: cageforge::NetworkUsage) -> Self {
        Self {
            bytes: usage.bytes,
            connections: usage.connections,
        }
    }
}

impl From<cageforge::GatewayConfig> for GatewayConfig {
    fn from(gateway: cageforge::GatewayConfig) -> Self {
        Self {
            handshake_timeout_ms: gateway.handshake_timeout().as_millis(),
            dns_timeout_ms: gateway.dns_timeout().as_millis(),
            connect_timeout_ms: gateway.connect_timeout().as_millis(),
            response_header_timeout_ms: gateway.response_header_timeout().as_millis(),
            relay_idle_timeout_ms: gateway.relay_idle_timeout().as_millis(),
            max_concurrent_connections: gateway.max_concurrent_connections().get(),
            max_requests_per_connection: gateway.max_requests_per_connection().get(),
            max_resolved_addresses: gateway.max_resolved_addresses().get(),
            http_header_bytes: gateway.http_header_bytes().get(),
            relay_byte_limit: gateway.relay_byte_limit().map(|limit| limit.get()),
        }
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<CeilingLayer>()?;
    module.add_class::<CeilingSource>()?;
    module.add_class::<NetworkLimits>()?;
    module.add_class::<NetworkUsage>()?;
    module.add_class::<GatewayConfig>()
}
