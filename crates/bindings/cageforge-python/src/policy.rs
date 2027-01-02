// SPDX-License-Identifier: Apache-2.0

//! Bind compact declarations and trusted documents to the Rust resolver.
//! Each builder captures a single host base, independently of any other policy.

use std::path::{Path, PathBuf};

use cageforge::{ApprovalConfig, Config};
use cageforge_bindings_core::BindingProfile;
use pyo3::prelude::{
    Bound, PyModule, PyModuleMethods, PyRefMut, PyResult, Python, pyclass, pymethods,
};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::{
    Cageforge, NativeHelpers, RuntimeContext,
    error::{
        configuration_diagnostic_error, configuration_error, permission_model_error,
        runtime_input_error,
    },
    options::{
        Access, ApprovalPersistence, Builtin, DomainAccess, Integer, LinuxGuiMode, PermissionMode,
        SystemPaths, Temp, WindowsBackend,
    },
    review::NetworkLimits,
};

/// A compact profile. Use TOML for complex static policy.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
pub(super) struct SandboxBuilder {
    declarations: Declarations,
    current_dir: Option<PathBuf>,
    env: Vec<(String, String)>,
    approval: ApprovalConfig,
    linux_gui: LinuxGuiMode,
    backend: WindowsBackend,
    ceiling: Option<PolicyCeiling>,
    helpers: Option<NativeHelpers>,
}

/// A maximum policy. Omitted areas impose no extra limit.
#[gen_stub_pyclass]
#[pyclass(module = "cageforge._cageforge")]
struct PolicyCeilingBuilder {
    declarations: Declarations,
}

struct Declarations {
    context: RuntimeContext,
    paths: Option<Vec<(PathBuf, Access)>>,
    domains: Vec<(String, cageforge::DomainAccess)>,
    system: Option<SystemPaths>,
    system_paths: Option<Vec<PathBuf>>,
    temp: Option<Temp>,
    offline: bool,
    network_limits: Option<cageforge::NetworkLimits>,
    pipes: bool,
    sockets: bool,
}

/// Immutable owner limits, reusable with multiple independent profiles.
#[gen_stub_pyclass]
#[pyclass(frozen, skip_from_py_object, module = "cageforge._cageforge")]
#[derive(Clone)]
pub(super) struct PolicyCeiling {
    pub(super) inner: cageforge::PolicyCeiling,
}

macro_rules! declarations {
    ($builder:ident, $( $extra:item ),* $(,)?) => {
        #[gen_stub_pymethods]
        #[pymethods]
        impl $builder {
            /// Declare access to one path. A relative path uses the builder's base.
            /// A DENY here also blocks future requests for its descendants.
            fn path(mut slf: PyRefMut<'_, Self>, path: PathBuf, access: Access) -> PyRefMut<'_, Self> {
                slf.declarations.paths.get_or_insert_default().push((path, access));
                slf
            }

            /// Declare the same access for a collection of paths. On an owner
            /// ceiling an empty list closes access to paths outside the system set.
            fn paths(mut slf: PyRefMut<'_, Self>, paths: Vec<PathBuf>, access: Access) -> PyRefMut<'_, Self> {
                slf.declarations.paths.get_or_insert_default().extend(paths.into_iter().map(|p| (p, access)));
                slf
            }

            /// Set access for a host, IP or CIDR with an optional port or range.
            /// For example, `192.168.0.0/24:443` or `[fd12:3456::/48]:8000-8099`.
            /// A CIDR ALLOW covers IP literals only. A DENY also checks DNS answers.
            /// A DENY here cannot be lifted by a later session grant.
            fn net(mut slf: PyRefMut<'_, Self>, domain: String, access: DomainAccess) -> PyRefMut<'_, Self> {
                if !Self::OWNER_LIMIT {
                    slf.declarations.offline = false;
                }
                slf.declarations.domains.push((domain, access.0));
                slf
            }

            /// Limit total proxy payload and simultaneous connections. This
            /// grants no destinations and preserves the per-request gateway settings.
            /// The sandbox builder writes a TOML profile, so its initial byte
            /// limit cannot exceed 2**63 - 1.
            fn network_limits<'py>(mut slf: PyRefMut<'py, Self>, limits: &NetworkLimits) -> PyRefMut<'py, Self> {
                slf.declarations.network_limits = Some(limits.inner);
                slf
            }

            /// Disable IP networking. This clears earlier destinations on a sandbox
            /// builder. A ceiling rejects a mix of offline and destination rules.
            fn offline(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
                if !Self::OWNER_LIMIT {
                    slf.declarations.domains.clear();
                }
                slf.declarations.offline = true;
                slf
            }

            /// Select a built-in set of read-only system files.
            fn system(mut slf: PyRefMut<'_, Self>, system: SystemPaths) -> PyRefMut<'_, Self> {
                slf.declarations.system_paths = None;
                slf.declarations.system = Some(system);
                slf
            }

            /// Supply an explicit set of absolute read-only system paths.
            fn system_paths(mut slf: PyRefMut<'_, Self>, paths: Vec<PathBuf>) -> PyRefMut<'_, Self> {
                slf.declarations.system = None;
                slf.declarations.system_paths = Some(paths);
                slf
            }

            fn temp(mut slf: PyRefMut<'_, Self>, mode: Temp) -> PyRefMut<'_, Self> {
                slf.declarations.temp = Some(mode);
                slf
            }

            /// Accept the OS named pipe policy on Windows.
            fn windows_os_pipes(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
                slf.declarations.pipes = true;
                slf
            }

            /// Accept the OS Unix socket policy on Windows.
            fn windows_os_sockets(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
                slf.declarations.sockets = true;
                slf
            }

            $($extra)*
        }
    };
}

impl PolicyCeilingBuilder {
    const OWNER_LIMIT: bool = true;
}

impl SandboxBuilder {
    const OWNER_LIMIT: bool = false;

    pub(super) fn new(context: Option<&RuntimeContext>) -> PyResult<Self> {
        Ok(Self {
            declarations: Declarations::new(context)?,
            current_dir: None,
            env: Vec::new(),
            approval: ApprovalConfig::default(),
            linux_gui: LinuxGuiMode(cageforge::LinuxGuiMode::Disabled),
            backend: WindowsBackend(cageforge::WindowsBackendMode::Auto),
            ceiling: None,
            helpers: None,
        })
    }
}

declarations!(
    SandboxBuilder,
    /// Set the default child directory without granting access or changing the policy base.
    fn current_dir(mut slf: PyRefMut<'_, Self>, path: PathBuf) -> PyRefMut<'_, Self> {
        slf.current_dir = Some(path);
        slf
    },
    /// Set a default environment variable. A command can override or remove it.
    fn env(mut slf: PyRefMut<'_, Self>, name: String, value: String) -> PyRefMut<'_, Self> {
        slf.env.push((name, value));
        slf
    },
    /// Give each Linux command a private display. Disabled by default.
    /// Keep the command offline or allow destinations through the proxy.
    /// AUTO offers the available protocols. WAYLAND or X11 requires that protocol.
    /// An explicit request on another OS raises UnsupportedPlatformError at build().
    fn linux_gui(mut slf: PyRefMut<'_, Self>, mode: LinuxGuiMode) -> PyRefMut<'_, Self> {
        slf.linux_gui = mode;
        slf
    },
    /// Select Auto, ACL or MXC on Windows.
    fn windows_backend(mut slf: PyRefMut<'_, Self>, backend: WindowsBackend) -> PyRefMut<'_, Self> {
        slf.backend = backend;
        slf
    },
    /// ON_DEMAND lets the host approve changes within the owner's limits.
    /// Leave a destination off the allowlist to let the session request it later.
    /// Use ApprovalPersistence to limit how long the host can remember a decision.
    /// The approval timeout counts milliseconds from the first target fingerprint,
    /// including the review and the target recheck before approval.
    /// It is independent of command and wait timeouts.
    #[pyo3(signature = (mode, *, timeout_ms=None, persistence=None))]
    fn approval(
        mut slf: PyRefMut<'_, Self>,
        mode: PermissionMode,
        timeout_ms: Option<Integer>,
        persistence: Option<ApprovalPersistence>,
    ) -> PyResult<PyRefMut<'_, Self>> {
        let default = ApprovalConfig::default();
        let persistence = persistence.map_or(default.persistence(), |p| p.0);
        slf.approval = ApprovalConfig::new(
            mode.0,
            timeout_ms.map_or(default.timeout_ms(), |n| n.0),
            default.on_timeout(),
            persistence,
        )
        .map_err(permission_model_error)?;
        Ok(slf)
    },
    /// Intersect these owner limits with every previously supplied layer.
    fn ceiling<'py>(mut slf: PyRefMut<'py, Self>, limits: &PolicyCeiling) -> PyRefMut<'py, Self> {
        slf.ceiling = Some(match slf.ceiling.take() {
            Some(first) => first.intersect(limits),
            None => limits.clone(),
        });
        slf
    },
    /// Use an independently verified helper set for this sandbox.
    fn helpers<'py>(mut slf: PyRefMut<'py, Self>, helpers: &NativeHelpers) -> PyRefMut<'py, Self> {
        slf.helpers = Some(helpers.clone());
        slf
    },
    /// Resolve the policy and open a sandbox.
    fn build(&self, py: Python<'_>) -> PyResult<Cageforge> {
        if !cfg!(target_os = "linux") && self.linux_gui.0 != cageforge::LinuxGuiMode::Disabled {
            return Err(crate::UnsupportedPlatformError::new_err(
                "Private displays are available only on Linux.",
            ));
        }
        let rules = &self.declarations;
        let profile = BindingProfile {
            current_dir: self
                .current_dir
                .as_deref()
                .map(|p| text(p, "command.working_directory"))
                .transpose()?,
            env: self.env.clone(),
            paths: rules
                .paths
                .iter()
                .flatten()
                .map(|(p, access)| Ok((text(p, "filesystem.paths")?, access.value().to_owned())))
                .collect::<PyResult<_>>()?,
            domains: rules.domains.clone(),
            offline: rules.offline,
            network_limits: rules.network_limits,
            approval: self.approval,
            system: rules.system.map(|system| system.value().to_owned()),
            system_paths: rules
                .system_paths
                .as_ref()
                .map(|paths| {
                    paths
                        .iter()
                        .map(|p| text(p, "filesystem.system"))
                        .collect::<PyResult<_>>()
                })
                .transpose()?,
            temp: rules
                .temp
                .unwrap_or(Temp(cageforge::Temp::Disabled))
                .value()
                .to_owned(),
            description: None,
            linux_gui: self.linux_gui.value().to_owned(),
            windows_backend: self.backend.value().to_owned(),
            windows_os_pipes: rules.pipes,
            windows_os_sockets: rules.sockets,
        };
        let source = py
            .detach(|| profile.into_toml())
            .map_err(configuration_diagnostic_error)?;
        Cageforge::from_toml(
            py,
            source,
            None,
            Some(&rules.context),
            self.ceiling.as_ref(),
            self.helpers.as_ref(),
        )
    }
);

declarations!(
    PolicyCeilingBuilder,
    /// Validate and freeze the owner's independent maximum permissions.
    fn build(&self, py: Python<'_>) -> PyResult<PolicyCeiling> {
        let rules = &self.declarations;
        let mut builder = cageforge::PolicyCeiling::builder();
        // An explicit empty list declares a closed filesystem ceiling.
        // Omitting paths entirely leaves that area unconstrained.
        if rules.paths.as_ref().is_some_and(Vec::is_empty) {
            builder = builder.paths(std::iter::empty::<PathBuf>(), cageforge::Access::Read);
        }
        for (path, access) in rules.paths.iter().flatten() {
            let path = if path.is_absolute() {
                path.clone()
            } else {
                cageforge::PathSelector::workspace(path)
                    .map_err(|e| runtime_input_error(e.into()))?;
                rules.context.current_directory.join(path)
            };
            builder = builder.path(path, access.0);
        }
        for (domain, access) in &rules.domains {
            builder = builder.net(domain, *access);
        }
        match (rules.system, &rules.system_paths) {
            (Some(_), Some(_)) => return Err(configuration_error("Choose one system set")),
            (Some(system), None) => {
                builder = builder.system(match system.0 {
                    Builtin::Standard => cageforge::SystemPaths::Standard,
                    Builtin::Minimal => cageforge::SystemPaths::Minimal,
                });
            }
            (None, Some(paths)) => builder = builder.system(cageforge::SystemPaths::custom(paths)),
            (None, None) => {}
        }
        if let Some(mode) = rules.temp {
            builder = builder.temp(mode.0);
        }
        if let Some(limits) = rules.network_limits {
            builder = builder.network_limits(limits);
        }
        if rules.offline {
            builder = builder.offline();
        }
        if rules.pipes {
            builder = builder.windows_os_pipes();
        }
        if rules.sockets {
            builder = builder.windows_os_sockets();
        }
        let inner = py
            .detach(|| builder.build())
            .map_err(|e| runtime_input_error(e.into()))?;
        Ok(PolicyCeiling { inner })
    }
);

impl Declarations {
    fn new(context: Option<&RuntimeContext>) -> PyResult<Self> {
        Ok(Self {
            context: RuntimeContext::capture(context)?,
            paths: None,
            domains: Vec::new(),
            system: None,
            system_paths: None,
            temp: None,
            offline: false,
            network_limits: None,
            pipes: false,
            sockets: false,
        })
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl PolicyCeiling {
    /// Combine mandatory restrictions in declaration order. The inputs stay unchanged.
    fn intersect(&self, other: &Self) -> Self {
        Self {
            inner: self.inner.intersect(&other.inner),
        }
    }

    /// The tightest limit for each resource across all owner declarations.
    #[getter]
    fn network_limits(&self) -> NetworkLimits {
        self.inner.network_limits().into()
    }

    /// Inspect declarations in order. Returned collections are separate snapshots.
    #[getter]
    fn layers(&self, py: Python<'_>) -> Vec<crate::review::CeilingLayer> {
        py.detach(|| {
            self.inner
                .layers()
                .map(crate::review::CeilingLayer::from)
                .collect()
        })
    }

    /// None means no workspace limit. An empty list means no allowed roots.
    #[getter]
    fn workspace_roots(&self) -> Option<Vec<PathBuf>> {
        self.inner.workspace_roots().map(<[_]>::to_vec)
    }

    /// Start an independent maximum with its own path base.
    #[staticmethod]
    #[pyo3(signature = (context=None))]
    fn builder(context: Option<&RuntimeContext>) -> PyResult<PolicyCeilingBuilder> {
        Ok(PolicyCeilingBuilder {
            declarations: Declarations::new(context)?,
        })
    }

    /// Select a named ceiling. Supply a host context for relative paths in memory.
    #[staticmethod]
    #[pyo3(signature = (toml, name, context=None))]
    fn from_toml(
        py: Python<'_>,
        toml: String,
        name: String,
        context: Option<&RuntimeContext>,
    ) -> PyResult<Self> {
        let config = py
            .detach(|| Config::from_toml_reported(&toml))
            .map_err(configuration_diagnostic_error)?;
        Self::resolve(py, &config, &name, context)
    }

    /// Use the owner's file directory unless a trusted host context overrides it.
    #[staticmethod]
    #[pyo3(signature = (file, name, context=None))]
    fn from_toml_file(
        py: Python<'_>,
        file: PathBuf,
        name: String,
        context: Option<&RuntimeContext>,
    ) -> PyResult<Self> {
        let config = crate::config_from_file(py, file)?;
        Self::resolve(py, &config, &name, context)
    }
}

impl PolicyCeiling {
    fn resolve(
        py: Python<'_>,
        config: &Config,
        name: &str,
        context: Option<&RuntimeContext>,
    ) -> PyResult<Self> {
        let base = context.map(|ctx| ctx.current_directory.as_path());
        let inner = py
            .detach(|| config.resolve_ceiling(name, base))
            .map_err(|e| configuration_diagnostic_error(config.report_error(e)))?;
        Ok(Self { inner })
    }
}

pub(super) fn text(path: &Path, field: &'static str) -> PyResult<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        let mut report = cageforge::DiagnosticReport::new(
            cageforge::DiagnosticCategory::Configuration,
            "config_path_encoding",
            cageforge::DiagnosticStage::ConfigLoad,
            "TOML paths must be Unicode.",
        );
        report.field = Some(field.to_owned());
        crate::error::configuration_report(report)
    })
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<SandboxBuilder>()?;
    module.add_class::<PolicyCeilingBuilder>()?;
    module.add_class::<PolicyCeiling>()
}
