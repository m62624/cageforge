// SPDX-License-Identifier: Apache-2.0

//! Windows backend construction, capability declaration, and native lowering.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cageforge_backend_api::{
    BackendCapabilities, BackendCapability, BackendIdentity, BackendRequest,
    PreparedBackendRequest, PreparedExecution, SandboxBackend,
};
use cageforge_command::{
    CoreEnvironment, EnvironmentBase, EnvironmentInput, EnvironmentNameKey, TimeoutPolicy,
};
use cageforge_policy::{FilesystemMode, NetworkMode, WindowsBackendMode};

use crate::capability::{snapshot::LaunchSnapshot, store::CapabilityStateStore};
use crate::config::WindowsBackendConfig;
use crate::error::{
    WindowsBackendError, WindowsFilesystemShapeError, WindowsNetworkCombinationError,
};
use crate::filesystem::acl::FilesystemAclEnforcement;
use crate::filesystem::plan::{ContainerScopes, FilesystemPlan, FilesystemPlanError};
use crate::local_ipc::recover_named_pipe_acls;
use crate::network::{WindowsProxyIngress, WindowsProxyRoute};
use crate::process::{AuditStart, WindowsChild, recover_failed_session_start};
use crate::runner::launch::{RunnerLaunch, SessionRunner};
use crate::runner::protocol::RunnerAccount;
use crate::runner::session::{PendingRunnerSpawnRequest, RunnerSession};
use crate::setup::verification::{CheckedResources, PinnedRunnerResources, Verification};
use crate::setup::{WindowsSetup, WindowsSetupDetails};

/// Windows execution with one backend for the lifetime of the sandbox.
/// MXC runs as the current user. Its proxy requires setup and checks
/// the container identity and Job for each client in the command tree.
pub struct WindowsBackend {
    config: WindowsBackendConfig,
    identity: BackendIdentity,
    acl: Option<Box<AclState>>,
    pub(crate) container_scopes: Option<Box<ContainerScopes>>,
}

// Only ACL retains journal state. MXC checks setup when it needs the proxy.
struct AclState {
    setup: WindowsSetupDetails,
    capability_state: CapabilityStateStore,
    snapshot: Mutex<Option<LaunchSnapshot>>,
    runner_resources: Arc<PinnedRunnerResources>,
    session: Option<WindowsSession>,
}

// Field order matters. End the idle runner before releasing the setup lease.
struct WindowsSession {
    runner: Arc<SessionRunner>,
    tree: Arc<crate::filesystem::acl::TreeCache>,
    usage: crate::capability::maintenance::SessionUse,
    _cache: Arc<crate::capability::snapshot::CacheKey>,
    _lease: crate::capability::store::CapabilityActiveLease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsExecutionMode {
    Disabled,
    ProxyRouted,
    Direct,
}

impl WindowsBackend {
    /// Selects the engine before opening any ACL installation resources.
    pub fn new(config: WindowsBackendConfig) -> Result<Self, WindowsBackendError> {
        if Self::select_mode(config.backend())? == WindowsBackendMode::Mxc {
            return Ok(Self {
                config,
                identity: BackendIdentity::new(),
                acl: None,
                container_scopes: None,
            });
        }
        let mut checked = CheckedResources::default();
        let setup = WindowsSetup::new(config.setup().clone())
            .verify_inner(Verification::Backend(&mut checked))?;
        let capability_state =
            CapabilityStateStore::new(setup.state_directory(), setup.owner_sid());
        // An empty pipe journal is reusable only while we still own the
        // lease acquired before setup checked the snapshot. Otherwise keep
        // the original validation and recovery path, including live owners.
        if checked.clean_ipc.is_none() {
            capability_state
                .verify()
                .map_err(WindowsBackendError::filesystem_enforcement)?;
            recover_named_pipe_acls(&capability_state)
                .map_err(WindowsBackendError::local_ipc_enforcement)?;
        }
        drop(checked.clean_ipc);
        let runner_resources = match checked.runner {
            Some(pinned) => {
                pinned
                    .verify_launch_security(setup.owner_sid(), setup.runner_reader())
                    .map_err(crate::error::WindowsSetupError::from)?;
                pinned
            }
            None => PinnedRunnerResources::open(&setup)
                .map_err(crate::error::WindowsSetupError::from)?,
        };
        Ok(Self {
            config,
            container_scopes: None,
            acl: Some(Box::new(AclState {
                setup,
                capability_state,
                snapshot: Mutex::new(checked.snapshot),
                runner_resources: Arc::new(runner_resources),
                session: None,
            })),
            identity: BackendIdentity::new(),
        })
    }

    /// Returns the immutable settings used to construct this backend.
    pub const fn config(&self) -> &WindowsBackendConfig {
        &self.config
    }

    /// Returns the selected mode, including the result of automatic selection.
    pub const fn mode(&self) -> WindowsBackendMode {
        if self.acl.is_some() {
            WindowsBackendMode::Acl
        } else {
            WindowsBackendMode::Mxc
        }
    }

    /// Returns the verified setup for the ACL backend.
    pub fn setup(&self) -> Option<&WindowsSetupDetails> {
        self.acl.as_ref().map(|acl| &acl.setup)
    }

    /// Returns the protected installed command-runner path.
    pub fn command_runner_path(&self) -> Option<&Path> {
        self.acl
            .as_ref()
            .map(|acl| acl.runner_resources.command_runner_path())
    }

    /// Runs common Cageforge preflight and Windows-specific combination checks.
    pub fn prepare<'request>(
        &self,
        request: BackendRequest<'request>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'request, Self>, WindowsBackendError> {
        self.prepare_request(request, context, true)
    }

    fn prepare_request<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
        inspect: bool,
    ) -> Result<PreparedBackendRequest<'a, Self>, WindowsBackendError> {
        Self::check_compatibility(
            self.mode(),
            request.sandbox().filesystem().requirements(),
            Some(request.command().stdio()),
        )?;
        let prepared = request
            .prepare_for(self, context)
            .map_err(|error| match error {
                cageforge_backend_api::BackendContractError::UnsupportedCapability {
                    capability: BackendCapability::NetworkWindowsNamedPipeRules,
                } => WindowsBackendError::UnsupportedCapability {
                    capability: BackendCapability::NetworkWindowsNamedPipeRules,
                },
                other => WindowsBackendError::from(other),
            })?;
        let mode = execution_mode(&prepared, self)?;
        if self.acl.is_none() {
            // Check the effective policy before opening paths or preparing a proxy.
            if context.temp() == cageforge_policy::Temp::Private
                && prepared.network_lowering(self)?.layers().any(|layer| {
                    layer.unix_socket_mode() != cageforge_policy::UnixSocketMode::Enabled
                })
            {
                return Err(WindowsBackendError::MxcPrivateTempSockets);
            }
            // A standalone check needs the native result now. During launch,
            // spawn_inner builds and pins the same plan just before creation.
            if inspect {
                crate::mxc::prepare(self, &prepared, mode)?;
            }
            return Ok(prepared);
        }
        if mode != WindowsExecutionMode::Disabled {
            Self::probe_psec(mode == WindowsExecutionMode::Direct)?;
        }
        Ok(if self.config.backend() == WindowsBackendMode::Auto {
            prepared.with_warning(Self::LEGACY_ACL_WARNING)
        } else {
            prepared
        })
    }

    /// Check the optional proxy PSEC exports without initializing a backend.
    /// A specific request still requires full preparation before launch.
    pub fn probe_proxy_support() -> Result<(), WindowsBackendError> {
        Self::probe_psec(false)
    }

    fn probe_psec(requires_ingress: bool) -> Result<(), WindowsBackendError> {
        crate::psec::SystemModule::load(requires_ingress)
            .and_then(|module| module.entry_points().map(|_| ()))
            .map_err(
                |(operation, native_code)| WindowsBackendError::PsecUnavailable {
                    operation,
                    native_code,
                },
            )
    }

    /// Launches a command from a backend-bound prepared request.
    pub fn spawn<'request>(
        &self,
        prepared: PreparedBackendRequest<'request, Self>,
    ) -> Result<WindowsChild, WindowsBackendError> {
        self.spawn_inner(prepared, None)
    }

    fn spawn_inner<'request>(
        &self,
        prepared: PreparedBackendRequest<'request, Self>,
        trace: Option<crate::kernel_file::TraceRequest<'_>>,
    ) -> Result<WindowsChild, WindowsBackendError> {
        let mode = execution_mode(&prepared, self)?;
        let Some(acl) = self.acl.as_deref() else {
            return crate::mxc::spawn(self, &prepared, mode);
        };
        let account = match mode {
            WindowsExecutionMode::Disabled | WindowsExecutionMode::ProxyRouted => {
                RunnerAccount::Offline
            }
            WindowsExecutionMode::Direct => RunnerAccount::Online,
        };
        let active_lease = acl
            .capability_state
            .acquire_active_lease()
            .map_err(WindowsBackendError::filesystem_enforcement)?;
        let sandbox = prepared.sandbox(self)?;
        let network_route = self.network_route(acl, mode, sandbox.network().clone())?;
        // A sibling launch may materialize missing paths and apply their final
        // DACLs. Observe path existence and enforce that plan in one transaction.
        // Transfer ownership once. Release the mutex before blocking on the
        // cross-process lock or doing I/O. Other callers load independently.
        let snapshot = acl.snapshot.lock().ok().and_then(|mut slot| slot.take());
        let scope = acl
            .session
            .as_ref()
            .filter(|_| mode == WindowsExecutionMode::Disabled && trace.is_none());
        let directory = prepared.working_directory(self)?;
        let enforce = |snapshot| {
            let state = acl
                .capability_state
                .begin_launch(snapshot)
                .map_err(WindowsBackendError::filesystem_enforcement)?;
            let filesystem = FilesystemPlan::lower(self, &prepared).map_err(map_filesystem_plan)?;
            FilesystemAclEnforcement::apply(
                &filesystem,
                directory,
                state,
                acl.setup.runner_reader(),
                mode != WindowsExecutionMode::Disabled,
                acl.session.is_some(),
                scope.map(|scope| scope.tree.as_ref()),
            )
            .map_err(WindowsBackendError::filesystem_enforcement)
        };
        let (mut enforcement, warm_after_checkpoint) = enforce(snapshot)?;
        if warm_after_checkpoint {
            // Own writes invalidate the observation. Establish a clean baseline
            // before returning the first child. Never loop on a busy directory.
            enforcement = enforce(None)?.0;
        }
        if let Some(session) = &acl.session {
            session.usage.retain(&enforcement.usage);
        }
        let command = prepared.command_spec(self)?;
        let entry = if cageforge_backend_api::windows_temp::is_bound(&prepared, self)? {
            private_cmd(command.args(), false)
        } else {
            None
        };
        let environment = self.environment_input(sandbox.environment().base())?;
        let mut environment = prepared.apply_environment(self, environment)?;
        if let Some(route) = &network_route {
            apply_proxy_environment(&mut environment, route.address());
        }
        let timeout = timeout(&prepared, self)?;
        let stdio = prepared.stdio(self)?;
        let proxy = network_route
            .as_ref()
            .map(|route| crate::runner::protocol::RunnerProxyRoute {
                sid: route.sid().to_owned(),
                port: route.address().port(),
            });
        let capability_sids = enforcement.token_sids().to_vec();
        let request = PendingRunnerSpawnRequest {
            package_tag: enforcement.package_tag().to_owned(),
            file_tags: enforcement.file_tags(),
            command: encode_command(
                command.program(),
                entry.as_deref().unwrap_or(command.args()),
            )?,
            working_directory: encode_field(
                "working directory",
                prepared.working_directory(self)?.as_os_str(),
            )?,
            environment_block: encode_environment(environment)?,
            capability_sids,
            proxy,
            account,
        };
        let reuse = scope.map(|scope| &scope.runner);
        let launch = RunnerLaunch::for_command(
            &acl.runner_resources,
            &acl.setup,
            directory,
            account,
            reuse,
            &request.package_tag,
        )
        .map_err(WindowsBackendError::runner_launch)?;
        // Capture the log tail before the runner can create the workload.
        // Untraced launches never open the Security channel.
        let audit_start = if trace.is_some() {
            AuditStart::capture()
        } else {
            AuditStart::EMPTY
        };
        let session = match RunnerSession::start(
            launch,
            request,
            stdio,
            timeout,
            network_route.as_ref(),
            trace,
        ) {
            Ok(session) => session,
            Err(failure) => {
                let error = failure.error;
                recover_failed_session_start(
                    failure.boundary,
                    network_route,
                    enforcement,
                    active_lease,
                );
                return Err(WindowsBackendError::runner_session(error));
            }
        };
        Ok(WindowsChild::new(
            session,
            audit_start,
            active_lease,
            enforcement,
            network_route,
        ))
    }

    fn network_route(
        &self,
        acl: &AclState,
        mode: WindowsExecutionMode,
        policy: cageforge_policy_compose::EffectiveNetworkPolicy,
    ) -> Result<Option<WindowsProxyRoute>, WindowsBackendError> {
        if mode != WindowsExecutionMode::ProxyRouted {
            return Ok(None);
        }
        let ingress = WindowsProxyIngress::for_setup(&acl.setup, &acl.runner_resources)?;
        let route = ingress.register_route(policy, self.config.network_gateway_config().clone())?;
        Ok(Some(route))
    }

    pub(crate) fn environment_input(
        &self,
        base: EnvironmentBase,
    ) -> Result<EnvironmentInput, WindowsBackendError> {
        match base {
            EnvironmentBase::All => {
                // Windows stores per-drive working directories as entries like
                // =C:. These are host metadata, not command variables.
                let variables = std::env::vars_os()
                    .filter(|(name, _)| !name.as_encoded_bytes().starts_with(b"="));
                EnvironmentInput::all(variables)
                    .map_err(WindowsBackendError::environment_preparation)
            }
            EnvironmentBase::Core => {
                let selected =
                    std::env::vars_os().filter(|(name, _)| is_windows_core_environment_name(name));
                let core = CoreEnvironment::from_selected(selected)
                    .map_err(WindowsBackendError::environment_preparation)?;
                Ok(EnvironmentInput::core(core))
            }
            EnvironmentBase::None => Ok(EnvironmentInput::empty()),
        }
    }
}

impl fmt::Debug for WindowsBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsBackend")
            .field("config", &self.config)
            .field("setup", &self.setup())
            .field("command_runner", &self.command_runner_path())
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl PreparedExecution for WindowsBackend {
    fn session_instance(
        &self,
    ) -> Result<Option<Arc<dyn cageforge_backend_api::Backend>>, Self::Error> {
        let Some(acl) = self.acl.as_ref() else {
            // Keep only the composed lexical rules in this session. The
            // container, native path checks and process tree are per command.
            return Ok(Some(Arc::new(Self {
                config: self.config.clone(),
                identity: BackendIdentity::new(),
                acl: None,
                container_scopes: Some(Box::default()),
            })));
        };
        let lease = acl
            .capability_state
            .acquire_active_lease()
            .map_err(WindowsBackendError::filesystem_enforcement)?;
        Ok(Some(Arc::new(Self {
            config: self.config.clone(),
            container_scopes: None,
            acl: Some(Box::new(AclState {
                setup: acl.setup.clone(),
                capability_state: acl.capability_state.clone(),
                snapshot: Mutex::new(acl.snapshot.lock().ok().and_then(|mut slot| slot.take())),
                runner_resources: acl.runner_resources.clone(),
                session: Some(WindowsSession {
                    runner: Arc::new(SessionRunner::default()),
                    // A new policy owns a fresh runner. Only verified directory
                    // observations can pass between generations of this session.
                    tree: acl
                        .session
                        .as_ref()
                        .map(|s| s.tree.clone())
                        .unwrap_or_default(),
                    usage: crate::capability::maintenance::SessionUse::start(
                        &acl.capability_state,
                        acl.setup.runner_reader(),
                    ),
                    _cache: acl.capability_state.cache.enter(),
                    _lease: lease,
                }),
            })),
            identity: BackendIdentity::new(),
        })))
    }

    type Child = WindowsChild;
    type Error = WindowsBackendError;

    fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        WindowsBackend::prepare(self, request, context)
    }

    fn prepare_for_launch<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        self.prepare_request(request, context, false)
    }

    fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<Self::Child, Self::Error> {
        WindowsBackend::spawn(self, prepared)
    }

    fn spawn_traced<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
        sink: Option<std::sync::Arc<dyn cageforge_backend_api::TraceSink>>,
    ) -> Result<Self::Child, Self::Error> {
        let subscription = self.setup().map(|setup| crate::kernel_file::TraceRequest {
            owner: setup.owner_sid(),
            sink: sink.clone(),
        });
        let mut child = self.spawn_inner(prepared, subscription)?;
        if let Some(sink) = sink {
            child.start_live_audit(sink);
        }
        Ok(child)
    }
}

impl SandboxBackend for WindowsBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        let all = windows_capabilities();
        if crate::mxc::supports_globs(self.mode()) {
            return all;
        }
        all.iter()
            .copied()
            .filter(|c| {
                !matches!(
                    c,
                    BackendCapability::FilesystemGlobs | BackendCapability::FilesystemGlobScanDepth
                )
            })
            .collect()
    }
}

fn windows_capabilities() -> BackendCapabilities {
    BackendCapabilities::from_capabilities([
        BackendCapability::CommandExecution,
        BackendCapability::WorkingDirectory,
        BackendCapability::StdioInherit,
        BackendCapability::StdioNull,
        BackendCapability::StdioPipe,
        BackendCapability::TimeoutBackendDefault,
        BackendCapability::TimeoutLimit,
        BackendCapability::TimeoutDisabled,
        BackendCapability::FilesystemRestricted,
        BackendCapability::FilesystemScopes,
        BackendCapability::FilesystemAbsoluteScopes,
        BackendCapability::FilesystemWorkspaceScopes,
        BackendCapability::FilesystemRootScopes,
        BackendCapability::FilesystemRuntimeScopes,
        BackendCapability::FilesystemTmpdirScopes,
        BackendCapability::FilesystemReadOnlySubpaths,
        BackendCapability::FilesystemGlobs,
        BackendCapability::FilesystemGlobScanDepth,
        BackendCapability::FilesystemMissingPathBehavior,
        BackendCapability::FilesystemProtectedPaths,
        BackendCapability::NetworkDisabled,
        BackendCapability::NetworkEnabled,
        BackendCapability::NetworkDomainRules,
        BackendCapability::NetworkLocalAddressRestrictions,
        BackendCapability::NetworkResolvedTargets,
        BackendCapability::NetworkWindowsNamedPipeOsPolicy,
        BackendCapability::EnvironmentAll,
        BackendCapability::EnvironmentCore,
        BackendCapability::EnvironmentNone,
        BackendCapability::EnvironmentFilters,
        BackendCapability::EnvironmentOverrides,
    ])
}

fn execution_mode<'request>(
    prepared: &PreparedBackendRequest<'request, WindowsBackend>,
    backend: &WindowsBackend,
) -> Result<WindowsExecutionMode, WindowsBackendError> {
    let sandbox = prepared.sandbox(backend)?;
    let _ = prepared.filesystem_lowering(backend)?;
    if prepared
        .network_lowering(backend)?
        .layers()
        .any(|layer| !layer.local_ipc().is_empty())
    {
        return Err(WindowsBackendError::UnsupportedCapability {
            capability: BackendCapability::NetworkLocalIpcRules,
        });
    }
    let filesystem = sandbox.filesystem().requirements().mode();
    if sandbox.network().windows_named_pipe_mode() == cageforge_policy::WindowsNamedPipeMode::Strict
    {
        return Err(WindowsBackendError::UnsupportedCapability {
            capability: BackendCapability::NetworkWindowsNamedPipeRules,
        });
    }
    let network_requirements = sandbox.network().requirements();
    let network = network_requirements.mode();
    match (filesystem, network) {
        (FilesystemMode::Restricted, NetworkMode::Disabled) => Ok(WindowsExecutionMode::Disabled),
        (FilesystemMode::Restricted, NetworkMode::Enabled)
            if network_requirements.domain_rules()
                || network_requirements.local_address_restrictions()
                || network_requirements.resolved_targets() =>
        {
            Ok(WindowsExecutionMode::ProxyRouted)
        }
        (FilesystemMode::Restricted, NetworkMode::Enabled) => Ok(WindowsExecutionMode::Direct),
        (FilesystemMode::External, _) => Err(WindowsFilesystemShapeError::ExternalOwnership.into()),
        (_, NetworkMode::External) => Err(WindowsNetworkCombinationError::ExternalOwnership.into()),
        (filesystem, network) => Err(WindowsBackendError::InvalidLoweringModes {
            filesystem,
            network,
        }),
    }
}

pub(crate) fn apply_proxy_environment(
    environment: &mut BTreeMap<OsString, OsString>,
    address: std::net::SocketAddrV4,
) {
    const HTTP_PROXY: &str = "HTTP_PROXY";
    const HTTPS_PROXY: &str = "HTTPS_PROXY";
    const ALL_PROXY: &str = "ALL_PROXY";
    const NO_PROXY: &str = "NO_PROXY";
    let managed = [HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY]
        .map(|name| EnvironmentNameKey::new(OsStr::new(name)));
    environment.retain(|name, _| !managed.contains(&EnvironmentNameKey::new(name)));

    let http_proxy = OsString::from(format!("http://{address}"));
    let socks_proxy = OsString::from(format!("socks5h://{address}"));
    environment.insert(OsString::from(HTTP_PROXY), http_proxy.clone());
    environment.insert(OsString::from(HTTPS_PROXY), http_proxy);
    environment.insert(OsString::from(ALL_PROXY), socks_proxy);
    environment.insert(OsString::from(NO_PROXY), OsString::new());
}

pub(crate) fn timeout<'request>(
    prepared: &PreparedBackendRequest<'request, WindowsBackend>,
    backend: &WindowsBackend,
) -> Result<Option<Duration>, WindowsBackendError> {
    match prepared.timeout_policy(backend)? {
        TimeoutPolicy::BackendDefault => Ok(Some(backend.config.default_timeout())),
        TimeoutPolicy::Limit(timeout) => Ok(Some(timeout)),
        TimeoutPolicy::Disabled => Ok(None),
    }
}

// Only a bound private Temp adapter has a reserved mode slot. Transport the
// entire cmd tail as one CRT argument so the adapter can emit it exactly once.
pub(crate) fn private_cmd(args: &[OsString], inherit: bool) -> Option<Vec<OsString>> {
    let [mode, program, args @ ..] = args else {
        return None;
    };
    if mode != "0" {
        return None;
    }
    let tail = crate::cmd::literal_tail(program, args)?;
    Some(vec![
        if inherit { "3" } else { "2" }.into(),
        program.clone(),
        tail.into(),
    ])
}

fn encode_command(
    program: &OsStr,
    arguments: &[OsString],
) -> Result<Vec<Vec<u16>>, WindowsBackendError> {
    std::iter::once(program)
        .chain(arguments.iter().map(OsString::as_os_str))
        .map(|argument| encode_field("command argument", argument))
        .collect()
}

fn encode_field(field: &'static str, value: &OsStr) -> Result<Vec<u16>, WindowsBackendError> {
    let encoded = value.encode_wide().collect::<Vec<_>>();
    if encoded.contains(&0) {
        Err(WindowsBackendError::RequestEncoding { field })
    } else {
        Ok(encoded)
    }
}

fn encode_environment(
    environment: BTreeMap<OsString, OsString>,
) -> Result<Vec<u16>, WindowsBackendError> {
    let mut environment = environment.into_iter().collect::<Vec<_>>();
    environment.sort_by_key(|(name, _)| EnvironmentNameKey::new(name));
    let mut block = Vec::new();
    for (name, value) in environment {
        block.extend(encode_field("environment variable name", &name)?);
        block.push(b'=' as u16);
        block.extend(encode_field("environment variable value", &value)?);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn is_windows_core_environment_name(name: &OsStr) -> bool {
    const CORE_NAMES: [&str; 17] = [
        "APPDATA",
        "COMSPEC",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "PATH",
        "PATHEXT",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "WINDIR",
    ];
    let key = EnvironmentNameKey::new(name);
    CORE_NAMES
        .iter()
        .any(|candidate| EnvironmentNameKey::new(OsStr::new(candidate)) == key)
}

pub(crate) fn map_filesystem_plan(error: FilesystemPlanError) -> WindowsBackendError {
    match error {
        FilesystemPlanError::BackendContract(source) => source.into(),
        FilesystemPlanError::ExternalOwnership => {
            WindowsFilesystemShapeError::ExternalOwnership.into()
        }
        FilesystemPlanError::MissingReadablePlatformBase => {
            WindowsFilesystemShapeError::MissingReadablePlatformBase.into()
        }
        FilesystemPlanError::SlashTmpScope => WindowsFilesystemShapeError::SlashTmpScope.into(),
        FilesystemPlanError::UnboundedRootGlob => {
            WindowsFilesystemShapeError::UnboundedRootGlob.into()
        }
        other => WindowsBackendError::filesystem_planning(other),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};

    use pretty_assertions::assert_eq;

    use super::{
        apply_proxy_environment, encode_environment, is_windows_core_environment_name,
        windows_capabilities,
    };
    use cageforge_backend_api::{BackendCapabilities, BackendCapability};

    #[test]
    fn empty_environment_block_has_the_required_double_terminator() {
        assert_eq!(
            encode_environment(BTreeMap::new()).expect("empty environment"),
            vec![0, 0]
        );
    }

    #[test]
    fn environment_block_uses_logical_name_order_and_double_termination() {
        let environment = BTreeMap::from([
            (OsString::from("windir"), OsString::from(r"C:\Windows")),
            (OsString::from("Path"), OsString::from(r"C:\Tools")),
        ]);
        let actual = encode_environment(environment).expect("Windows environment block");
        let expected = "Path=C:\\Tools\0windir=C:\\Windows\0\0"
            .encode_utf16()
            .collect::<Vec<_>>();

        assert_eq!(actual, expected);
    }

    #[test]
    fn environment_block_rejects_embedded_nul_values() {
        let environment =
            BTreeMap::from([(OsString::from("PATH"), OsString::from("before\0after"))]);

        assert!(encode_environment(environment).is_err());
    }

    #[test]
    fn core_environment_selection_uses_portable_case_insensitive_identity() {
        assert!(is_windows_core_environment_name(OsStr::new("systemroot")));
        assert!(is_windows_core_environment_name(OsStr::new(
            "ProgramFiles(x86)"
        )));
        assert!(!is_windows_core_environment_name(OsStr::new(
            "SSH_AUTH_SOCK"
        )));
    }

    #[test]
    fn capability_surface_matches_the_enforced_windows_boundary() {
        let actual = windows_capabilities();
        let expected = BackendCapabilities::from_capabilities([
            BackendCapability::CommandExecution,
            BackendCapability::WorkingDirectory,
            BackendCapability::StdioInherit,
            BackendCapability::StdioNull,
            BackendCapability::StdioPipe,
            BackendCapability::TimeoutBackendDefault,
            BackendCapability::TimeoutLimit,
            BackendCapability::TimeoutDisabled,
            BackendCapability::FilesystemRestricted,
            BackendCapability::FilesystemScopes,
            BackendCapability::FilesystemAbsoluteScopes,
            BackendCapability::FilesystemWorkspaceScopes,
            BackendCapability::FilesystemRootScopes,
            BackendCapability::FilesystemRuntimeScopes,
            BackendCapability::FilesystemTmpdirScopes,
            BackendCapability::FilesystemReadOnlySubpaths,
            BackendCapability::FilesystemGlobs,
            BackendCapability::FilesystemGlobScanDepth,
            BackendCapability::FilesystemMissingPathBehavior,
            BackendCapability::FilesystemProtectedPaths,
            BackendCapability::NetworkDisabled,
            BackendCapability::NetworkEnabled,
            BackendCapability::NetworkDomainRules,
            BackendCapability::NetworkLocalAddressRestrictions,
            BackendCapability::NetworkResolvedTargets,
            BackendCapability::NetworkWindowsNamedPipeOsPolicy,
            BackendCapability::EnvironmentAll,
            BackendCapability::EnvironmentCore,
            BackendCapability::EnvironmentNone,
            BackendCapability::EnvironmentFilters,
            BackendCapability::EnvironmentOverrides,
        ]);
        assert_eq!(
            actual.iter().copied().collect::<Vec<_>>(),
            expected.iter().copied().collect::<Vec<_>>()
        );
        for unsupported in [
            BackendCapability::FilesystemUnrestricted,
            BackendCapability::FilesystemExternal,
            BackendCapability::FilesystemConventionalTemporaryScopes,
            BackendCapability::NetworkExternal,
            BackendCapability::NetworkWindowsNamedPipeRules,
            BackendCapability::NetworkLocalIpcIsolation,
            BackendCapability::NetworkLocalIpcRules,
            BackendCapability::NetworkLocalIpcDenyRules,
        ] {
            assert!(
                !actual.supports(unsupported),
                "Windows backend must not advertise {unsupported:?}"
            );
        }
    }

    #[test]
    fn proxy_environment_replaces_user_values_after_portable_transformation() {
        let mut environment = BTreeMap::from([
            (
                OsString::from("http_proxy"),
                OsString::from("http://attacker.invalid:1"),
            ),
            (
                OsString::from("No_Proxy"),
                OsString::from("127.0.0.1,localhost"),
            ),
            (OsString::from("PATH"), OsString::from(r"C:\Tools")),
        ]);
        let address = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 31_280);

        apply_proxy_environment(&mut environment, address);

        assert_eq!(
            environment.get(OsStr::new("HTTP_PROXY")),
            Some(&OsString::from("http://127.0.0.1:31280"))
        );
        assert_eq!(
            environment.get(OsStr::new("HTTPS_PROXY")),
            Some(&OsString::from("http://127.0.0.1:31280"))
        );
        assert_eq!(
            environment.get(OsStr::new("ALL_PROXY")),
            Some(&OsString::from("socks5h://127.0.0.1:31280"))
        );
        assert_eq!(
            environment.get(OsStr::new("NO_PROXY")),
            Some(&OsString::new())
        );
        assert!(!environment.contains_key(OsStr::new("http_proxy")));
        assert!(!environment.contains_key(OsStr::new("No_Proxy")));
        assert_eq!(
            environment.get(OsStr::new("PATH")),
            Some(&OsString::from(r"C:\Tools"))
        );
    }
}
