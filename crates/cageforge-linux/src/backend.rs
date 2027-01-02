// SPDX-License-Identifier: Apache-2.0

//! Linux backend construction, capability declaration, and policy lowering.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use cageforge_backend_api::{
    BackendCapabilities, BackendCapability, BackendIdentity, BackendRequest,
    PreparedBackendRequest, PreparedExecution, SandboxBackend,
};
use cageforge_command::{EnvironmentBase, EnvironmentInput, StdioMode};
use cageforge_policy::NetworkMode;
use cageforge_policy_compose::EffectiveSandbox;
use command_fds::{CommandFdExt, FdMapping};

#[cfg(feature = "bundled-bubblewrap")]
use crate::bwrap::materialize_bundled_resource;
use crate::bwrap::{
    BubblewrapSelection, discover_and_probe, discover_hardening_helper, namespace_args,
    open_pinned, probe_pinned, resource_directory,
};
use crate::config::LinuxBackendConfig;
use crate::environment_transport::write_environment;
use crate::error::{
    BubblewrapFlag, BubblewrapOrigin, LinuxBackendError, NetworkCombinationError,
    NetworkLoweringError,
};
use crate::filesystem::FilesystemPlan;
use crate::filesystem::protected_create::ProtectedCreateMonitor;
use crate::helper_protocol::{
    AUTH_FD_ENV, AUTH_TOKEN, GATEWAY_CONNECTION_LIMIT_ENV, GATEWAY_SOCKET_ENV,
    HARDENING_REQUIRED_ENV, NETWORK_MODE_DIRECT_WITH_UNIX, NETWORK_MODE_DIRECT_WITHOUT_UNIX,
    NETWORK_MODE_DISABLED, NETWORK_MODE_DISABLED_WITH_UNIX, NETWORK_MODE_ENV, NETWORK_MODE_PROXY,
    NETWORK_MODE_PROXY_WITH_UNIX, RELEASE,
};
use crate::local_ipc::{LocalIpcPolicy, write_frame};
use crate::network::{GatewayRuntime, IN_SANDBOX_GATEWAY_SOCKET};
use crate::process::LinuxChild;
use crate::process::timeout::TimeoutWatchdog;
use crate::setup_transport::read_setup_result;

pub(crate) const IN_SANDBOX_HELPER_PATH: &str = "/dev/.cageforge-runtime/helper";
const SETUP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SETUP_DIAGNOSTIC_LIMIT_BYTES: u64 = 64 * 1024;
const FIRST_CONTROLLED_FD: RawFd = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxNetworkMode {
    Direct,
    DirectWithoutUnixSockets,
    DirectWithUnixSockets,
    Disabled,
    DisabledWithUnixSockets,
    ProxyRouted,
    ProxyRoutedWithUnixSockets,
}

struct ControlledDescriptors {
    next: RawFd,
    mappings: Vec<FdMapping>,
}

/// A validated immutable Bubblewrap argument plan before the command and
/// environment are appended.
#[derive(Debug)]
pub(crate) struct LinuxLaunchPlan {
    args: Vec<OsString>,
    filesystem: FilesystemPlan,
}

/// A Linux native Cageforge backend bound to one validated Bubblewrap binary.
///
/// The backend is reusable: every [`Self::spawn`] call creates a separate
/// Bubblewrap boundary for the complete command process tree. Multiple
/// children may run concurrently; a backend is not a shared persistent
/// container between commands.
#[derive(Debug, Clone)]
pub struct LinuxBackend {
    config: LinuxBackendConfig,
    bubblewrap: BubblewrapSelection,
    bubblewrap_file: Arc<File>,
    hardening_helper: PathBuf,
    hardening_helper_file: Arc<File>,
    timeout_supported: bool,
    identity: BackendIdentity,
    /// Keeps an automatically materialized bundled resource alive for the
    /// lifetime of the pinned executable.
    #[cfg(feature = "bundled-bubblewrap")]
    _bundled_resource_guard: Option<Arc<tempfile::TempDir>>,
}

impl ControlledDescriptors {
    fn new() -> Self {
        Self {
            next: FIRST_CONTROLLED_FD,
            mappings: Vec::new(),
        }
    }

    fn insert(&mut self, descriptor: OwnedFd) -> Result<RawFd, LinuxBackendError> {
        let target = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or(LinuxBackendError::ProcessDescriptorRangeExhausted)?;
        self.mappings.push(FdMapping {
            parent_fd: descriptor,
            child_fd: target,
        });
        Ok(target)
    }

    fn into_mappings(self) -> Vec<FdMapping> {
        self.mappings
    }
}

impl LinuxBackend {
    /// Constructs a backend and verifies Bubblewrap's required namespace API.
    pub fn new(mut config: LinuxBackendConfig) -> Result<Self, LinuxBackendError> {
        if config.automatic
            && let Some(set) = crate::helpers().automatic()?
        {
            config = config.with_helpers(&set)?;
        }
        if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err(LinuxBackendError::UnsupportedSeccompArchitecture {
                architecture: std::env::consts::ARCH.to_string(),
            });
        }
        let resource_directory = resource_directory(config.resource_directory_source())?;
        #[cfg(feature = "bundled-bubblewrap")]
        let mut resource_directory = resource_directory;
        #[cfg(feature = "bundled-bubblewrap")]
        let mut bundled_resource: Option<Arc<tempfile::TempDir>> = None;
        #[cfg(feature = "bundled-bubblewrap")]
        if resource_directory.is_none()
            && matches!(
                config.bubblewrap(),
                crate::config::BubblewrapSource::Bundled
                    | crate::config::BubblewrapSource::SystemThenBundled
            )
        {
            let resource = materialize_bundled_resource()?;
            resource_directory = Some(resource.path().to_path_buf());
            bundled_resource = Some(Arc::new(resource));
        }
        let bubblewrap = discover_and_probe(
            config.bubblewrap(),
            resource_directory.as_deref(),
            config.proc_mount(),
        )?;
        let bubblewrap_file = open_pinned(&bubblewrap)?;
        if bubblewrap.origin == BubblewrapOrigin::Bundled
            && let Some(set) = &config.helpers
            && set.files().iter().any(|f| f.name() == "bwrap")
        {
            set.check_digest(
                "bwrap",
                &crate::bwrap::sha256_file_handle(&bubblewrap_file)
                    .map_err(crate::HelperError::Io)?,
            )?;
        }
        probe_pinned(&bubblewrap_file, bubblewrap.origin, config.proc_mount())?;
        let bubblewrap_file = Arc::new(bubblewrap_file);
        let hardening_helper =
            discover_hardening_helper(config.hardening_helper(), resource_directory.as_deref())?;
        if let Some(set) = &config.helpers {
            set.check_digest(
                "cageforge-linux-helper",
                &crate::bwrap::sha256_file_handle(&hardening_helper.file)
                    .map_err(crate::HelperError::Io)?,
            )?;
        }
        let hardening_helper_path = hardening_helper.path;
        let hardening_helper_file = Arc::new(hardening_helper.file);
        Ok(Self {
            config,
            bubblewrap,
            bubblewrap_file,
            hardening_helper: hardening_helper_path,
            hardening_helper_file,
            timeout_supported: TimeoutWatchdog::is_supported(),
            identity: BackendIdentity::new(),
            #[cfg(feature = "bundled-bubblewrap")]
            _bundled_resource_guard: bundled_resource,
        })
    }

    /// Returns the validated Bubblewrap executable path.
    pub fn bubblewrap_path(&self) -> &Path {
        &self.bubblewrap.path
    }

    /// Reports how this backend selected its pinned Bubblewrap executable.
    ///
    /// Unlike [`LinuxBackendConfig::bubblewrap_source`], this records the
    /// outcome of discovery and probing, even if `PATH` changes later.
    pub const fn bubblewrap_origin(&self) -> BubblewrapOrigin {
        self.bubblewrap.origin
    }

    /// Returns the system candidate that failed the compatibility probe before
    /// a successful fallback. The path is diagnostic only and is never reused.
    pub fn rejected_system_bubblewrap_path(&self) -> Option<&Path> {
        self.bubblewrap.rejected_system.as_deref()
    }

    /// Returns the validated hardening-helper executable path.
    pub fn hardening_helper_path(&self) -> &Path {
        &self.hardening_helper
    }

    pub(crate) fn hardening_helper_file(&self) -> &File {
        &self.hardening_helper_file
    }

    /// Returns the immutable settings used to construct this backend.
    pub const fn config(&self) -> &LinuxBackendConfig {
        &self.config
    }

    /// Runs the common Cageforge preflight for this backend.
    pub fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, LinuxBackendError> {
        let prepared = self.prepare_for_launch(request, context)?;
        self.check_gui(prepared.sandbox(self)?.linux_gui())?;
        Ok(prepared)
    }

    /// Probes the selected private display without showing a window.
    /// Returns availability of Wayland and X11, in that order.
    pub fn check_gui(&self, mode: crate::LinuxGuiMode) -> Result<(bool, bool), LinuxBackendError> {
        crate::gui::Display::check(mode, &self.bubblewrap_file, &self.hardening_helper_file)
    }

    /// Lowers a prepared request to an immutable Bubblewrap plan.
    pub(crate) fn lower<'a>(
        &self,
        prepared: &PreparedBackendRequest<'a, Self>,
        gateway_mount: Option<&File>,
    ) -> Result<LinuxLaunchPlan, LinuxBackendError> {
        let sandbox = prepared.sandbox(self)?;
        let network_mode = network_mode(sandbox)?;
        match (network_mode, gateway_mount) {
            (
                LinuxNetworkMode::ProxyRouted | LinuxNetworkMode::ProxyRoutedWithUnixSockets,
                None,
            ) => {
                return Err(NetworkLoweringError::MissingGatewayMount.into());
            }
            (
                LinuxNetworkMode::Direct
                | LinuxNetworkMode::DirectWithoutUnixSockets
                | LinuxNetworkMode::DirectWithUnixSockets
                | LinuxNetworkMode::Disabled
                | LinuxNetworkMode::DisabledWithUnixSockets,
                Some(_),
            ) => {
                return Err(NetworkLoweringError::UnexpectedGatewayMount.into());
            }
            (
                LinuxNetworkMode::ProxyRouted | LinuxNetworkMode::ProxyRoutedWithUnixSockets,
                Some(_),
            )
            | (
                LinuxNetworkMode::Direct
                | LinuxNetworkMode::DirectWithoutUnixSockets
                | LinuxNetworkMode::DirectWithUnixSockets
                | LinuxNetworkMode::Disabled
                | LinuxNetworkMode::DisabledWithUnixSockets,
                None,
            ) => {}
        }
        let mut args = namespace_args(
            self.config.proc_mount(),
            matches!(
                network_mode,
                LinuxNetworkMode::Disabled
                    | LinuxNetworkMode::DisabledWithUnixSockets
                    | LinuxNetworkMode::ProxyRouted
                    | LinuxNetworkMode::ProxyRoutedWithUnixSockets
            ),
        );
        validate_network_lowering(self, prepared, sandbox)?;
        let mut filesystem = crate::filesystem::lower(self, prepared, sandbox, gateway_mount)?;
        args.append(&mut filesystem.args);
        match self.config.proc_mount() {
            crate::config::ProcMountPolicy::Required => {
                args.extend([BubblewrapFlag::Proc.as_str().into(), "/proc".into()]);
            }
            crate::config::ProcMountPolicy::Disabled => {
                args.extend([
                    BubblewrapFlag::Tmpfs.as_str().into(),
                    "/proc".into(),
                    BubblewrapFlag::RemountReadOnly.as_str().into(),
                    "/proc".into(),
                ]);
            }
        }
        if sandbox.filesystem().requirements().mode()
            == cageforge_policy::FilesystemMode::Restricted
        {
            args.extend([BubblewrapFlag::RemountReadOnly.as_str().into(), "/".into()]);
        }
        args.extend([
            BubblewrapFlag::ChangeDirectory.as_str().into(),
            prepared.working_directory(self)?.as_os_str().into(),
        ]);
        Ok(LinuxLaunchPlan { args, filesystem })
    }

    /// Launches a command from a backend-bound prepared request.
    pub fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<LinuxChild, LinuxBackendError> {
        self.spawn_observed(prepared, false, None)
    }

    fn spawn_observed(
        &self,
        prepared: PreparedBackendRequest<'_, Self>,
        trace: bool,
        sink: Option<std::sync::Arc<dyn cageforge_backend_api::TraceSink>>,
    ) -> Result<LinuxChild, LinuxBackendError> {
        let sandbox = prepared.sandbox(self)?;
        let network_mode = network_mode(sandbox)?;
        let mut gateway_runtime = if matches!(
            network_mode,
            LinuxNetworkMode::ProxyRouted | LinuxNetworkMode::ProxyRoutedWithUnixSockets
        ) {
            Some(GatewayRuntime::start(
                sandbox.network().clone(),
                self.config.network_gateway_config().clone(),
            )?)
        } else {
            None
        };
        let mut plan = self.lower(
            &prepared,
            gateway_runtime.as_ref().map(GatewayRuntime::mount_source),
        )?;
        let mut display = crate::gui::Display::start(
            sandbox.linux_gui(),
            &self.bubblewrap_file,
            &self.hardening_helper_file,
            &mut plan.args,
            &mut plan.filesystem.preserved_files,
        )?;
        let protected_create_monitor =
            ProtectedCreateMonitor::start(plan.filesystem.take_protected_create_paths())?;
        let command = prepared.command_spec(self)?;
        if command.program() == Path::new(IN_SANDBOX_HELPER_PATH) {
            return Err(LinuxBackendError::HardeningHelperPathCollision {
                path: PathBuf::from(IN_SANDBOX_HELPER_PATH),
            });
        }
        let environment = self.environment_input(sandbox.environment().base())?;
        let environment = prepared.apply_environment(self, environment)?;
        let local_ipc = LocalIpcPolicy::from_sandbox(sandbox)?;
        let bubblewrap_file = self
            .bubblewrap_file
            .try_clone()
            .map_err(|source| LinuxBackendError::ProcessSpawnFailed { source })?;
        let (auth_reader, auth_writer) = UnixStream::pair()
            .map_err(|source| LinuxBackendError::ProcessSpawnFailed { source })?;
        let auth_reader = move_stream_above_standard_streams(auth_reader)
            .map_err(|source| LinuxBackendError::ProcessSpawnFailed { source })?;
        let mut auth_writer = move_stream_above_standard_streams(auth_writer)
            .map_err(|source| LinuxBackendError::ProcessSpawnFailed { source })?;
        let mut descriptors = ControlledDescriptors::new();
        let mut filesystem_descriptors = BTreeMap::new();
        for descriptor in plan.filesystem.take_descriptor_files() {
            let source = descriptor.as_raw_fd();
            let target = descriptors.insert(descriptor)?;
            filesystem_descriptors.insert(source, target);
        }
        FilesystemPlan::remap_descriptor_arguments(&mut plan.args, &filesystem_descriptors)?;
        let bubblewrap_fd = descriptors.insert(bubblewrap_file.into())?;
        let auth_fd = descriptors.insert(auth_reader.into())?;
        let live = sink.and_then(|s| crate::access_transport::LiveReader::start(s).ok());
        let (reader, live_fd) = if let Some((reader, writer)) = live {
            (Some(reader), Some(descriptors.insert(writer.into())?))
        } else {
            (None, None)
        };
        let bubblewrap_program = format!("/proc/self/fd/{bubblewrap_fd}");
        let mut process = std::process::Command::new(bubblewrap_program);
        process.args(&plan.args);
        process.arg("--");
        process.arg(IN_SANDBOX_HELPER_PATH);
        process.arg("--apply-hardening");
        process.arg(command.program());
        process.args(command.args());
        process.env_clear();
        if let Some(fd) = live_fd {
            process.env(crate::helper_protocol::LIVE_FD_ENV, fd.to_string());
        }
        if trace {
            process.env(crate::helper_protocol::OBSERVE_ACCESS_ENV, "1");
        }
        process.env(AUTH_FD_ENV, auth_fd.to_string());
        let filesystem_restricted = sandbox.filesystem().requirements().mode()
            == cageforge_policy::FilesystemMode::Restricted;
        if filesystem_restricted || network_mode != LinuxNetworkMode::Direct {
            process.env(HARDENING_REQUIRED_ENV, "1");
        }
        match network_mode {
            LinuxNetworkMode::Direct => {}
            LinuxNetworkMode::DirectWithoutUnixSockets => {
                process.env(NETWORK_MODE_ENV, NETWORK_MODE_DIRECT_WITHOUT_UNIX);
            }
            LinuxNetworkMode::DirectWithUnixSockets => {
                process.env(NETWORK_MODE_ENV, NETWORK_MODE_DIRECT_WITH_UNIX);
            }
            LinuxNetworkMode::DisabledWithUnixSockets => {
                process.env(NETWORK_MODE_ENV, NETWORK_MODE_DISABLED_WITH_UNIX);
            }
            LinuxNetworkMode::Disabled if display.is_some() => {
                process.env(
                    NETWORK_MODE_ENV,
                    crate::helper_protocol::NETWORK_MODE_DISPLAY,
                );
            }
            LinuxNetworkMode::Disabled => {
                process.env(NETWORK_MODE_ENV, NETWORK_MODE_DISABLED);
            }
            LinuxNetworkMode::ProxyRouted | LinuxNetworkMode::ProxyRoutedWithUnixSockets => {
                let protocol = if display.is_some() {
                    crate::helper_protocol::NETWORK_MODE_PROXY_DISPLAY
                } else if network_mode == LinuxNetworkMode::ProxyRoutedWithUnixSockets {
                    NETWORK_MODE_PROXY_WITH_UNIX
                } else {
                    NETWORK_MODE_PROXY
                };
                process.env(NETWORK_MODE_ENV, protocol);
                process.env(GATEWAY_SOCKET_ENV, IN_SANDBOX_GATEWAY_SOCKET);
                process.env(
                    GATEWAY_CONNECTION_LIMIT_ENV,
                    self.config
                        .network_gateway_config()
                        .max_concurrent_connections()
                        .to_string(),
                );
            }
        }
        configure_stdio(&mut process, prepared.stdio(self)?);
        let timeout = match prepared.timeout_policy(self)? {
            cageforge_command::TimeoutPolicy::BackendDefault => Some(self.config.default_timeout()),
            cageforge_command::TimeoutPolicy::Limit(limit) => Some(limit),
            cageforge_command::TimeoutPolicy::Disabled => None,
        };
        // pre_exec hooks run in registration order. Only our mappings may
        // clear close-on-exec after the child has restricted inheritance.
        crate::bwrap::restrict_inheritance(&mut process);
        process
            .fd_mappings(descriptors.into_mappings())
            .map_err(|_| LinuxBackendError::ProcessDescriptorMappingCollision)?;
        let mut child = process
            .spawn()
            .map_err(|source| LinuxBackendError::ProcessSpawnFailed { source })?;
        if let Err(source) = auth_writer.set_write_timeout(Some(SETUP_HANDSHAKE_TIMEOUT)) {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Err(source) = auth_writer.write_all(AUTH_TOKEN) {
            return Err(setup_handshake_error(&mut child, source));
        }
        // Fork the gateway bridge before handing the helper any display channels.
        if let Some(runtime) = &gateway_runtime
            && let Err(source) = runtime.write_bridge_token(&mut auth_writer)
        {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Some(display) = display.as_mut()
            && let Err(source) = display.send(&mut auth_writer)
        {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Some(policy) = &local_ipc
            && let Err(source) = write_frame(&mut auth_writer, policy)
        {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Err(source) = write_environment(&mut auth_writer, &environment) {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Err(source) = auth_writer.set_read_timeout(Some(SETUP_HANDSHAKE_TIMEOUT)) {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Err(source) = read_setup_result(&mut auth_writer) {
            return Err(setup_handshake_error(&mut child, source));
        }
        // Bubblewrap finished mounting. The command is still waiting for RELEASE.
        if let Err(error) = plan.filesystem.verify_masks() {
            terminate_failed_setup(&mut child);
            return Err(error);
        }
        if let Some(runtime) = gateway_runtime.as_mut()
            && let Err(error) = runtime.detach_host_names()
        {
            terminate_failed_setup(&mut child);
            return Err(error);
        }
        let timeout_watchdog = match timeout {
            Some(timeout) => match TimeoutWatchdog::start(child.id(), timeout) {
                Ok(watchdog) => Some(watchdog),
                Err(error) => {
                    terminate_failed_setup(&mut child);
                    return Err(error);
                }
            },
            None => None,
        };
        if let Err(source) = auth_writer.write_all(RELEASE) {
            return Err(setup_handshake_error(&mut child, source));
        }
        if let Err(source) = auth_writer.shutdown(std::net::Shutdown::Write) {
            return Err(setup_handshake_error(&mut child, source));
        }
        let synthetic_targets = plan.filesystem.take_synthetic_targets();
        let mut child = LinuxChild::new(
            child,
            timeout_watchdog,
            synthetic_targets,
            protected_create_monitor,
            gateway_runtime.take(),
            auth_writer,
        );
        if let Some(display) = display {
            child.watch_display(display.services())?;
        }
        child.observe_access = trace;
        child.live_reader = reader;
        Ok(child)
    }

    fn environment_input(
        &self,
        base: EnvironmentBase,
    ) -> Result<EnvironmentInput, LinuxBackendError> {
        match base {
            EnvironmentBase::All => EnvironmentInput::all(std::env::vars_os())
                .map_err(|source| LinuxBackendError::EnvironmentPreparationFailed { source }),
            EnvironmentBase::Core => {
                let selected = std::env::vars_os().filter(|(name, _)| {
                    name.to_str().is_some_and(|name| {
                        matches!(
                            name,
                            "PATH"
                                | "SHELL"
                                | "TMPDIR"
                                | "TEMP"
                                | "TMP"
                                | "HOME"
                                | "LANG"
                                | "LC_ALL"
                                | "LC_CTYPE"
                                | "LOGNAME"
                                | "USER"
                        )
                    })
                });
                let core = cageforge_command::CoreEnvironment::from_selected(selected)
                    .map_err(|source| LinuxBackendError::EnvironmentPreparationFailed { source })?;
                Ok(EnvironmentInput::core(core))
            }
            EnvironmentBase::None => Ok(EnvironmentInput::empty()),
        }
    }
}

impl PreparedExecution for LinuxBackend {
    type Child = LinuxChild;
    type Error = LinuxBackendError;

    fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        LinuxBackend::prepare(self, request, context)
    }

    fn prepare_for_launch<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        let prepared = request.prepare_for(self, context)?;
        let sandbox = prepared.sandbox(self)?;
        validate_network_lowering(self, &prepared, sandbox)?;
        Ok(prepared)
    }

    fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<Self::Child, Self::Error> {
        LinuxBackend::spawn(self, prepared)
    }

    fn spawn_traced<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
        sink: Option<std::sync::Arc<dyn cageforge_backend_api::TraceSink>>,
    ) -> Result<Self::Child, Self::Error> {
        self.spawn_observed(prepared, true, sink)
    }
}

impl SandboxBackend for LinuxBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        let mut capabilities = BackendCapabilities::from_capabilities([
            BackendCapability::CommandExecution,
            BackendCapability::WorkingDirectory,
            BackendCapability::StdioInherit,
            BackendCapability::StdioNull,
            BackendCapability::StdioPipe,
            BackendCapability::TimeoutDisabled,
            BackendCapability::FilesystemRestricted,
            BackendCapability::FilesystemUnrestricted,
            BackendCapability::FilesystemScopes,
            BackendCapability::FilesystemAbsoluteScopes,
            BackendCapability::FilesystemWorkspaceScopes,
            BackendCapability::FilesystemRootScopes,
            BackendCapability::FilesystemRuntimeScopes,
            BackendCapability::FilesystemTmpdirScopes,
            BackendCapability::FilesystemConventionalTemporaryScopes,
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
            BackendCapability::LinuxPrivateDisplay,
            BackendCapability::NetworkLocalIpcIsolation,
            BackendCapability::NetworkLocalIpcRules,
            BackendCapability::NetworkLocalIpcDenyRules,
            BackendCapability::EnvironmentAll,
            BackendCapability::EnvironmentCore,
            BackendCapability::EnvironmentNone,
            BackendCapability::EnvironmentFilters,
            BackendCapability::EnvironmentOverrides,
        ]);
        if self.timeout_supported {
            capabilities = capabilities
                .with(BackendCapability::TimeoutBackendDefault)
                .with(BackendCapability::TimeoutLimit);
        }
        capabilities
    }
}

fn terminate_failed_setup(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn setup_handshake_error(
    child: &mut std::process::Child,
    source: impl Into<crate::error::SetupHandshakeError>,
) -> LinuxBackendError {
    terminate_failed_setup(child);
    let mut diagnostic = String::new();
    if let Some(stderr) = child.stderr.as_mut() {
        let _ = stderr
            .take(SETUP_DIAGNOSTIC_LIMIT_BYTES)
            .read_to_string(&mut diagnostic);
    }
    LinuxBackendError::SetupHandshakeFailed {
        source: source.into(),
        diagnostic,
    }
}

fn configure_stdio(process: &mut std::process::Command, stdio: cageforge_command::StdioSpec) {
    process.stdin(stream(stdio.stdin()));
    process.stdout(stream(stdio.stdout()));
    process.stderr(stream(stdio.stderr()));
}

fn stream(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Inherit => Stdio::inherit(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Pipe => Stdio::piped(),
    }
}

fn validate_network_lowering<'a>(
    backend: &LinuxBackend,
    prepared: &PreparedBackendRequest<'a, LinuxBackend>,
    sandbox: &EffectiveSandbox,
) -> Result<(), LinuxBackendError> {
    let _ = prepared.network_lowering(backend)?;
    let requirements = sandbox.network().requirements();
    if requirements.mode() == NetworkMode::External {
        return Err(LinuxBackendError::UnsupportedCapability {
            capability: BackendCapability::NetworkExternal,
        });
    }
    let mode = network_mode(sandbox)?;
    if sandbox.linux_gui() != crate::LinuxGuiMode::Disabled
        && (!matches!(
            mode,
            LinuxNetworkMode::Disabled | LinuxNetworkMode::ProxyRouted
        ) || requirements.local_ipc_deny_rules())
    {
        return Err(LinuxBackendError::DisplayIncompatible);
    }
    if mode == LinuxNetworkMode::DisabledWithUnixSockets {
        crate::hardening::offline_ipc::check_support()
            .map_err(|source| LinuxBackendError::OfflineUnixSocketUnavailable { source })?;
    }
    if mode == LinuxNetworkMode::ProxyRouted && !requirements.local_ipc_isolation() {
        return Err(NetworkCombinationError::ProxyRequiresUnixSocketIsolation.into());
    }
    Ok(())
}

fn network_mode(sandbox: &EffectiveSandbox) -> Result<LinuxNetworkMode, LinuxBackendError> {
    let requirements = sandbox.network().requirements();
    match requirements.mode() {
        NetworkMode::Disabled if requirements.local_ipc_rules() => {
            Ok(LinuxNetworkMode::DisabledWithUnixSockets)
        }
        NetworkMode::Disabled => Ok(LinuxNetworkMode::Disabled),
        NetworkMode::External => Err(LinuxBackendError::UnsupportedCapability {
            capability: BackendCapability::NetworkExternal,
        }),
        NetworkMode::Enabled
            if requirements.domain_rules()
                || requirements.local_address_restrictions()
                || requirements.resolved_targets() =>
        {
            Ok(
                if requirements.local_ipc_rules() || requirements.local_ipc_deny_rules() {
                    LinuxNetworkMode::ProxyRoutedWithUnixSockets
                } else {
                    LinuxNetworkMode::ProxyRouted
                },
            )
        }
        NetworkMode::Enabled
            if requirements.local_ipc_rules() || requirements.local_ipc_deny_rules() =>
        {
            Ok(LinuxNetworkMode::DirectWithUnixSockets)
        }
        NetworkMode::Enabled if requirements.local_ipc_isolation() => {
            Ok(LinuxNetworkMode::DirectWithoutUnixSockets)
        }
        NetworkMode::Enabled => Ok(LinuxNetworkMode::Direct),
    }
}

#[allow(unsafe_code)]
fn move_stream_above_standard_streams(stream: UnixStream) -> std::io::Result<UnixStream> {
    if stream.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(stream);
    }
    let original = stream.into_raw_fd();
    let relocated =
        unsafe { libc::fcntl(original, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
    if relocated < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(original) };
        return Err(error);
    }
    unsafe { libc::close(original) };
    Ok(unsafe { UnixStream::from_raw_fd(relocated) })
}
