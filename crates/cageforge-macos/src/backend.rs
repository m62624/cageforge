// SPDX-License-Identifier: Apache-2.0

//! macOS backend capability declaration and initial construction boundary.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use cageforge_backend_api::{
    BackendCapabilities, BackendCapability, BackendIdentity, BackendRequest,
    PreparedBackendRequest, PreparedExecution, SandboxBackend,
};
use cageforge_command::{CoreEnvironment, EnvironmentBase, EnvironmentInput};
use cageforge_path::is_within;
use cageforge_policy::FilesystemDecision;
use cageforge_policy::PathResolutionContext;

use crate::config::MacosBackendConfig;
use crate::error::{MacosBackendError, MacosFilesystemError};
use crate::filesystem::MacosFilesystemPlan;
use crate::network::{GatewayRuntime, MacosNetworkPlan};
use crate::process::{MacosChild, launchd};
use crate::runtime::is_fixed_executable;
use crate::seatbelt::SeatbeltProfile;

/// A macOS-native backend bound to one validated Seatbelt executable.
///
/// The backend is reusable. Each future `spawn` operation will construct its
/// own policy and process boundary; this object does not represent a shared
/// persistent sandbox.
pub struct MacosBackend {
    config: MacosBackendConfig,
    identity: BackendIdentity,
}

impl MacosBackend {
    /// Constructs a backend after validating the fixed Seatbelt executable.
    pub fn new(mut config: MacosBackendConfig) -> Result<Self, MacosBackendError> {
        if config.automatic
            && let Some(set) = crate::helpers().automatic()?
        {
            config = config.with_helpers(&set)?;
        }
        Self::check_seatbelt(&config)?;
        crate::process::identity::verify_available()?;
        Ok(Self {
            config,
            identity: BackendIdentity::new(),
        })
    }

    fn check_seatbelt(config: &MacosBackendConfig) -> Result<(), MacosBackendError> {
        let path = config.seatbelt_executable().to_path_buf();
        let metadata = fs::symlink_metadata(&path).map_err(|source| {
            MacosBackendError::SeatbeltExecutable {
                path: path.clone(),
                source,
            }
        })?;
        if metadata.file_type().is_symlink() {
            return Err(MacosBackendError::SeatbeltExecutableSymlink { path });
        }
        if !metadata.is_file() {
            return Err(MacosBackendError::SeatbeltExecutableNotRegular { path });
        }
        Ok(())
    }

    /// Returns the immutable backend configuration.
    pub const fn config(&self) -> &MacosBackendConfig {
        &self.config
    }

    /// Runs common Cageforge preflight and native filesystem/network lowering.
    pub fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, MacosBackendError> {
        let prepared = request.prepare_for(self, context)?;
        self.validate_program(&prepared)?;
        MacosFilesystemPlan::lower(self, &prepared)?;
        MacosNetworkPlan::lower(self, &prepared)?;
        Ok(prepared)
    }

    fn validate_program<'a>(
        &self,
        prepared: &PreparedBackendRequest<'a, Self>,
    ) -> Result<(), MacosBackendError> {
        let program = prepared.command_spec(self)?.program();
        if !Path::new(program).is_absolute() {
            return Ok(());
        }
        let program = Path::new(program).to_path_buf();
        if is_fixed_executable(&program) {
            return Ok(());
        }
        match prepared.filesystem_access_for_path(self, &program)? {
            FilesystemDecision::Read | FilesystemDecision::Write => {}
            FilesystemDecision::Deny => {
                return Err(MacosFilesystemError::ProgramRequiresRead { path: program }.into());
            }
            FilesystemDecision::ExternallyEnforced => {
                return Err(MacosFilesystemError::ExternalOwnership.into());
            }
        }
        let path_context = prepared.path_context(self)?;
        if !path_context
            .executable_roots()
            .iter()
            .any(|root| is_within(&program, root))
        {
            return Err(
                MacosFilesystemError::ProgramRequiresExecutableRoot { path: program }.into(),
            );
        }
        Ok(())
    }

    /// Launches one command in its own Seatbelt process boundary.
    pub fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<MacosChild, MacosBackendError> {
        self.spawn_inner(prepared, None)
    }

    fn spawn_inner<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
        collector: Option<crate::denial_log::Collector>,
    ) -> Result<MacosChild, MacosBackendError> {
        let sandbox = prepared.sandbox(self)?;
        let filesystem = MacosFilesystemPlan::lower(self, &prepared)?;
        let mut network = MacosNetworkPlan::lower(self, &prepared)?;
        let timeout = match prepared.timeout_policy(self)? {
            cageforge_command::TimeoutPolicy::BackendDefault => Some(self.config.default_timeout()),
            cageforge_command::TimeoutPolicy::Limit(timeout) => Some(timeout),
            cageforge_command::TimeoutPolicy::Disabled => None,
        };
        let mut gateway = if network.requires_gateway() {
            Some(GatewayRuntime::start(
                sandbox.network().clone(),
                self.config.network_gateway_config().clone(),
            )?)
        } else {
            None
        };
        if let Some(runtime) = gateway.as_ref() {
            network = network.with_ingress_port(runtime.port());
        }
        let profile = SeatbeltProfile::for_launch(
            &filesystem,
            &network,
            collector.as_ref().and_then(|c| c.tag()),
        )?;
        let command_spec = prepared.command_spec(self)?;
        let mut environment = prepared
            .apply_environment(self, self.environment_input(sandbox.environment().base())?)?;
        if let Some(port) = network.proxy_port() {
            apply_proxy_environment(&mut environment, port);
        }

        // A long-lived configuration can outlast the configured program.
        Self::check_seatbelt(&self.config)?;
        let mut command = std::process::Command::new(self.config.seatbelt_executable());
        command.arg("-p").arg(profile.policy());
        for definition in profile.definitions() {
            let mut definition_argument = OsString::from("-D");
            definition_argument.push(definition.name());
            definition_argument.push("=");
            definition_argument.push(definition.value());
            command.arg(definition_argument);
        }
        command.arg("--");
        command.arg(command_spec.program());
        command.args(command_spec.args());
        command.current_dir(prepared.working_directory(self)?);
        command.env_clear();
        command.envs(environment);
        let stdio = prepared.stdio(self)?;
        let helper = self
            .config
            .helper_executable()
            .map_err(|source| MacosBackendError::ProcessStart { source })?;
        // launchd accepts a path. Keep a private copy of the checked bytes
        // through XPC authentication so cache replacement cannot redirect it.
        let snapshot = if let Some(set) = &self.config.helpers {
            use std::os::unix::fs::PermissionsExt;
            let bytes = set.verified_bytes("cageforge-macos-helper")?;
            let mut temp =
                tempfile::NamedTempFile::new_in(set.directory()).map_err(crate::HelperError::Io)?;
            std::io::Write::write_all(&mut temp, &bytes).map_err(crate::HelperError::Io)?;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o500))
                .map_err(crate::HelperError::Io)?;
            Some(temp.into_temp_path())
        } else {
            None
        };
        let path = snapshot
            .as_ref()
            .map_or(helper.as_path(), |file| file.as_ref());
        let session = launchd::Session::launch(path, &command, timeout, &stdio, gateway.take())?;
        Ok(MacosChild::from_session(session, collector))
    }

    fn environment_input(
        &self,
        base: EnvironmentBase,
    ) -> Result<EnvironmentInput, MacosBackendError> {
        match base {
            EnvironmentBase::All => EnvironmentInput::all(std::env::vars_os())
                .map_err(|source| MacosBackendError::EnvironmentPreparation { source }),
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
                let core = CoreEnvironment::from_selected(selected)
                    .map_err(|source| MacosBackendError::EnvironmentPreparation { source })?;
                Ok(EnvironmentInput::core(core))
            }
            EnvironmentBase::None => Ok(EnvironmentInput::empty()),
        }
    }
}

impl std::fmt::Debug for MacosBackend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MacosBackend")
            .field("config", &self.config)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl PreparedExecution for MacosBackend {
    type Child = MacosChild;
    type Error = MacosBackendError;

    fn prepare<'a>(
        &self,
        request: BackendRequest<'a>,
        context: &cageforge_policy::PathResolutionContext,
    ) -> Result<PreparedBackendRequest<'a, Self>, Self::Error> {
        MacosBackend::prepare(self, request, context)
    }

    fn spawn<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
    ) -> Result<Self::Child, Self::Error> {
        MacosBackend::spawn(self, prepared)
    }

    fn spawn_traced<'a>(
        &self,
        prepared: PreparedBackendRequest<'a, Self>,
        sink: Option<std::sync::Arc<dyn cageforge_backend_api::TraceSink>>,
    ) -> Result<Self::Child, Self::Error> {
        self.spawn_inner(prepared, Some(crate::denial_log::Collector::start(sink)))
    }
}

impl SandboxBackend for MacosBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::from_capabilities([
            BackendCapability::CommandExecution,
            BackendCapability::WorkingDirectory,
            BackendCapability::StdioInherit,
            BackendCapability::StdioNull,
            BackendCapability::StdioPipe,
            BackendCapability::TimeoutDisabled,
            BackendCapability::TimeoutBackendDefault,
            BackendCapability::TimeoutLimit,
            BackendCapability::FilesystemRestricted,
            BackendCapability::FilesystemUnrestricted,
            BackendCapability::FilesystemScopes,
            BackendCapability::FilesystemExecutableMapping,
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
            BackendCapability::NetworkLocalIpcIsolation,
            BackendCapability::NetworkLocalIpcRules,
            BackendCapability::EnvironmentAll,
            BackendCapability::EnvironmentCore,
            BackendCapability::EnvironmentNone,
            BackendCapability::EnvironmentFilters,
            BackendCapability::EnvironmentOverrides,
        ])
    }
}

fn apply_proxy_environment(environment: &mut BTreeMap<OsString, OsString>, port: u16) {
    const HTTP_NAMES: [&str; 4] = ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"];
    const SOCKS_NAMES: [&str; 2] = ["ALL_PROXY", "all_proxy"];
    const BYPASS_NAMES: [&str; 2] = ["NO_PROXY", "no_proxy"];
    environment.retain(|name, _| {
        let key = cageforge_command::EnvironmentNameKey::new(name);
        !HTTP_NAMES
            .into_iter()
            .chain(SOCKS_NAMES)
            .chain(BYPASS_NAMES)
            .any(|managed| key == cageforge_command::EnvironmentNameKey::new(OsStr::new(managed)))
    });
    let endpoint = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
    let http = OsString::from(format!("http://{endpoint}"));
    let socks = OsString::from(format!("socks5h://{endpoint}"));
    for name in HTTP_NAMES {
        environment.insert(OsString::from(name), http.clone());
    }
    for name in SOCKS_NAMES {
        environment.insert(OsString::from(name), socks.clone());
    }
    for name in BYPASS_NAMES {
        environment.insert(OsString::from(name), OsString::new());
    }
}
