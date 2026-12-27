// SPDX-License-Identifier: Apache-2.0

//! Select and launch an SDK ProcessContainer. Check host support separately
//! from each command. A policy failure never starts a second engine.

mod child;
mod proxy;

use crate::WindowsChild;
use crate::backend::{WindowsExecutionMode, map_filesystem_plan, timeout};
use crate::filesystem::plan::{FilesystemPlan, FilesystemPlanAccess, MissingFilesystemTargetKind};
use cageforge_backend_api::{LaunchWarning, PreparedBackendRequest};
use cageforge_command::{StdioMode, StdioSpec};
use cageforge_policy::{UnixSocketMode, WindowsBackendMode};
pub(crate) use child::Child;
use mxc_sdk::v1::{
    self,
    configs::{ProcessContainerConfig, ProcessContainerUi, ProcessContainerUiIsolation},
};
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOEXW;
use windows_sys::Win32::System::SystemServices::VER_NT_WORKSTATION;

use crate::{WindowsBackend, WindowsBackendError};

/// Result of checking MXC Process Isolation without opening or changing setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WindowsMxcSupport {
    /// The host has the required native APIs. Policy checks still apply.
    Available,
    /// This Windows edition or update is outside the supported build matrix.
    UnsupportedWindows,
    /// Windows does not provide the ProcessContainer API.
    MissingApi,
    /// The host cannot enforce explicit path denials.
    MissingPathDenials,
}

pub(super) struct Prepared {
    request: v1::ContainerRequest,
    stdio: StdioSpec,
    options: v1::SpawnExtendedOptions,
    // Keep all file and directory handles pinned until the SDK takes ownership.
    _plan: FilesystemPlan,
    proxy: Option<proxy::Peer>,
}

type Error = WindowsBackendError;

type Request<'a> = PreparedBackendRequest<'a, WindowsBackend>;

impl WindowsMxcSupport {
    /// Explains why this host needs the legacy implementation.
    pub const fn legacy_reason(self) -> Option<&'static str> {
        match self {
            Self::Available => None,
            Self::UnsupportedWindows => Some("This Windows edition or build does not support MXC."),
            Self::MissingApi => Some("The ProcessContainer API is unavailable."),
            Self::MissingPathDenials => Some("Windows cannot enforce MXC path denials."),
        }
    }
}

impl WindowsMxcSupport {
    /// Returns a concrete backend, or rejects an unavailable explicit request.
    pub fn select(
        self,
        mode: WindowsBackendMode,
    ) -> Result<WindowsBackendMode, WindowsBackendError> {
        use WindowsBackendMode::{Acl, Auto, Mxc};
        match (mode, self) {
            (Acl, _) => Ok(Acl),
            (_, Self::Available) => Ok(Mxc),
            (Auto, _) => Ok(Acl),
            _ => Err(WindowsBackendError::MxcUnavailable),
        }
    }
}

impl WindowsBackend {
    /// Performance advisory for launches that use the legacy Windows ACL path.
    pub const LEGACY_ACL_WARNING: LaunchWarning = LaunchWarning {
        code: "windows_legacy_acl",
        message: "The Cageforge ACL backend can start large projects more slowly than MXC.",
    };

    /// Checks the host only. This does not load the permissions journal,
    /// install helpers, or create a container.
    pub fn probe_mxc_support() -> Result<WindowsMxcSupport, WindowsBackendError> {
        if !supported_host().map_err(WindowsBackendError::filesystem_enforcement)? {
            return Ok(WindowsMxcSupport::UnsupportedWindows);
        }
        let result = v1::probe(None).map_err(|_| WindowsBackendError::MxcProbe)?;
        if result.error.is_some() && result.tier.is_some() {
            return Err(WindowsBackendError::MxcProbe);
        }
        if !result.probes.base_container_api_present {
            return Ok(WindowsMxcSupport::MissingApi);
        }
        if !result.probes.base_container_supports_deny_paths {
            return Ok(WindowsMxcSupport::MissingPathDenials);
        }
        if result.error.is_some() || result.tier != Some("base-container") {
            return Err(WindowsBackendError::MxcProbe);
        }
        Ok(WindowsMxcSupport::Available)
    }
}

impl WindowsBackend {
    /// Resolve the requested engine once. A policy cannot change this choice.
    pub fn select_mode(
        mode: WindowsBackendMode,
    ) -> Result<WindowsBackendMode, WindowsBackendError> {
        if mode == WindowsBackendMode::Acl {
            return Ok(mode);
        }
        Self::probe_mxc_support()?.select(mode)
    }
}

// Microsoft's build numbers are serviced independently. A larger build can
// have a lower revision threshold. Do not compare against one combined floor.
fn minimum_revision(build: u32) -> Option<u32> {
    match build {
        26100 | 26200 => Some(9278),
        28000 => Some(2804),
        26300 => Some(9550),
        _ => None,
    }
}

#[allow(unsafe_code)]
fn supported_host() -> io::Result<bool> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    // SAFETY: RtlGetVersion accepts the extended layout selected by its size.
    let status = unsafe { RtlGetVersion((&raw mut version).cast()) };
    if status < 0 {
        return Err(io::Error::other("Windows version query failed"));
    }
    if u32::from(version.wProductType) != VER_NT_WORKSTATION {
        return Ok(false);
    }
    let Some(minimum) = minimum_revision(version.dwBuildNumber) else {
        return Ok(false);
    };
    let mut revision = 0u32;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: the registry function is limited to a DWORD in writable storage.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows_sys::w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            windows_sys::w!("UBR"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut revision).cast(),
            &mut length,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(length == size_of::<u32>() as u32 && revision >= minimum)
}

#[allow(unsafe_code)]
fn volume_denials() -> Result<Vec<String>, WindowsBackendError> {
    // SAFETY: GetLogicalDrives has no inputs or output pointers.
    let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    if mask == 0 {
        return Err(WindowsBackendError::filesystem_enforcement(
            io::Error::last_os_error(),
        ));
    }
    Ok((0..26u8)
        .filter(|i| mask & (1u32 << i) != 0)
        .map(|i| format!("{}:\\", char::from(b'A' + i)))
        .collect())
}

fn text(value: &OsStr) -> Result<&str, Error> {
    value
        .to_str()
        .filter(|value| !value.contains('\0'))
        .ok_or(Error::MxcPolicy(
            "MXC requires Unicode text without NUL characters.",
        ))
}

fn filesystem(plan: &FilesystemPlan) -> Result<v1::FilesystemPolicy, Error> {
    let mut policy = v1::FilesystemPolicy {
        denied_paths: volume_denials()?,
        ..Default::default()
    };
    let volumes = policy.denied_paths.len();
    for target in plan.targets() {
        let path = target.path().final_path();
        if !policy.denied_paths[..volumes].iter().any(|volume| {
            path != Path::new(volume) && cageforge_path::is_within(path, Path::new(volume))
        }) {
            return Err(Error::MxcPolicy(
                "MXC requires a path below a local volume root.",
            ));
        }
        let list = match target.access() {
            FilesystemPlanAccess::ReadRoot
            | FilesystemPlanAccess::PlatformReadRoot
            | FilesystemPlanAccess::ReadOnly => &mut policy.readonly_paths,
            FilesystemPlanAccess::WriteRoot => &mut policy.readwrite_paths,
            FilesystemPlanAccess::Deny => &mut policy.denied_paths,
        };
        list.push(text(path.as_os_str())?.to_owned());
    }
    for missing in plan.missing_targets() {
        let path = text(missing.path().as_os_str())?.to_owned();
        match missing.kind() {
            MissingFilesystemTargetKind::Protected if !missing.is_protected_read_only() => {
                policy.denied_paths.push(path)
            }
            MissingFilesystemTargetKind::Protected | MissingFilesystemTargetKind::ReadOnly => {
                policy.readonly_paths.push(path)
            }
            // A skipped selector must never turn into a future grant.
            MissingFilesystemTargetKind::SkippedScope => {
                return Err(Error::MxcPolicy("MXC requires existing scope paths."));
            }
        }
    }
    Ok(policy)
}

fn options(stdio: StdioSpec) -> Result<v1::SpawnExtendedOptions, Error> {
    use StdioMode::{Inherit, Null, Pipe};
    let mut options = v1::SpawnExtendedOptions::default();
    options.stdio = match (stdio.stdin(), stdio.stdout(), stdio.stderr()) {
        (Inherit, Inherit, Inherit) => v1::SpawnStdio::Inherit,
        (Pipe | Null, Pipe | Null, Pipe | Null) => v1::SpawnStdio::Pipes,
        _ => {
            return Err(Error::MxcPolicy(
                "MXC requires all three standard streams to inherit together.",
            ));
        }
    };
    Ok(options)
}

pub(super) fn prepare(
    backend: &WindowsBackend,
    request: &Request<'_>,
    mode: WindowsExecutionMode,
) -> Result<Prepared, Error> {
    let sandbox = request.sandbox(backend)?;
    if sandbox.filesystem().requirements().globs() {
        return Err(Error::MxcGlobUnsupported);
    }
    let stdio = request.stdio(backend)?;
    let options = options(stdio)?;
    let plan = FilesystemPlan::for_container(backend, request, backend.container_scopes.as_deref())
        .map_err(map_filesystem_plan)?;
    let fs = filesystem(&plan)?;
    if !fs.readwrite_paths.is_empty()
        && request
            .network_lowering(backend)?
            .layers()
            .any(|l| l.unix_socket_mode() != UnixSocketMode::Enabled)
    {
        return Err(Error::MxcPolicy(
            "MXC cannot isolate Unix sockets in writable directories.",
        ));
    }
    let proxy = (mode == WindowsExecutionMode::ProxyRouted)
        .then(|| proxy::Peer::inspect(backend))
        .transpose()?;
    let action = match mode {
        WindowsExecutionMode::Direct => v1::NetworkAction::Allow,
        WindowsExecutionMode::Disabled | WindowsExecutionMode::ProxyRouted => {
            v1::NetworkAction::Deny
        }
    };
    let command = request.command_spec(backend)?;
    let line = child::command_line(command.program(), command.args())?;
    let mut native = v1::ContainerRequest::new(line);
    let mut pc = ProcessContainerConfig::default();
    pc.capabilities = vec!["registryRead".into()];
    let mut ui = ProcessContainerUi::default();
    ui.isolation = ProcessContainerUiIsolation::Container;
    pc.ui = Some(ui);
    if let Some(peer) = &proxy {
        let mut network = v1::configs::ProcessContainerNetwork::default();
        network.allowed_proxy_peer = Some(peer.profile());
        pc.network = Some(network);
    }
    native.containment = v1::Containment::ProcessContainer(pc);
    native.ui = Some(v1::UiPolicy {
        disable: false,
        ..Default::default()
    });
    native.filesystem = Some(fs);
    native.network = Some(v1::NetworkPolicy {
        egress: Some(v1::NetworkEgressPolicy {
            default: Some(action),
            ..Default::default()
        }),
        ingress: Some(v1::NetworkIngressPolicy {
            // Direct explicitly includes the private network. Windows gates
            // both directions with one private-network capability.
            default: Some(if proxy.is_some() {
                v1::NetworkAction::Allow
            } else {
                action
            }),
            host_loopback: Some(action),
        }),
        runtime_config: proxy.as_ref().map(|peer| v1::NetworkRuntimeConfig {
            network_proxy: Some(format!("http://{}", peer.address())),
        }),
    });
    let input = backend.environment_input(sandbox.environment().base())?;
    let mut env = request.apply_environment(backend, input)?;
    if let Some(peer) = &proxy {
        crate::backend::apply_proxy_environment(&mut env, peer.address());
    }
    let pairs: Vec<_> = env
        .iter()
        .map(|(name, value)| Ok((text(name)?.to_owned(), text(value)?.to_owned())))
        .collect::<Result<_, Error>>()?;
    for required in ["SystemRoot", "LOCALAPPDATA"] {
        if !pairs
            .iter()
            .any(|(key, value)| key.eq_ignore_ascii_case(required) && !value.is_empty())
        {
            return Err(Error::MxcPolicy(
                "The MXC environment requires SystemRoot and LOCALAPPDATA.",
            ));
        }
    }
    native.inherit_default_environment = Some(false);
    native.environment = Some(pairs);
    native.working_directory =
        Some(text(request.working_directory(backend)?.as_os_str())?.to_owned());
    native.timeout_ms = timeout(request, backend)?
        .map(|d| {
            u32::try_from(d.as_millis())
                .ok()
                .filter(|n| *n != 0)
                .ok_or(Error::MxcPolicy("The timeout exceeds the MXC range."))
        })
        .transpose()?;
    let result = v1::probe(Some(&native)).map_err(|_| Error::MxcProbe)?;
    if result.error.is_some()
        || result.tier != Some("base-container")
        || result.needs_dacl_augmentation != Some(false)
        || !result.probes.base_container_api_present
        || !result.probes.base_container_supports_deny_paths
    {
        return Err(Error::MxcPolicy(
            "Windows cannot apply this MXC policy without changing permissions.",
        ));
    }
    Ok(Prepared {
        request: native,
        stdio,
        options,
        _plan: plan,
        proxy,
    })
}

pub(super) fn spawn(
    backend: &WindowsBackend,
    request: &Request<'_>,
    mode: WindowsExecutionMode,
) -> Result<WindowsChild, Error> {
    // A prepared request can outlive its validation. Resolve all paths again.
    let prepared = prepare(backend, request, mode)?;
    let proxy = prepared
        .proxy
        .map(|peer| peer.start(backend, request))
        .transpose()?;
    let timeout_ms = prepared.request.timeout_ms;
    let process = v1::spawn_with_extended_options(prepared.request, prepared.options)
        .map_err(child::failure)?;
    Ok(WindowsChild::from_container(Child::new(
        process,
        prepared.stdio,
        timeout_ms,
        proxy,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_depends_on_the_host_and_an_explicit_choice_only() {
        use WindowsBackendMode::{Acl, Auto, Mxc};
        for status in [
            WindowsMxcSupport::MissingApi,
            WindowsMxcSupport::MissingPathDenials,
            WindowsMxcSupport::UnsupportedWindows,
        ] {
            assert_eq!(status.select(Auto).unwrap(), Acl);
            assert_eq!(status.select(Acl).unwrap(), Acl);
            assert!(matches!(status.select(Mxc), Err(Error::MxcUnavailable)));
        }
        assert_eq!(WindowsMxcSupport::Available.select(Auto).unwrap(), Mxc);
        assert_eq!(WindowsMxcSupport::Available.select(Acl).unwrap(), Acl);
        assert_eq!(WindowsMxcSupport::Available.select(Mxc).unwrap(), Mxc);
    }
}
