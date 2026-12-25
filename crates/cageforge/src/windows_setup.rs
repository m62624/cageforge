// SPDX-License-Identifier: Apache-2.0

//! One read-only setup decision for the Python and JVM packages.

use crate::{
    WindowsBackend, WindowsBackendError, WindowsBackendMode, WindowsSetup, WindowsSetupStaleReason,
    WindowsSetupStatus, WindowsSetupTarget,
};

/// Native setup snapshot for the binding adapters.
#[doc(hidden)]
pub struct BindingWindowsSetupStatus {
    pub state: &'static str,
    pub stale_reason: Option<&'static str>,
    pub installed_backends: &'static [&'static str],
    pub selected_backend: &'static str,
    pub requires_setup: bool,
    pub install_target: Option<&'static str>,
}

impl BindingWindowsSetupStatus {
    /// Select the same backend as a launch. Never provision or repair setup.
    pub fn read(
        setup: &WindowsSetup,
        requested: WindowsBackendMode,
        uses_proxy: bool,
    ) -> Result<Self, WindowsBackendError> {
        let selected = WindowsBackend::select_mode(requested)?;
        let (state, stale_reason, installed) = match setup.status()? {
            WindowsSetupStatus::Missing { .. } => ("missing", None, None),
            WindowsSetupStatus::Stale { reason, .. } => {
                let reason = match reason {
                    WindowsSetupStaleReason::Version { .. } => "version",
                    WindowsSetupStaleReason::Owner { .. } => "owner",
                    WindowsSetupStaleReason::AccountIdentity => "account_identity",
                };
                ("stale", Some(reason), None)
            }
            WindowsSetupStatus::Ready(details) => ("ready", None, Some(details.backends())),
        };
        let installed_backends: &[_] = match installed {
            None => &[],
            Some(WindowsSetupTarget::Acl) => &["acl"],
            Some(WindowsSetupTarget::Mxc) => &["mxc"],
            Some(WindowsSetupTarget::Both) => &["acl", "mxc"],
        };
        let (selected_backend, requires_setup) = match selected {
            WindowsBackendMode::Acl => ("acl", true),
            WindowsBackendMode::Mxc => ("mxc", uses_proxy),
            WindowsBackendMode::Auto => unreachable!("select_mode resolves Auto"),
        };
        // A stale marker cannot identify a component that is safe to add.
        let install_target = (requires_setup
            && stale_reason.is_none()
            && !installed_backends.contains(&selected_backend))
        .then_some(selected_backend);
        Ok(Self {
            state,
            stale_reason,
            installed_backends,
            selected_backend,
            requires_setup,
            install_target,
        })
    }
}
