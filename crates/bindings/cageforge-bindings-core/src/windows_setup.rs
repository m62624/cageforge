// SPDX-License-Identifier: Apache-2.0

//! One read-only setup decision for the Python and JVM packages.

#[cfg(target_os = "windows")]
use cageforge::{
    WindowsBackend, WindowsBackendError, WindowsBackendMode, WindowsSetup, WindowsSetupStaleReason,
    WindowsSetupStatus, WindowsSetupTarget,
};

/// Native setup snapshot for the binding adapters.
pub struct BindingWindowsSetupStatus {
    pub state: &'static str,
    pub stale_reason: Option<&'static str>,
    pub hint: Option<&'static str>,
    pub installed_backends: &'static [&'static str],
    pub selected_backend: &'static str,
    pub requires_setup: bool,
    pub install_target: Option<&'static str>,
}

impl BindingWindowsSetupStatus {
    /// Only a confirmed lookup miss warrants suggesting a different ID.
    pub fn unknown_project(report: &cageforge::DiagnosticReport) -> bool {
        report.code == "windows_setup_project_cleanup"
            && report
                .causes
                .first()
                .is_some_and(|cause| cause.code == "windows_project_unknown")
    }

    const LEGACY_HINT: &str = "Stop active sandboxes. Call WindowsSetup.install() to keep ACL and migrate the permissions journal.";
    #[cfg(target_os = "windows")]
    const SWITCH_HINT: &str = "Stop active sandboxes. Call WindowsSetup.install() to keep ACL and migrate the journal. For MXC alone, call WindowsSetup.uninstall() first. Only after it succeeds, install the MXC target. Keep ACL for glob rules.";
    const VERSION_HINT: &str = "Stop active sandboxes. With approval, call WindowsSetup.install() for Auto or pass the original setup target.";
    const OWNER_HINT: &str = "Sign in with the Windows account that installed Cageforge. Check WindowsSetup.status() again.";
    const ACCOUNT_HINT: &str = "Stop active sandboxes. Ask an administrator to check the Cageforge accounts. Keep the setup files and permissions journal.";

    /// Match the same advice for status, verification and initialization.
    pub fn stale_hint(report: &cageforge::DiagnosticReport) -> Option<&'static str> {
        if report.platform.as_deref() != Some("windows")
            || report.operation.as_deref() != Some("verify_setup")
        {
            return None;
        }
        match report.code.as_str() {
            "windows_setup_legacy_acl" => Some(Self::LEGACY_HINT),
            "windows_setup_version_mismatch" => Some(Self::VERSION_HINT),
            "windows_setup_owner_mismatch" => Some(Self::OWNER_HINT),
            "windows_setup_account_identity_mismatch" => Some(Self::ACCOUNT_HINT),
            _ => None,
        }
    }

    /// Select the same backend as a launch. Never provision or repair setup.
    #[cfg(target_os = "windows")]
    pub fn read(
        setup: &WindowsSetup,
        requested: WindowsBackendMode,
        uses_proxy: bool,
    ) -> Result<Self, WindowsBackendError> {
        let selected = WindowsBackend::select_mode(requested)?;
        let (state, stale, installed) = match setup.status()? {
            WindowsSetupStatus::Missing { .. } => ("missing", None, None),
            WindowsSetupStatus::Stale { reason, .. } => {
                let advice = match reason {
                    WindowsSetupStaleReason::LegacyAcl => (
                        "legacy_acl",
                        if selected == WindowsBackendMode::Mxc {
                            Self::SWITCH_HINT
                        } else {
                            Self::LEGACY_HINT
                        },
                    ),
                    WindowsSetupStaleReason::Version { .. } => ("version", Self::VERSION_HINT),
                    WindowsSetupStaleReason::Owner { .. } => ("owner", Self::OWNER_HINT),
                    WindowsSetupStaleReason::AccountIdentity => {
                        ("account_identity", Self::ACCOUNT_HINT)
                    }
                };
                ("stale", Some(advice), None)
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
        let install_target =
            (requires_setup && stale.is_none() && !installed_backends.contains(&selected_backend))
                .then_some(selected_backend);
        let (stale_reason, hint) = stale.unzip();
        Ok(Self {
            state,
            stale_reason,
            hint,
            installed_backends,
            selected_backend,
            requires_setup,
            install_target,
        })
    }
}
