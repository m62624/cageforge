// SPDX-License-Identifier: Apache-2.0

//! Choose human recovery steps from the typed failure and the selected source.
//! These actions are display text only. Never execute them during diagnosis.

use std::error::Error;

use cageforge::{Cageforge, DiagnosticReport, HelperError};
#[cfg(target_os = "windows")]
use cageforge::{WindowsSetupError, WindowsSetupVerificationError};

use crate::{CLI_NAME, CliError, Command, HelpersCommand};

pub(crate) enum Action {
    Default,
    Explicit,
    Prepare,
    #[cfg(target_os = "windows")]
    Install,
    #[cfg(target_os = "windows")]
    Uninstall,
    #[cfg(target_os = "windows")]
    Recovery,
    #[cfg(target_os = "windows")]
    CustomState,
}

impl Action {
    pub(crate) fn for_command(command: &Command) -> Self {
        match command {
            Command::Run(args) | Command::Check(args) if args.helpers.explicit() => Self::Explicit,
            Command::Doctor(args) if args.helpers.explicit() => Self::Explicit,
            Command::Helpers {
                directory: Some(_), ..
            }
            | Command::Helpers {
                trusted_manifest: Some(_),
                ..
            } => Self::Explicit,
            Command::Helpers {
                command:
                    Some(
                        HelpersCommand::Build { .. }
                        | HelpersCommand::Download { .. }
                        | HelpersCommand::Embedded { replace: true },
                    ),
                ..
            } => Self::Prepare,
            #[cfg(target_os = "windows")]
            Command::Doctor(args) if args.state_dir.is_some() => Self::CustomState,
            #[cfg(target_os = "windows")]
            Command::Setup(setup) if setup.helpers().explicit() => Self::Explicit,
            #[cfg(target_os = "windows")]
            Command::Setup(setup) => match setup {
                crate::SetupCommand::Install { .. } => Self::Install,
                crate::SetupCommand::Uninstall { .. } => Self::Uninstall,
                crate::SetupCommand::Prune { recovery: true, .. }
                | crate::SetupCommand::Prune {
                    discard_recovery: true,
                    ..
                } => Self::Recovery,
                crate::SetupCommand::Status {
                    state_dir: Some(_), ..
                }
                | crate::SetupCommand::Stats {
                    state_dir: Some(_), ..
                }
                | crate::SetupCommand::Maintenance {
                    state_dir: Some(_), ..
                } => Self::CustomState,
                crate::SetupCommand::Status {
                    state_dir: None, ..
                }
                | crate::SetupCommand::Stats {
                    state_dir: None, ..
                }
                | crate::SetupCommand::Maintenance {
                    state_dir: None, ..
                }
                | crate::SetupCommand::Prune { .. } => Self::Default,
            },
            _ => Self::Default,
        }
    }

    pub(crate) fn hint(
        &self,
        error: &CliError,
        report: &mut DiagnosticReport,
        command: Option<&str>,
    ) -> Option<String> {
        // Transparent error variants can forward source() past the helper
        // itself. Inspect the typed wrapper at each layer, including profiles.
        let mut cause: &(dyn Error + 'static) = error;
        loop {
            if let Some(CliError::Helpers(helper)) = cause.downcast_ref() {
                return self.cache_hint(helper, report, command);
            }
            if let Some(helper) = cause.downcast_ref::<HelperError>() {
                return self.cache_hint(helper, report, command);
            }
            #[cfg(target_os = "linux")]
            if let Some(cageforge::LinuxBackendError::NativeHelpers(helper)) = cause.downcast_ref()
            {
                return self.cache_hint(helper, report, command);
            }
            #[cfg(target_os = "macos")]
            if let Some(cageforge::MacosBackendError::NativeHelpers(helper)) = cause.downcast_ref()
            {
                return self.cache_hint(helper, report, command);
            }
            #[cfg(target_os = "windows")]
            {
                if let Some(cageforge::WindowsBackendError::Setup(setup)) = cause.downcast_ref() {
                    return self.windows_hint(setup, report, command);
                }
                if let Some(setup) = cause.downcast_ref::<WindowsSetupError>() {
                    return self.windows_hint(setup, report, command);
                }
            }
            cause = cause.source()?;
        }
    }

    fn cache_hint(
        &self,
        error: &HelperError,
        report: &mut DiagnosticReport,
        command: Option<&str>,
    ) -> Option<String> {
        use HelperError as E;
        let explicit = matches!(self, Self::Explicit);
        let hint = match error {
            E::Missing(..) => {
                report.message = "Native helpers are missing.".into();
                missing_hint(explicit, command)
            }
            E::Unavailable(_) if !explicit && command.is_some() => {
                report.message = "This build has no embedded helpers.".into();
                missing_hint(false, command)
            }
            E::Unsafe(_) | E::Permissions(..) | E::Directory => {
                "Choose a private directory owned by your account. Check its permissions and avoid links.".into()
            }
            E::Version(_) | E::Target(_) | E::InvalidManifest | E::Metadata(_) => {
                "Select a verified helper set for this CLI version and platform in a separate directory.".into()
            }
            E::Checksum(_) | E::Untrusted => self.repair_hint(report, command, false),
            E::Conflict(_) => self.repair_hint(report, command, true),
            // Missing cache roots have a distinct Missing error. A component
            // may be absent even when the manifest and directory still exist.
            E::Io(source) if source.kind() == std::io::ErrorKind::NotFound => {
                self.repair_hint(report, command, true)
            }
            _ => return None,
        };
        Some(hint)
    }

    fn repair_hint(
        &self,
        report: &mut DiagnosticReport,
        command: Option<&str>,
        incomplete: bool,
    ) -> String {
        match self {
            Self::Explicit => {
                report.message = "The selected helper set could not be verified.".into();
                return "Check the selected directory and its trusted manifest. Use a verified matching set.".into();
            }
            Self::Prepare => {
                report.message = "Native helper preparation failed verification.".into();
                return format!(
                    "Check the helper source and verify the local files.\n  {CLI_NAME} helpers verify"
                );
            }
            _ => {}
        }
        report.message = if incomplete {
            "The native helper cache is incomplete or conflicting.".into()
        } else {
            "The cached helpers do not match this CLI build.".into()
        };
        let Some(command) = command else {
            return missing_hint(false, None);
        };
        #[cfg(target_os = "windows")]
        if matches!(self, Self::Uninstall | Self::Install) {
            let (operation, retry) = if matches!(self, Self::Uninstall) {
                ("uninstall", "removal")
            } else {
                ("install", "setup")
            };
            return format!(
                "Verify the CLI source before replacing the cached helpers. If the refresh succeeds, retry {retry}.\n  {command} --replace\n  {CLI_NAME} setup {operation}"
            );
        }
        format!("To restore a managed cache from a trusted release, run\n  {command} --replace")
    }

    #[cfg(target_os = "windows")]
    fn windows_hint(
        &self,
        error: &WindowsSetupError,
        report: &mut DiagnosticReport,
        command: Option<&str>,
    ) -> Option<String> {
        use WindowsSetupError as E;
        let review = if matches!(self, Self::CustomState) {
            "setup maintenance --state-dir PATH"
        } else {
            "setup maintenance"
        };
        match error {
            E::Missing { .. }
            | E::LegacyAcl
            | E::BackendMissing { .. }
            | E::VersionMismatch { .. }
            | E::NativeHelpers(_)
                if matches!(self, Self::CustomState) =>
            {
                report.hint = None;
                Some("Check --state-dir and use the application that installed this copy to update it.".into())
            }
            E::LegacyAcl => Some(legacy_setup_hint(false)),
            E::MaintenanceInvalid { detail } => Some(format!(
                "{detail}\nReview the current settings with {CLI_NAME} {review}."
            )),
            E::MaintenanceConflict => Some(format!(
                "Run {CLI_NAME} {review} before repeating your edit."
            )),
            E::StateDecode { .. }
            | E::Verification(WindowsSetupVerificationError::CapabilityStateInvalid { .. }) => {
                Some(format!(
                    "Keep the setup files and permissions journal. Stop all sandboxes. Restore the last verified backup for this Windows account before you retry {CLI_NAME} doctor."
                ))
            }
            E::NativeHelpers(HelperError::Checksum(_) | HelperError::Untrusted)
                if matches!(self, Self::Default) =>
            {
                report.message = "Windows sandbox setup requires an update.".into();
                Some(setup_hint())
            }
            E::NativeHelpers(helper) => {
                report.message = helper.to_string();
                self.cache_hint(helper, report, command)
            }
            E::Missing { .. } if matches!(self, Self::Explicit) => Some(format!(
                "Stop active sandboxes and run {CLI_NAME} setup install with the same helper options."
            )),
            E::Missing { .. } => Some(format!(
                "{}\nFor an explicit ACL launch, run\n  {CLI_NAME} setup install --windows-backend acl",
                setup_hint()
            )),
            E::VersionMismatch { .. }
            | E::OwnerMismatch { .. }
            | E::AccountIdentityMismatch
            | E::Verification(WindowsSetupVerificationError::DigestMismatch {
                component: "setup helper" | "command runner",
                ..
            }) if matches!(self, Self::Default) => Some(setup_hint()),
            E::UninstallFilesystemCleanup { .. } if matches!(self, Self::Recovery) => {
                Some(format!(
                    "Keep the recovery records. Stop all sandboxes and check the records as the same Windows user.\n  {CLI_NAME} setup prune --recovery --dry-run"
                ))
            }
            E::UninstallFilesystemCleanup { .. } => {
                let selection = if matches!(self, Self::Explicit) {
                    " with the same helper options"
                } else {
                    ""
                };
                Some(format!(
                    "Keep the CLI and its permissions journal. Close apps using managed files.\nRetry as the same Windows user in an elevated terminal{selection}.\n  {CLI_NAME} setup uninstall"
                ))
            }
            _ => None,
        }
    }
}

pub(crate) fn preparation_command() -> Option<String> {
    let manager = Cageforge::helpers();
    if manager.has_embedded() {
        Some(format!("{CLI_NAME} helpers embedded"))
    } else if cfg!(feature = "download-helpers") && manager.release_manifest().is_some() {
        Some(format!("{CLI_NAME} helpers download"))
    } else {
        None
    }
}

pub(crate) fn missing_hint(explicit: bool, command: Option<&str>) -> String {
    if explicit {
        "Select a directory containing a verified helper set for this CLI and platform.".into()
    } else if let Some(command) = command {
        format!("To prepare the helpers, run\n  {command}")
    } else {
        "Use a published CLI build or prepare the native resources in your checkout.".into()
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn setup_hint() -> String {
    format!("Stop active sandboxes and run\n  {CLI_NAME} setup install")
}

#[cfg(any(test, target_os = "windows"))]
pub(crate) fn legacy_setup_hint(offer_mxc: bool) -> String {
    if !offer_mxc {
        return format!(
            "Stop active sandboxes. To keep ACL and migrate the permissions journal, run\n  {CLI_NAME} setup install"
        );
    }
    format!(
        "Stop active sandboxes. Use the same Windows account. Choose one option.\n\
         1. Keep ACL and add MXC. Use this option for glob rules.\n  {CLI_NAME} setup install\n\
         2. Use only MXC. First remove the old installation and its two ACL accounts.\n  {CLI_NAME} setup uninstall\n\
         Only after uninstall succeeds, run\n  {CLI_NAME} setup install --windows-backend mxc"
    )
}

#[cfg(test)]
mod upgrade_tests {
    #[test]
    fn acl_upgrade_choices() {
        insta::assert_snapshot!("legacy_acl", super::legacy_setup_hint(false));
        insta::assert_snapshot!("legacy_acl_with_mxc", super::legacy_setup_hint(true));
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use cageforge::{NativeSandboxError, WindowsBackendError};

    #[test]
    fn launch_checks_the_installed_pair_before_suggesting_setup() {
        let error = CliError::NativeSandbox(NativeSandboxError::Initialization {
            source: Box::new(WindowsBackendError::Setup(
                WindowsSetupError::NativeHelpers(HelperError::Checksum("runner".into())),
            )),
        });
        let hint = Action::Default
            .hint(
                &error,
                &mut error.diagnostic_report(),
                Some("cageforge-cli helpers embedded"),
            )
            .unwrap();
        assert!(hint.ends_with("cageforge-cli setup install"));
        assert!(!hint.contains("--replace"));
    }

    #[test]
    fn uninstall_suggests_cache_repair_only_for_helper_trust_failures() {
        for cause in [
            HelperError::Untrusted,
            HelperError::Checksum("runner".into()),
        ] {
            let error = CliError::WindowsSetup(WindowsSetupError::NativeHelpers(cause));
            let mut report = error.diagnostic_report();
            let hint = Action::Uninstall
                .hint(&error, &mut report, Some("cageforge-cli helpers embedded"))
                .unwrap();
            assert!(!report.message.contains("setup install"));
            assert!(hint.ends_with(
                "cageforge-cli helpers embedded --replace\n  cageforge-cli setup uninstall"
            ));
        }
        let cleanup = CliError::WindowsSetup(WindowsSetupError::UninstallFilesystemCleanup {
            source: Box::new(std::io::Error::other("fixture")),
        });
        let hint = Action::Uninstall
            .hint(&cleanup, &mut cleanup.diagnostic_report(), None)
            .unwrap();
        assert!(hint.contains("permissions journal"));
        assert!(hint.contains("same Windows user"));
        assert!(!hint.contains("Restore moved originals"));
        assert!(hint.ends_with("cageforge-cli setup uninstall"));
        assert!(!hint.contains("--replace"));
        let recovery = Action::Recovery
            .hint(&cleanup, &mut cleanup.diagnostic_report(), None)
            .unwrap();
        assert!(recovery.ends_with("setup prune --recovery --dry-run"));
        assert!(!recovery.contains("uninstall"));
        assert!(!recovery.contains("--discard-recovery"));
        let active = CliError::WindowsSetup(WindowsSetupError::ActiveSandboxes);
        assert!(
            Action::Uninstall
                .hint(&active, &mut active.diagnostic_report(), None)
                .is_none()
        );
    }
}
