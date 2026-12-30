// SPDX-License-Identifier: Apache-2.0

//! Choose recovery steps from the typed failure and the selected source.
//! These actions are display text only. Never execute them during diagnosis.

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub(crate) use windows::{legacy_setup_hint, owner_hint, setup_hint};

use std::error::Error;

#[cfg(target_os = "windows")]
use cageforge::WindowsSetupError;
use cageforge::{Cageforge, DiagnosticReport, HelperError};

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
    #[cfg(target_os = "windows")]
    SelectedBackend {
        backend: &'static str,
        explicit_helpers: bool,
    },
}

impl Action {
    pub(crate) fn for_command(command: &Command) -> Self {
        #[cfg(target_os = "windows")]
        if let Some(action) = Self::for_windows_launch(command) {
            return action;
        }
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
            Command::Setup(setup) => Self::for_setup(setup),
            _ => Self::Default,
        }
    }

    /// Store the recommendation in the report for both renderers. The human
    /// renderer puts multiline command examples after the trace.
    pub(crate) fn advise(
        &self,
        error: &CliError,
        report: &mut DiagnosticReport,
        command: Option<&str>,
    ) -> bool {
        if matches!(
            error,
            CliError::Preflight(cageforge::PreflightError::UnsupportedMode(_))
        ) {
            report.hint = Some(
                "Use explain to inspect the policy. On-demand approval needs a host application."
                    .into(),
            );
        }
        if let Some(action) = self.hint(error, report, command) {
            report.hint = Some(action);
            true
        } else {
            false
        }
    }

    pub(crate) fn hint(
        &self,
        error: &CliError,
        report: &mut DiagnosticReport,
        command: Option<&str>,
    ) -> Option<String> {
        #[cfg(target_os = "windows")]
        if let Self::SelectedBackend {
            backend,
            explicit_helpers,
        } = self
        {
            if report.code == "windows_setup_missing" {
                return Some(windows::selected_setup_hint(backend, *explicit_helpers));
            }
            // Other failures still depend on the helper source.
            let source = if *explicit_helpers {
                Self::Explicit
            } else {
                Self::Default
            };
            return source.hint(error, report, command);
        }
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
        #[cfg(target_os = "windows")]
        if matches!(self, Self::CustomState) {
            return Some(
                "Check --state-dir and the helper set selected by the setup owner.".into(),
            );
        }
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

#[cfg(all(test, target_os = "windows"))]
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
