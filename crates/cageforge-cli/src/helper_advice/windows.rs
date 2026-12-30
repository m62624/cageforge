// SPDX-License-Identifier: Apache-2.0

//! Recovery actions for Windows setup and the selected state directory.

use super::{Action, CLI_NAME, DiagnosticReport, HelperError, WindowsSetupError};
use cageforge::WindowsSetupVerificationError;

impl Action {
    pub(super) fn for_windows_launch(command: &crate::Command) -> Option<Self> {
        use crate::Command;
        let (mode, helpers) = match command {
            Command::Doctor(args) if args.state_dir.is_some() => return Some(Self::CustomState),
            Command::Doctor(args) => (&args.windows_backend, &args.helpers),
            Command::Run(args) | Command::Check(args) => (&args.windows_backend, &args.helpers),
            _ => return None,
        };
        let backend = match mode.as_deref() {
            Some("acl") => "acl",
            Some("mxc") => "mxc",
            _ => return None,
        };
        Some(Self::SelectedBackend {
            backend,
            explicit_helpers: helpers.explicit(),
        })
    }

    pub(super) fn for_setup(setup: &crate::SetupCommand) -> Self {
        use crate::SetupCommand as Setup;

        match setup {
            Setup::Status {
                state_dir: Some(_), ..
            }
            | Setup::Stats {
                state_dir: Some(_), ..
            }
            | Setup::Maintenance {
                state_dir: Some(_), ..
            } => Self::CustomState,
            _ if setup.helpers().explicit() => Self::Explicit,
            Setup::Install { .. } => Self::Install,
            Setup::Uninstall { .. } => Self::Uninstall,
            Setup::Prune { recovery: true, .. }
            | Setup::Prune {
                discard_recovery: true,
                ..
            } => Self::Recovery,
            Setup::Status { .. }
            | Setup::Stats { .. }
            | Setup::Maintenance { .. }
            | Setup::Prune { .. } => Self::Default,
        }
    }

    pub(super) fn windows_hint(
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
            E::Verification(WindowsSetupVerificationError::VolumeSync(_)) => Some(match self {
                Self::CustomState => {
                    "Check the volume rule with the application that manages this --state-dir."
                        .into()
                }
                Self::Explicit => format!(
                    "As the setup owner, stop active sandboxes and run {CLI_NAME} setup install --windows-backend acl with the same helper options."
                ),
                Self::Default => format!(
                    "As the setup owner, stop active sandboxes and run {CLI_NAME} setup install --windows-backend acl."
                ),
                _ => return None,
            }),
            E::ProjectCleanup { .. }
                if report
                    .causes
                    .first()
                    .is_some_and(|cause| cause.code == "windows_project_unknown") =>
            {
                let options = match self {
                    Self::CustomState => " --state-dir PATH",
                    Self::Explicit => " with the same helper options",
                    _ => "",
                };
                Some(format!(
                    "To list registered projects, run {CLI_NAME} setup stats{options}."
                ))
            }
            E::LegacyAcl => Some(legacy_setup_hint(false)),
            E::BackendMissing { .. } if matches!(self, Self::Explicit) => {
                report.hint.as_ref().map(|hint| format!("{hint} with the same helper options."))
            }
            E::OwnerMismatch { .. } => Some(owner_hint().into()),
            E::Verification(WindowsSetupVerificationError::CapabilityStateInvalid { .. })
            | E::ProjectCleanup { .. } if report.causes.first().is_some_and(|cause| cause.code == "windows_project_journal_locked") => {
                Some("Keep the permissions journal. Wait for active sessions and setup operations to finish before retrying.".into())
            }
            E::Verification(WindowsSetupVerificationError::CapabilityStateInvalid { .. })
            | E::ProjectCleanup { .. } if report.causes.first().is_some_and(|cause| cause.code == "windows_project_journal_io") => {
                Some("Keep the permissions journal. Check that the setup owner can access the state directory.".into())
            }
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

pub(super) fn selected_setup_hint(backend: &str, explicit_helpers: bool) -> String {
    let options = if explicit_helpers {
        " with the same helper options"
    } else {
        ""
    };
    format!(
        "Stop active sandboxes and run{options}\n  {CLI_NAME} setup install --windows-backend {backend}"
    )
}

pub(crate) fn owner_hint() -> &'static str {
    "Use the Windows account that owns this installation. Keep the setup files and permissions journal."
}

pub(crate) fn setup_hint() -> String {
    format!("Stop active sandboxes and run\n  {CLI_NAME} setup install")
}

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
mod tests {
    use super::*;
    use crate::{Cli, CliError};
    use clap::Parser;

    #[test]
    fn missing_setup_keeps_the_requested_engine_and_helper_source() {
        let error = CliError::WindowsSetup(WindowsSetupError::Missing {
            path: "missing".into(),
        });
        for command in ["doctor", "check", "run"] {
            for backend in ["acl", "mxc"] {
                for explicit in [false, true] {
                    let mut args = vec![CLI_NAME, command, "--windows-backend", backend];
                    if explicit {
                        args.extend(["--helpers-dir", r"C:\helpers"]);
                    }
                    if command != "doctor" {
                        args.extend(["--", "cmd.exe"]);
                    }
                    let action = Action::for_command(&Cli::try_parse_from(args).unwrap().command);
                    let mut report = error.diagnostic_report();
                    assert!(action.advise(&error, &mut report, None));
                    let hint = report.hint.unwrap();
                    assert_eq!(hint.matches("setup install").count(), 1);
                    assert!(hint.contains(&format!("setup install --windows-backend {backend}")));
                    assert_eq!(hint.contains("same helper options"), explicit);
                }
            }
        }
        let cli = Cli::try_parse_from([
            CLI_NAME,
            "doctor",
            "--windows-backend",
            "acl",
            "--helpers-dir",
            r"C:\helpers",
            "--state-dir",
            r"C:\state",
        ])
        .unwrap();
        let mut report = error.diagnostic_report();
        assert!(Action::for_command(&cli.command).advise(&error, &mut report, None));
        let hint = report.hint.unwrap();
        assert!(hint.contains("--state-dir"));
        assert!(!hint.contains("setup install"));
    }

    #[test]
    fn setup_advice_keeps_the_selected_installation_and_helper_source() {
        let error = CliError::WindowsSetup(WindowsSetupError::NativeHelpers(
            HelperError::Checksum("runner".into()),
        ));
        for command in ["status", "stats", "maintenance"] {
            for custom_state in [false, true] {
                let mut args = vec![CLI_NAME, "setup", command, "--helpers-dir", r"C:\helpers"];
                if custom_state {
                    args.extend(["--state-dir", r"C:\state"]);
                }
                let action = Action::for_command(&Cli::try_parse_from(args).unwrap().command);
                let mut report = error.diagnostic_report();
                assert!(action.advise(&error, &mut report, Some("cageforge-cli helpers embedded")));
                let hint = report.hint.as_deref().unwrap();
                assert_eq!(hint.contains("--state-dir"), custom_state, "{hint}");
                assert!(!hint.contains("--replace"));
                assert!(!hint.contains("setup install"));
            }
        }
    }

    #[test]
    fn volume_rule_requires_the_correct_setup_owner() {
        let cause = WindowsSetupVerificationError::VolumeSync(std::io::Error::from_raw_os_error(5));
        assert!(!cause.to_string().contains("setup install"));
        let error = CliError::WindowsSetup(WindowsSetupError::Verification(cause));
        for (action, expected) in [
            (Action::Default, "setup install"),
            (Action::Explicit, "same helper options"),
            (Action::CustomState, "--state-dir"),
        ] {
            let mut report = error.diagnostic_report();
            assert_eq!(report.code, "windows_setup_verification");
            assert_eq!(report.causes[0].code, "windows_volume_sync_unavailable");
            assert!(action.advise(&error, &mut report, None));
            let hint = report.hint.as_deref().unwrap();
            assert!(hint.contains(expected));
            assert_eq!(
                hint.contains("setup install"),
                !matches!(action, Action::CustomState)
            );
        }
    }

    #[test]
    fn only_the_typed_lookup_miss_suggests_listing_projects() {
        use cageforge::{DiagnosticCategory, DiagnosticStage};
        let error = CliError::WindowsSetup(WindowsSetupError::ProjectCleanup {
            source: Box::new(std::io::Error::other("unknown Windows project ID")),
        });
        for code in [
            "windows_project_unknown",
            "windows_project_unassigned",
            "windows_project_journal_locked",
            "windows_project_journal_io",
            "windows_project_journal_invalid",
            "windows_project_restore_failed",
        ] {
            let cause = DiagnosticReport::new(
                DiagnosticCategory::Cleanup,
                code,
                DiagnosticStage::Cleanup,
                "Fixture",
            );
            let mut report = error.diagnostic_report().with_cause(&cause);
            Action::Default.advise(&error, &mut report, None);
            assert_eq!(
                report.render_human().contains("setup stats"),
                code == "windows_project_unknown"
            );
            assert_eq!(
                report.to_json().unwrap().contains("setup stats"),
                code == "windows_project_unknown"
            );
            assert!(
                report
                    .render_human()
                    .contains("Keep the permissions journal")
            );
        }
    }
}
