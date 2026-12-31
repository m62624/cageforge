// SPDX-License-Identifier: Apache-2.0

//! Inspect and maintain the Windows installation using the public setup API.

use super::uninstall;
use crate::cli::SetupCommand;
use crate::error::CliError;
use crate::presentation::{MessageStyle, Presentation};

fn setup_plan(
    target: cageforge::WindowsSetupTarget,
    automatic: bool,
    names: Option<[String; 2]>,
) -> String {
    use cageforge::WindowsSetupTarget;
    let selection = match target {
        WindowsSetupTarget::Mxc => "MXC",
        WindowsSetupTarget::Acl => "ACL",
        WindowsSetupTarget::Both => "MXC and ACL",
    };
    let mut plan = format!("Cageforge Windows setup: {selection}");
    if let Some([offline, online]) = names {
        if automatic {
            plan.push_str("\nMXC is unavailable on this host. Cageforge selected ACL.");
        }
        plan.push_str(&format!(
            "\nCageforge creates or reuses two local Windows accounts for its ACL backend.\n  {offline} (Offline and Proxy)\n  {online} (Direct)\nTo remove the installation and both accounts, run\n  {} setup uninstall",
            crate::CLI_NAME
        ));
    } else {
        plan.push_str("\nMXC Proxy uses the current Windows account.");
    }
    plan
}

pub(super) fn execute(
    operation: SetupCommand,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    use std::io::Write as _;
    let mut stdout = presentation.terminal_stdout().lock();
    let state_dir = match &operation {
        SetupCommand::Status { state_dir, .. }
        | SetupCommand::Stats { state_dir, .. }
        | SetupCommand::Maintenance { state_dir, .. } => state_dir.as_deref(),
        SetupCommand::Prune { recovery: true, .. }
        | SetupCommand::Prune {
            discard_recovery: true,
            ..
        } if operation.helpers().explicit() => {
            return Err(CliError::InvalidOptions);
        }
        _ => None,
    };
    let helpers = operation.helpers().selected()?;
    let config = crate::maintenance::setup_config(state_dir, helpers.as_ref())?;
    let setup = cageforge::WindowsSetup::new(config);
    match operation {
        SetupCommand::Install {
            windows_backend, ..
        } => {
            use cageforge::{
                WindowsSetupError, WindowsSetupStaleReason, WindowsSetupStatus, WindowsSetupTarget,
                WindowsSetupVerificationError,
            };
            let target = match windows_backend.as_deref() {
                Some("mxc") => WindowsSetupTarget::Mxc,
                Some("acl") => WindowsSetupTarget::Acl,
                Some("both") => WindowsSetupTarget::Both,
                Some(_) => return Err(CliError::InvalidOptions),
                None => cageforge::WindowsSetup::automatic_target()?,
            };
            let legacy = match setup.status() {
                Ok(WindowsSetupStatus::Stale {
                    reason: WindowsSetupStaleReason::LegacyAcl,
                    ..
                }) => true,
                Err(
                    e @ (WindowsSetupError::StateDecode { .. }
                    | WindowsSetupError::Verification(
                        WindowsSetupVerificationError::CapabilityStateInvalid { .. },
                    )),
                ) => return Err(e.into()),
                // An outdated helper pair can be repaired by installation.
                _ => false,
            };
            let planned = if legacy && target.includes_mxc() {
                WindowsSetupTarget::Both
            } else {
                target
            };
            let names = planned
                .includes_acl()
                .then(cageforge::WindowsSetup::acl_account_names)
                .transpose()?;
            writeln!(
                stdout,
                "{}",
                setup_plan(
                    planned,
                    planned == WindowsSetupTarget::Acl
                        && windows_backend.is_none()
                        && !presentation.acl_warnings_disabled(),
                    names
                )
            )?;
            if legacy && presentation.is_human() {
                writeln!(
                    stdout,
                    "Upgrading the existing ACL installation. This keeps its accounts and migrates the permissions journal."
                )?;
            }
            stdout.flush()?;
            if planned.includes_acl() {
                presentation.launch_warning(&cageforge::WindowsBackend::LEGACY_ACL_WARNING);
            }
            let details = setup.install_for(target)?;
            writeln!(
                stdout,
                "{} (state directory: {:?})",
                MessageStyle::Success.paint("Windows Cageforge setup is ready"),
                details.state_directory()
            )?;
        }
        SetupCommand::Stats { .. } => crate::maintenance::stats(&mut stdout, &setup)?,
        SetupCommand::Maintenance { edits, .. } => {
            crate::maintenance::configure(&mut stdout, &setup, edits)?
        }
        SetupCommand::Prune {
            project,
            all,
            recovery,
            discard_recovery,
            dry_run,
            ..
        } => match (project.as_deref(), all, recovery, discard_recovery) {
            (None, false, true, false) | (None, false, false, true) => {
                let report = setup.prune_recovery(discard_recovery, dry_run)?;
                let text = uninstall::recovery_report(
                    report.restored,
                    report.unresolved,
                    discard_recovery,
                    dry_run,
                    presentation.is_human(),
                );
                writeln!(stdout, "{text}")?;
            }
            (Some(_), false, false, false) | (None, true, false, false) => {
                let report = setup.prune(project.as_deref(), dry_run)?;
                let outcome = if dry_run { "Planned" } else { "Completed" };
                writeln!(
                    stdout,
                    "{outcome}  restored {}  shared {}",
                    report.restored, report.shared
                )?;
            }
            // Callers can construct a command without going through clap.
            _ => return Err(CliError::InvalidOptions),
        },
        SetupCommand::Status { state_dir, .. } => match setup.status()? {
            cageforge::WindowsSetupStatus::Missing { marker_path } => {
                writeln!(
                    stdout,
                    "{} ({marker_path:?})",
                    MessageStyle::Warning.paint("Windows Cageforge setup is missing")
                )?;
                if presentation.is_human() && state_dir.is_none() && helpers.is_none() {
                    writeln!(stdout, "{}", crate::helper_advice::setup_hint())?;
                }
            }
            cageforge::WindowsSetupStatus::Stale {
                marker_path,
                reason,
            } => {
                writeln!(
                    stdout,
                    "{} ({marker_path:?}, reason: {reason:?})",
                    MessageStyle::Warning.paint("Windows Cageforge setup is stale")
                )?;
                if presentation.is_human() && state_dir.is_none() && helpers.is_none() {
                    let hint = if reason == cageforge::WindowsSetupStaleReason::LegacyAcl {
                        crate::helper_advice::legacy_setup_hint(matches!(
                            cageforge::WindowsSetup::automatic_target(),
                            Ok(cageforge::WindowsSetupTarget::Mxc)
                        ))
                    } else if matches!(reason, cageforge::WindowsSetupStaleReason::Owner { .. }) {
                        crate::helper_advice::owner_hint().to_owned()
                    } else {
                        crate::helper_advice::setup_hint()
                    };
                    writeln!(stdout, "{hint}")?;
                }
            }
            cageforge::WindowsSetupStatus::Ready(details) => {
                writeln!(
                    stdout,
                    "{} (version {}, state directory: {:?})",
                    MessageStyle::Success.paint("Windows Cageforge setup is ready"),
                    details.version(),
                    details.state_directory()
                )?;
                crate::maintenance::installed(&mut stdout, &setup, details.backends())?;
            }
        },
        SetupCommand::Uninstall { .. } => {
            use std::io::IsTerminal as _;
            let stderr = std::io::stderr();
            let mut progress = uninstall::Progress::new(
                presentation.is_human(),
                std::io::stdout().is_terminal(),
                stderr.is_terminal(),
                stderr,
            );
            let result = setup.uninstall_with_progress(|event| {
                if let Some(progress) = &mut progress {
                    progress.update(event.completed, event.total, std::time::Instant::now());
                }
            });
            if let Some(progress) = progress {
                progress.finish();
            }
            let report = result?;
            let hint = presentation.is_human().then(|| {
                #[cfg(feature = "config")]
                {
                    crate::installation::after_setup_removal(report.unresolved != 0)
                }
                #[cfg(not(feature = "config"))]
                {
                    String::from("The CLI and helper cache are separate from Windows setup.")
                }
            });
            uninstall::report(
                &mut stdout,
                report.restored,
                report.unresolved,
                presentation.is_human(),
                hint.as_deref(),
            )?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_notices_identify_the_accounts_before_elevation() {
        use cageforge::WindowsSetupTarget::{Acl, Both, Mxc};
        let names = || Some(["CgfOff_0123456789ab".into(), "CgfOn_0123456789ab".into()]);
        insta::assert_snapshot!("install_acl_auto", setup_plan(Acl, true, names()));
        insta::assert_snapshot!("install_acl", setup_plan(Acl, false, names()));
        insta::assert_snapshot!("install_both", setup_plan(Both, false, names()));
        insta::assert_snapshot!("install_mxc", setup_plan(Mxc, true, None));
    }
}
