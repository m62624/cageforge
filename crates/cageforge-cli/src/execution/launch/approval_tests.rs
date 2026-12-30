// SPDX-License-Identifier: Apache-2.0

//! Stop at the authorization boundary. No command in this matrix is launched.

use super::{authorize_command, build_request};
use crate::{Cli, CliError, Command};
use cageforge::{ApprovalConfig, LaunchRequest, PermissionScope, PlatformId, Sandbox};
use clap::Parser;
use std::path::Path;

fn prepare(
    base: &Path,
    options: &[&str],
    command: &[&str],
) -> Result<(ApprovalConfig, Option<LaunchRequest>), CliError> {
    let parsed = Cli::try_parse_from(
        ["cageforge-cli", "run"]
            .into_iter()
            .chain(options.iter().copied())
            .chain(["--"])
            .chain(command.iter().copied()),
    )
    .unwrap();
    let Command::Run(args) = parsed.command else {
        unreachable!()
    };
    let profile = args
        .policy
        .resolve(base, PlatformId::current().unwrap(), None)?;
    let sandbox = Sandbox::from_profile(&profile, base, None)?;
    let launch = sandbox
        .one_shot()
        .command(&args.command[0])
        .args(&args.command[1..])
        .plan()?
        .terminal();
    Ok((launch.approval(), build_request(&launch, &args)?))
}

#[test]
fn each_approval_mode_decides_once_for_the_final_command() {
    let root = tempfile::tempdir().unwrap();
    let reports = root.path().join("reports");
    std::fs::create_dir(&reports).unwrap();
    let commands: [&[&str]; 3] = [&["ls"], &["cat", "README.md"], &["git", "status"]];
    for (mode, preflight, on_demand) in [
        ("disabled", false, false),
        ("preflight", true, false),
        ("on-demand", false, true),
        ("preflight-and-on-demand", true, true),
    ] {
        let same = reports.to_str().unwrap();
        let duplicate = prepare(
            root.path(),
            &[
                "--approval-mode",
                mode,
                "--read",
                same,
                "--request-read",
                same,
            ],
            commands[0],
        );
        let error = duplicate
            .err()
            .expect("an existing grant is not a new change");
        assert_eq!(error.diagnostic_report().code, "approval_access_conflict");
        for command in commands {
            for extra in [false, true] {
                let mut options = vec!["--approval-mode", mode, "--approval-persistence", "launch"];
                if extra {
                    options.extend(["--request-read", reports.to_str().unwrap()]);
                }
                let prepared = prepare(root.path(), &options, command);
                if extra && !on_demand {
                    let error = prepared.err().expect("extra access requires on-demand");
                    assert_eq!(
                        error.diagnostic_report().code,
                        "preflight_escalation_disabled"
                    );
                    continue;
                }
                let (settings, request) = prepared.unwrap();
                assert_eq!(request.is_some(), preflight || extra);
                let Some(request) = request else { continue };
                assert_eq!(request.command().command().program(), command[0]);
                assert_eq!(request.changes().len(), usize::from(extra));
                let mut prompted = false;
                authorize_command(request, settings, false, None, |review, scope, _| {
                    prompted = true;
                    assert_eq!(scope, PermissionScope::Launch);
                    assert_eq!(review.changes().len(), usize::from(extra));
                    Ok(true)
                })
                .unwrap();
                assert!(prompted);
                let (_, second) = prepare(root.path(), &options, command).unwrap();
                let mut prompted = false;
                authorize_command(second.unwrap(), settings, true, None, |_, _, _| {
                    prompted = true;
                    Ok(true)
                })
                .unwrap();
                assert_eq!(prompted, extra, "--approve covers only the base preflight");
            }
        }
    }
}

#[test]
fn a_failed_review_never_creates_or_replaces_a_remembered_grant() {
    let base = tempfile::tempdir().unwrap();
    let store = base.path().join("decisions.json");
    let executable = base.path().join("program");
    std::fs::write(&executable, b"fixture").unwrap();
    let build = |arg: &str| {
        let (settings, request) = prepare(
            base.path(),
            &[
                "--approval-mode",
                "preflight",
                "--approval-persistence",
                "persistent",
            ],
            &[executable.to_str().unwrap(), arg],
        )
        .unwrap();
        (settings, request.unwrap())
    };
    let mut failures = String::new();
    for answer in [
        Ok(false),
        Err(CliError::PermissionApprovalUnavailable),
        Err(CliError::Preflight(
            cageforge::PreflightError::ApprovalTimeout,
        )),
    ] {
        let (settings, request) = build("secret");
        let error = authorize_command(request, settings, false, Some(&store), |_, _, _| answer)
            .err()
            .expect("no launch without approval");
        assert!(!store.exists());
        let report = error.diagnostic_report();
        failures.push_str(&format!(
            "{}\n{}\n",
            report.render_human(),
            report.to_json().unwrap()
        ));
    }
    assert!(!failures.contains("secret") && !failures.contains('\u{1b}'));
    insta::assert_snapshot!("approval_refusals", failures);
    let (settings, request) = build("secret");
    authorize_command(request, settings, false, Some(&store), |_, scope, _| {
        assert_eq!(scope, PermissionScope::Persistent);
        Ok(true)
    })
    .unwrap();
    let original = std::fs::read(&store).unwrap();
    assert!(!String::from_utf8_lossy(&original).contains("secret"));
    let (_, exact) = build("secret");
    authorize_command(exact, settings, false, Some(&store), |_, _, _| {
        panic!("exact grant")
    })
    .unwrap();
    let (_, changed) = build("other");
    let refusal = authorize_command(changed, settings, false, Some(&store), |_, _, _| Ok(false));
    assert!(matches!(refusal, Err(CliError::PermissionDenied)));
    assert_eq!(std::fs::read(&store).unwrap(), original);
}
