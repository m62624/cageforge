// SPDX-License-Identifier: Apache-2.0

//! Test admission through retained managed references. Construct a preflight
//! runtime here so these tests never need an installed native backend.

use super::{CommandOptions, OUTPUT, Owner, Rules, Runtime, SPAWN, STATUS};
use cageforge::{
    CommandRequest, Config, EnvironmentBase, PermissionScope, RunError, Sandbox, StdioMode,
    StdioSpec, TimeoutPolicy,
};
use std::{sync::Barrier, thread};

fn runtime() -> Runtime {
    let profile = Config::from_toml(
        r#"
[profiles.review]
approval.mode = "preflight"
[profiles.review.command]
program = "reader"
args = ["first", ""]
stdio.stdin = "null"
environment.set.PROFILE = "value"
"#,
    )
    .unwrap()
    .resolve("review")
    .unwrap();
    let cwd = std::env::current_dir().unwrap();
    Runtime {
        owner: Owner::Sandbox(Sandbox::from_profile(&profile, &cwd, None).unwrap()),
        closed_input: profile.configured_stdin() == Some(StdioMode::Null),
        source: profile.source_context().clone(),
    }
}

#[test]
fn explicit_command_and_template_have_distinct_defaults() {
    let runtime = runtime();
    let template = SPAWN.plan(&runtime, CommandOptions::default()).unwrap();
    assert_eq!(template.command().command().args(), ["first", ""]);
    let options = CommandOptions {
        argv: vec!["reader".into(), "".into()],
        cwd: Some(".".into()),
        env: vec![("KEY".into(), Some("value".into())), ("KEY".into(), None)],
        timeout: Some(TimeoutPolicy::Disabled),
        ..Default::default()
    };
    let from_argv = runtime.plan(options.clone()).unwrap();
    let independent = CommandOptions {
        base: Some(EnvironmentBase::None),
        ..options
    };
    let request = CommandOptions {
        command: Some(
            CommandRequest::from_argv(["reader", ""])
                .unwrap()
                .with_environment(cageforge::EnvironmentSpec::empty()),
        ),
        base: None,
        ..independent.clone()
    };
    let planned = runtime.plan(request).unwrap();
    assert_eq!(
        planned.command(),
        runtime.plan(independent).unwrap().command()
    );
    assert_eq!(
        planned.command().environment().base(),
        EnvironmentBase::None
    );
    assert_eq!(planned.command().command().args(), [""]);
    assert_eq!(planned.command().timeout_policy(), TimeoutPolicy::Disabled);
    assert!(planned.command().working_directory().unwrap().is_absolute());
    assert_ne!(
        from_argv.command().environment(),
        planned.command().environment()
    );
    assert_eq!(
        STATUS
            .plan(&runtime, CommandOptions::default())
            .unwrap()
            .command()
            .stdio(),
        StdioSpec::inherited().with_stdin(StdioMode::Null)
    );
    assert_eq!(
        OUTPUT
            .plan(&runtime, CommandOptions::default())
            .unwrap()
            .command()
            .stdio(),
        StdioSpec::captured()
    );
    assert!(matches!(
        STATUS.plan(
            &runtime,
            CommandOptions {
                stdout: Some(StdioMode::Pipe),
                ..Default::default()
            }
        ),
        Err(RunError::IncompatibleStreams)
    ));
    assert!(matches!(
        OUTPUT.plan(
            &runtime,
            CommandOptions {
                stderr: Some(StdioMode::Null),
                ..Default::default()
            }
        ),
        Err(RunError::IncompatibleStreams)
    ));
}

#[test]
fn a_foreign_decision_is_consumed_without_spending_the_target_command() {
    let runtime = runtime();
    let build = || {
        runtime
            .request(Some(CommandOptions::default()), Rules::default())
            .unwrap()
    };
    let first = build();
    let second = build();
    let grant = first.approve(PermissionScope::Launch).unwrap();
    assert!(matches!(
        second.discard_launch(&grant),
        Err(RunError::ForeignGrant)
    ));
    assert!(matches!(
        first.discard_launch(&grant),
        Err(RunError::GrantUsed)
    ));
    let retry = second.approve(PermissionScope::Launch).unwrap();
    let failed = second.approve(PermissionScope::Launch).unwrap();
    second.discard_launch(&failed).unwrap();
    assert!(matches!(
        second.discard_launch(&retry),
        Err(RunError::GrantUsed)
    ));
    assert!(matches!(second.check(), Err(RunError::GrantUsed)));
}

#[test]
fn competing_references_admit_only_one_launch_even_with_separate_grants() {
    let request = runtime()
        .request(Some(CommandOptions::default()), Rules::default())
        .unwrap();
    let narrowed = request.narrow(request.permissions().clone()).unwrap();
    let attempts =
        [&request, &narrowed].map(|alias| (alias, alias.approve(PermissionScope::Launch).unwrap()));
    let ready = Barrier::new(2);
    thread::scope(|scope| {
        let actions = attempts.map(|(alias, grant)| {
            let ready = &ready;
            scope.spawn(move || {
                ready.wait();
                alias.discard_launch(&grant)
            })
        });
        let results = actions.map(|action| action.join().unwrap());
        assert!(matches!(
            results,
            [Ok(()), Err(RunError::GrantUsed)] | [Err(RunError::GrantUsed), Ok(())]
        ));
    });
}
