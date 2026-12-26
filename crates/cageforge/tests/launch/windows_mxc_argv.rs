// SPDX-License-Identifier: Apache-2.0

//! Compare what the MXC child receives with the caller's original argument vector.

use super::Project;
use cageforge::{Command, Sandbox, WindowsBackendMode};
use proptest::prelude::*;
use proptest::test_runner::{TestCaseResult, TestRunner};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

fn probe(project: &Project) -> (PathBuf, Sandbox) {
    let source = std::env::var_os("CAGEFORGE_WINDOWS_TEST_FIXTURE")
        .expect("set CAGEFORGE_WINDOWS_TEST_FIXTURE to the Windows test executable");
    let exe = project.root.join("argv probe.exe");
    std::fs::copy(source, &exe).unwrap();
    // Select the probe through the environment so even an empty argv tail is testable.
    let sandbox = Sandbox::builder()
        .current_dir(&project.root)
        .path(&project.root, cageforge::Access::Read)
        .windows_backend(WindowsBackendMode::Mxc)
        .windows_os_pipes()
        .env("CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE", "echo-argv")
        .build()
        .unwrap();
    (exe, sandbox)
}

fn argument() -> impl Strategy<Value = String> {
    let character = prop::sample::select(vec![
        'a', 'Z', '0', ' ', '\t', '"', '\\', '\'', '&', '%', 'я', '文', '🦀',
    ]);
    prop_oneof![
        1 => Just(String::new()),
        4 => prop::collection::vec(character, 1..=32)
            .prop_map(|chars| chars.into_iter().collect::<String>()),
        // Put runs of backslashes immediately before a literal or closing quote.
        2 => (0..=16usize, any::<bool>()).prop_map(|(count, literal)| {
            let suffix = if literal { "\"tail" } else { "" };
            format!("two words{}{suffix}", "\\".repeat(count))
        }),
    ]
}

fn check_round_trip(exe: &Path, command: impl Fn() -> Command) {
    let check = |args: Vec<String>| -> TestCaseResult {
        let expected: Vec<OsString> = std::iter::once(exe.as_os_str().to_owned())
            .chain(args.iter().map(OsString::from))
            .collect();
        let output = command().args(args).output()?;
        prop_assert!(output.status.success(), "{:?}", output);
        prop_assert!(!output.stdout_truncated);
        let actual: Vec<OsString> = serde_json::from_slice(&output.stdout)?;
        prop_assert_eq!(actual, expected);
        Ok(())
    };

    check(Vec::new()).unwrap();
    check(
        [
            "",
            "",
            " ",
            "\t",
            "a\"b",
            "a\\\"b",
            "C:\\two words\\",
            "я文🦀",
            "",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    )
    .unwrap();

    // Each case and each shrink launches a real ProcessContainer.
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    runner
        .run(&prop::collection::vec(argument(), 1..=12), check)
        .unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC and the Windows test fixture"]
fn session_preserves_child_argv() {
    let project = Project::new();
    let (exe, sandbox) = probe(&project);
    let session = sandbox.start().unwrap();
    check_round_trip(&exe, || session.command(&exe));
    session.shutdown().unwrap();
}

#[test]
#[ignore = "requires Windows 11 with MXC and the Windows test fixture"]
fn one_shot_preserves_child_argv() {
    let project = Project::new();
    let (exe, sandbox) = probe(&project);
    check_round_trip(&exe, || sandbox.one_shot().command(&exe));
}
