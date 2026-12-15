// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "windows")]

use std::fs;
use std::path::{Path, PathBuf};

use cageforge_config::Config;
use cageforge_permissions::PlatformId;

fn toml_examples() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cageforge-config/examples");
    let mut pending = vec![root];
    let mut examples = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()))
        {
            let entry = entry.expect("configuration example directory entry");
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "toml")
            {
                examples.push(path);
            }
        }
    }
    examples.sort();
    examples
}

fn resolves_on_windows(path: &Path) -> bool {
    if path.components().any(|part| part.as_os_str() == "runnable") {
        return path
            .parent()
            .is_some_and(|parent| parent.ends_with("runnable/windows"));
    }
    path.file_name()
        .is_none_or(|name| name != "platform-targets-unix.toml")
}

#[test]
fn every_configuration_example_is_checked_by_the_windows_crate() {
    let examples = toml_examples();
    assert!(!examples.is_empty(), "configuration examples must exist");

    for path in examples {
        let config = Config::from_file(&path)
            .unwrap_or_else(|error| panic!("{} should parse: {error}", path.display()));
        if !resolves_on_windows(&path) {
            continue;
        }
        config
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap_or_else(|error| {
                panic!("{} should resolve on Windows: {error}", path.display())
            });
        for profile in config.profile_names() {
            config
                .resolve_for_platform(profile, PlatformId::Windows)
                .unwrap_or_else(|error| {
                    panic!(
                        "{} profile {profile:?} should resolve on Windows: {error}",
                        path.display()
                    )
                });
        }
    }
}

#[test]
fn local_ipc_example_selects_windows_os_policy() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../cageforge-config/examples/local-ipc-platforms.toml");
    let resolved = Config::from_file(&path)
        .expect("local IPC example")
        .resolve_default_for_platform(PlatformId::Windows)
        .expect("Windows local IPC profile");
    let network = resolved.policy().network();
    assert_eq!(
        network.windows_named_pipe_mode(),
        cageforge_policy::WindowsNamedPipeMode::OsPolicy
    );
    assert!(network.local_ipc().is_empty());
}
