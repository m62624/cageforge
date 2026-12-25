// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use cageforge_command::{CoreEnvironment, EnvironmentInput};
use cageforge_config::Config;
use cageforge_permissions::PlatformId;
use cageforge_policy::FilesystemTarget;

fn toml_examples(directory: &Path) -> Vec<PathBuf> {
    let mut examples = Vec::new();
    let mut directories = vec![directory.to_path_buf()];

    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()))
        {
            let entry = entry.expect("example directory entry");
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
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

fn is_host_compatible(path: &Path) -> bool {
    if is_runnable_example(path) {
        return path.parent().and_then(Path::file_name) == Some(std::env::consts::OS.as_ref());
    }
    match path.file_name().and_then(|name| name.to_str()) {
        Some("platform-targets-windows.toml") => cfg!(windows),
        Some("platform-targets-unix.toml") => cfg!(unix),
        _ => true,
    }
}

fn is_runnable_example(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == "runnable")
}

#[test]
fn every_checked_in_toml_example_parses_and_host_examples_resolve() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let examples = toml_examples(&directory);
    assert!(
        !examples.is_empty(),
        "the examples directory must contain TOML"
    );

    for path in examples {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        let config = Config::from_toml(&source)
            .unwrap_or_else(|error| panic!("{} should parse: {error}", path.display()));
        if !is_host_compatible(&path) {
            continue;
        }
        let default_profile = config
            .default_profile_name()
            .unwrap_or_else(|| panic!("{} must declare default_profile", path.display()));
        config.resolve_default().unwrap_or_else(|error| {
            panic!(
                "{} default profile {default_profile:?} should resolve: {error}",
                path.display()
            )
        });

        for profile in config.profile_names() {
            config.resolve(profile).unwrap_or_else(|error| {
                panic!(
                    "{} profile {profile:?} should resolve: {error}",
                    path.display()
                )
            });
        }
    }
}

#[test]
fn runnable_examples_allow_the_platform_minimal_runtime() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut checked_smoke = false;
    for path in toml_examples(&directory)
        .into_iter()
        .filter(|path| is_runnable_example(path) && is_host_compatible(path))
    {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        checked_smoke |= path.file_name().is_some_and(|name| name == "smoke.toml");
        let resolved = Config::from_toml(&source)
            .unwrap_or_else(|error| panic!("{} should parse: {error}", path.display()))
            .resolve_default_for_platform(
                PlatformId::current().expect("the test target must have a Cageforge platform"),
            )
            .unwrap_or_else(|error| panic!("{} should resolve: {error}", path.display()));
        assert!(
            resolved
                .policy()
                .filesystem()
                .entries()
                .iter()
                .any(|entry| entry.access() == cageforge_policy::AccessMode::Read && matches!(entry.target(), FilesystemTarget::Scope(selector) if selector.is_runtime_scope())),
            "{} must explicitly allow the platform minimal runtime",
            path.display()
        );
    }
    assert!(checked_smoke, "the host smoke profile must be checked");
}

#[test]
fn windows_offline_write_examples_use_acl_with_unix_sockets_disabled() {
    use cageforge_policy::{
        AccessMode, NetworkMode, PathSelector, UnixSocketMode, WindowsBackendMode,
    };

    for name in [
        "runnable/windows/smoke",
        "local-ipc-platforms",
        "permission-on-demand",
        // This example also validates a drive-qualified Windows path.
        #[cfg(windows)]
        "permission-preflight",
        "permission-session",
        "trusted-metadata-write",
        "workspace-development",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("examples/{name}.toml"));
        let profile = Config::from_toml(&fs::read_to_string(path).unwrap())
            .unwrap()
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap();
        assert_eq!(profile.windows_backend(), WindowsBackendMode::Acl, "{name}");
        let policy = profile.policy();
        assert_eq!(policy.network().mode(), NetworkMode::Disabled);
        assert_eq!(
            policy.network().unix_socket_mode(),
            UnixSocketMode::Disabled
        );
        let workspace = FilesystemTarget::Scope(PathSelector::workspace_root());
        assert!(
            policy
                .filesystem()
                .entries()
                .iter()
                .any(|entry| entry.target() == &workspace && entry.access() == AccessMode::Write)
        );
    }
}

#[test]
fn windows_network_profiles_share_one_proxy_allowlist() {
    use cageforge_policy::{
        NetworkDecision::{Allow, Deny},
        NetworkMode, UnixSocketMode, WindowsBackendMode, WindowsNamedPipeMode,
    };

    let config =
        Config::from_toml(include_str!("../examples/runnable/windows/network.toml")).unwrap();
    assert_eq!(config.default_profile_name(), Some("offline"));
    let profiles = [
        ("acl-proxy", WindowsBackendMode::Acl),
        ("direct", WindowsBackendMode::Auto),
        ("mxc-proxy", WindowsBackendMode::Mxc),
        ("offline", WindowsBackendMode::Auto),
        ("proxy", WindowsBackendMode::Auto),
    ];
    assert!(config.profile_names().eq(profiles.map(|(name, _)| name)));
    for (name, engine) in profiles {
        let profile = config
            .resolve_for_platform(name, PlatformId::Windows)
            .unwrap();
        assert_eq!(profile.windows_backend(), engine, "{name}");
        let net = profile.policy().network();
        assert_eq!(
            net.windows_named_pipe_mode(),
            WindowsNamedPipeMode::OsPolicy
        );
        let online = name != "offline";
        assert_eq!(net.mode() == NetworkMode::Enabled, online);
        assert_eq!(net.unix_socket_mode() == UnixSocketMode::Enabled, online);
        for (target, allowed) in [
            ("127.0.0.1:8080", online),
            ("127.0.0.1:8081", name == "direct"),
            ("example.org:443", name == "direct"),
        ] {
            assert_eq!(
                net.decision_for_domain(target).unwrap(),
                if allowed { Allow } else { Deny },
                "{name}: {target}"
            );
        }
    }
}

#[test]
fn cli_examples_with_closed_input_select_acl_only_on_windows() {
    use cageforge_command::StdioMode;
    use cageforge_policy::WindowsBackendMode;

    for (name, source) in [
        ("build", include_str!("../examples/build.toml")),
        ("log", include_str!("../examples/log.toml")),
        (
            "workspace-dev",
            include_str!("../examples/workspace-development.toml"),
        ),
    ] {
        let config = Config::from_toml(source).unwrap();
        for (platform, backend) in [
            (PlatformId::Windows, WindowsBackendMode::Acl),
            (PlatformId::Linux, WindowsBackendMode::Auto),
            (PlatformId::Macos, WindowsBackendMode::Auto),
        ] {
            let profile = config.resolve_default_for_platform(platform).unwrap();
            assert_eq!(
                profile.configured_stdin(),
                Some(StdioMode::Null),
                "{name} on {platform:?}"
            );
            assert_eq!(profile.windows_backend(), backend, "{name} on {platform:?}");
        }
    }
}

#[test]
fn filtered_windows_examples_preserve_startup_paths() {
    let root = OsStr::new(r"D:\Windows");
    let app_data = OsStr::new(r"D:\Profiles\Example\AppData\Local");
    let paths = [("SystemRoot", root), ("LOCALAPPDATA", app_data)];
    let vars = paths.map(|(name, value)| (OsStr::new(name).to_owned(), value.to_owned()));
    let core = EnvironmentInput::core(CoreEnvironment::from_selected(vars.clone()).unwrap());
    for (source, input) in [
        (
            include_str!("../examples/environment-order.toml"),
            EnvironmentInput::all(vars).unwrap(),
        ),
        (
            include_str!("../examples/workspace-development.toml"),
            core.clone(),
        ),
        (include_str!("../examples/profile-inheritance.toml"), core),
    ] {
        let profile = Config::from_toml(source)
            .unwrap()
            .resolve_default_for_platform(PlatformId::Windows)
            .unwrap();
        let env = profile
            .command()
            .unwrap()
            .environment()
            .apply_to(input)
            .unwrap();
        for (name, expected) in paths {
            assert_eq!(
                env.variables().get(OsStr::new(name)).map(|s| s.as_os_str()),
                Some(expected),
                "missing Windows startup variable {name}"
            );
        }
    }
}
