// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "parser")]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use cageforge_command::{CoreEnvironment, EnvironmentInput};
use cageforge_config::{CONFIG_TEMPLATES, Config};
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
fn templates_match_the_packaged_catalog_and_their_default_profiles() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let names = [
        "read-only",
        "read-write",
        "network",
        "on-demand",
        "preflight",
        "ceiling",
        "gateway",
        "network-cidr",
    ];
    assert_eq!(toml_examples(&directory).len(), names.len());
    assert_eq!(CONFIG_TEMPLATES.len(), names.len());
    for (expected, &(name, source)) in names.into_iter().zip(CONFIG_TEMPLATES) {
        assert_eq!(name, expected);
        let summary = source
            .lines()
            .take_while(|line| !line.starts_with('['))
            .find_map(|line| line.strip_prefix("# "))
            .unwrap_or_else(|| panic!("missing summary in {name}"));
        assert!(!summary.trim().is_empty(), "{name}");
        assert_eq!(summary, summary.trim(), "{name}");
        assert_eq!(
            fs::read(directory.join(format!("{name}.toml"))).unwrap(),
            source.as_bytes()
        );
        let config = Config::from_toml(source).unwrap();
        assert_eq!(config.default_profile_name(), Some(name));
        let file = Config::from_file(directory.join(format!("{name}.toml"))).unwrap();
        for target in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
            let profile = config.resolve_default_for_platform(target).unwrap();
            assert_eq!(profile, config.resolve_for_platform(name, target).unwrap());
            assert_eq!(
                profile.policy(),
                file.resolve_default_for_platform(target).unwrap().policy()
            );
        }
    }
}

#[test]
fn guide_inspect_profile_applies_only_the_target_platform_settings() {
    use cageforge_policy::{Access, NetworkMode, PathSelector, WindowsBackendMode};

    let guide = include_str!("../examples/CONFIGURATION_GUIDE.md").replace("\r\n", "\n");
    let source = guide
        .split("```toml\n")
        .find(|block| block.starts_with("default_profile = \"inspect\""))
        .and_then(|block| block.split_once("\n```"))
        .expect("inspect.toml in the configuration guide")
        .0;
    let config = Config::from_toml(source).unwrap();
    assert_eq!(config.default_profile_name(), Some("inspect"));
    assert_eq!(config.profile_names().collect::<Vec<_>>(), ["inspect"]);

    let check = |target, path: Option<&str>| {
        let profile = config.resolve_default_for_platform(target).unwrap();
        assert_eq!(
            profile,
            config.resolve_for_platform("inspect", target).unwrap()
        );
        assert_eq!(profile.policy().network().mode(), NetworkMode::Disabled);
        assert_eq!(profile.windows_backend(), WindowsBackendMode::Auto);
        let entries = profile.policy().filesystem().entries();
        assert_eq!(entries.len(), 1 + usize::from(path.is_some()), "{target:?}");
        assert!(matches!(entries[0].target(), FilesystemTarget::Scope(s) if s.is_runtime_scope()));
        if let Some(path) = path {
            let expected = FilesystemTarget::Scope(PathSelector::absolute(path).unwrap());
            assert_eq!(entries[1].target(), &expected);
            assert_eq!(entries[1].access(), Access::Read);
        }
    };
    check(PlatformId::Windows, None);
    // Resolving POSIX absolute paths needs a Unix host.
    #[cfg(unix)]
    {
        check(PlatformId::Linux, Some("/etc/os-release"));
        check(
            PlatformId::Macos,
            Some("/System/Library/CoreServices/SystemVersion.plist"),
        );
    }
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
                .any(|entry| entry.access() == cageforge_policy::Access::Read && matches!(entry.target(), FilesystemTarget::Scope(selector) if selector.is_runtime_scope())),
            "{} must explicitly allow the platform minimal runtime",
            path.display()
        );
    }
    assert!(checked_smoke, "the host smoke profile must be checked");
}

#[test]
fn windows_offline_write_examples_use_acl_with_unix_sockets_disabled() {
    use cageforge_policy::{Access, NetworkMode, PathSelector, UnixSocketMode, WindowsBackendMode};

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
                .any(|entry| entry.target() == &workspace && entry.access() == Access::ReadWrite)
        );
    }
}

#[test]
fn desktop_example_keeps_display_and_pipe_settings_on_their_own_platforms() {
    use cageforge_policy::{LinuxGuiMode, NetworkMode, WindowsBackendMode, WindowsNamedPipeMode};

    let config = Config::from_toml(include_str!("../examples/linux-desktop.toml")).unwrap();
    assert_eq!(config.default_profile_name(), Some("desktop"));
    for (platform, display, pipes) in [
        (
            PlatformId::Linux,
            LinuxGuiMode::Auto,
            WindowsNamedPipeMode::Strict,
        ),
        (
            PlatformId::Macos,
            LinuxGuiMode::Disabled,
            WindowsNamedPipeMode::Strict,
        ),
        (
            PlatformId::Windows,
            LinuxGuiMode::Disabled,
            WindowsNamedPipeMode::OsPolicy,
        ),
    ] {
        let profile = config.resolve_for_platform("desktop", platform).unwrap();
        let policy = profile.policy();
        assert_eq!(policy.linux_gui(), display, "{platform:?}");
        assert_eq!(
            policy.network().windows_named_pipe_mode(),
            pipes,
            "{platform:?}"
        );
        assert_eq!(policy.network().mode(), NetworkMode::Disabled);
        assert_eq!(profile.windows_backend(), WindowsBackendMode::Auto);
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
fn first_search_keeps_automatic_selection_and_default_input() {
    let config = Config::from_toml(include_str!("../examples/search.toml")).unwrap();
    for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let profile = config.resolve_default_for_platform(platform).unwrap();
        assert_eq!(
            profile.windows_backend(),
            cageforge_policy::WindowsBackendMode::Auto
        );
        assert_eq!(profile.configured_stdin(), None);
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
            "command-options",
            include_str!("../examples/command-options.toml"),
        ),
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

#[test]
fn examples_exercise_network_exceptions_and_command_defaults() {
    use cageforge_config::{StdioMode, TimeoutPolicy};
    use cageforge_policy::NetworkDecision;
    let config = Config::from_toml(include_str!("../examples/network-deny.toml")).unwrap();
    let profile = config.resolve_default().unwrap();
    for (endpoint, allowed) in [
        ("example.com:443", true),
        ("api.example.com:443", true),
        ("private.example.com:443", false),
        ("private.example.com:444", true),
        ("elsewhere.test:443", false),
        ("127.0.0.1:443", false),
    ] {
        let decision = profile
            .policy()
            .network()
            .decision_for_domain(endpoint)
            .unwrap();
        assert_eq!(decision == NetworkDecision::Allow, allowed, "{endpoint}");
    }
    assert_eq!(
        profile
            .policy()
            .network()
            .decision_for_domain_with_resolved_ips(
                "api.example.com:443",
                &["127.0.0.1".parse().unwrap()]
            )
            .unwrap(),
        NetworkDecision::Deny
    );
    let config = Config::from_toml(include_str!("../examples/command-options.toml")).unwrap();
    for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let profile = config.resolve_default_for_platform(platform).unwrap();
        let command = profile.command().unwrap();
        assert_eq!(command.working_directory(), Some(Path::new("app")));
        assert_eq!(
            command.command().args(),
            [OsStr::new("error"), OsStr::new("job.log")]
        );
        assert_eq!(command.stdio().stdin(), StdioMode::Null);
        assert_eq!(command.stdio().stdout(), StdioMode::Pipe);
        assert_eq!(command.stdio().stderr(), StdioMode::Pipe);
        assert_eq!(
            command.timeout_policy(),
            TimeoutPolicy::Limit(std::time::Duration::from_secs(10))
        );
    }
}

#[test]
fn schema_fields_have_a_valid_example_and_reject_a_mistyped_value() {
    use serde_json::Value;
    use std::collections::BTreeSet;

    // Follow references through maps and arrays, so one field spelling in
    // unrelated tables never counts as coverage of both.
    fn visit(
        schema: &Value,
        definition: &Value,
        class: &str,
        instance: &Value,
        pointer: &str,
        missing: &mut BTreeSet<String>,
        mutations: &mut Vec<(String, String)>,
    ) {
        if let Some(reference) = definition["$ref"].as_str() {
            let name = reference.strip_prefix("#/$defs/").unwrap();
            visit(
                schema,
                &schema["$defs"][name],
                name,
                instance,
                pointer,
                missing,
                mutations,
            );
        }
        if let Some(choices) = definition["anyOf"].as_array() {
            for choice in choices {
                visit(schema, choice, class, instance, pointer, missing, mutations);
            }
        }
        if let Some(entries) = instance.as_object() {
            for (key, value) in entries {
                let child = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                let field = format!("{class}.{key}");
                let nested = if let Some(property) = definition["properties"].get(key) {
                    if missing.remove(&field) {
                        mutations.push((field, child.clone()));
                    }
                    property
                } else if definition["additionalProperties"].is_object() {
                    &definition["additionalProperties"]
                } else {
                    continue;
                };
                visit(schema, nested, class, value, &child, missing, mutations);
            }
        }
        if let Some(entries) = instance.as_array()
            && definition["items"].is_object()
        {
            for (index, value) in entries.iter().enumerate() {
                visit(
                    schema,
                    &definition["items"],
                    class,
                    value,
                    &format!("{pointer}/{index}"),
                    missing,
                    mutations,
                );
            }
        }
    }

    let schema: Value =
        serde_json::from_str(&cageforge_config::config_schema_json().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut missing = BTreeSet::new();
    let mut coverage = std::collections::BTreeMap::new();
    for (class, definition) in schema["$defs"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| (key.as_str(), value))
        .chain([("Config", &schema)])
    {
        if let Some(properties) = definition["properties"].as_object() {
            for key in properties.keys() {
                missing.insert(format!("{class}.{key}"));
            }
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    for path in toml_examples(&root) {
        let source = fs::read_to_string(&path).unwrap();
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let raw: toml::Value = toml::from_str(&source).unwrap();
        let mut value = serde_json::to_value(raw).unwrap();
        validator.validate(&value).unwrap();
        let mut mutations = Vec::new();
        visit(
            &schema,
            &schema,
            "Config",
            &value,
            "",
            &mut missing,
            &mut mutations,
        );
        for (field, pointer) in mutations {
            let slot = value.pointer_mut(&pointer).unwrap();
            let original = std::mem::replace(slot, serde_json::json!({"wrong": 123}));
            assert!(!validator.is_valid(&value), "schema ignored {field}");
            let broken = toml::to_string(&value).unwrap();
            assert!(
                Config::from_toml(&broken).is_err(),
                "parser ignored {field}"
            );
            *value.pointer_mut(&pointer).unwrap() = original;
            coverage.insert(
                field,
                serde_json::json!({
                    "example": name, "pointer": pointer,
                    "schema": "rejected", "parser": "rejected"
                }),
            );
        }
    }
    assert!(
        missing.is_empty(),
        "TOML fields without examples: {missing:?}"
    );
    if let Some(path) = std::env::var_os("CAGEFORGE_FIELD_EVIDENCE") {
        fs::write(path, serde_json::to_vec(&coverage).unwrap()).unwrap();
    }
}
