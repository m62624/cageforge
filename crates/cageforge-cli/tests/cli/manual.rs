// SPDX-License-Identifier: Apache-2.0

//! The offline manual is usable without a profile, helpers or a native launch.

use std::fs;
#[cfg(feature = "config")]
use std::path::Path;
use std::process::Command;

#[cfg(feature = "config")]
use cageforge::{Config, PlatformId, ResolvedProfile};
use cageforge_cli::Cli;
use clap::{CommandFactory, Parser};

fn manual() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    command
        .env("CAGEFORGE_CONFIG", "do-not-open.toml")
        .arg("manual");
    command
}

fn stdout(command: &mut Command) -> Vec<u8> {
    let output = command.output().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{command:?} {output:?}"
    );
    output.stdout
}

fn page(format: &str, topic: Option<&str>) -> String {
    let data = stdout(
        manual()
            .args(["--color", "always"])
            .args(topic)
            .args(["--format", format]),
    );
    if let Some(name) = topic {
        assert_eq!(data, stdout(manual().args(["--format", format, name])));
    }
    let page = String::from_utf8(data).unwrap();
    assert!(!page.contains('\x1b') && !page.contains("do-not-open.toml"));
    page.replace(env!("CARGO_PKG_VERSION"), "<version>")
}

#[test]
fn manual_topics_are_the_same_sections_in_both_formats() {
    let mut cli = Cli::command();
    cli.build();
    let manual = cli.find_subcommand("manual").unwrap();
    let topics = manual
        .get_subcommands()
        .map(clap::Command::get_name)
        .filter(|name| *name != "help")
        .collect::<Vec<_>>();
    assert_eq!(topics.len(), 6);
    #[cfg(feature = "config")]
    let examples_dir = tempfile::tempdir().unwrap();
    #[cfg(feature = "config")]
    for dir in ["reports", "out/cache", "private"] {
        fs::create_dir_all(examples_dir.path().join(dir)).unwrap();
    }
    for format in ["text", "man"] {
        let full = page(format, None);
        #[cfg(target_os = "linux")]
        assert!(
            full.contains("PRIVATE DISPLAYS")
                && (full.contains("--gui") || full.contains(r"\-\-gui"))
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            !full.contains("PRIVATE DISPLAYS")
                && !full.contains("--gui")
                && !full.contains(r"\-\-gui")
        );
        let (_, globals) = full.split_once("GLOBAL OPTIONS\n").unwrap();
        for arg in cli.get_arguments().filter(|arg| arg.is_global_set()) {
            let flag = format!("--{}", arg.get_long().unwrap());
            let entry = if format == "man" {
                format!("\n.B \\&{}", flag.replace('-', "\\-"))
            } else {
                format!("\n  {flag}")
            };
            assert_eq!(full.matches(&entry).count(), 1, "{flag}");
            assert!(globals.contains(entry.trim_start_matches('\n')), "{flag}");
        }
        // The complete command tree depends on OS and features. Pin one reference
        // in full and check the generated command inventory on every target.
        #[cfg(all(feature = "config", target_os = "linux"))]
        insta::assert_snapshot!(format!("full_{format}"), full);
        for &name in &topics {
            let section = page(format, Some(name));
            let (header, body) = section.split_once('\n').unwrap();
            assert_eq!(full.lines().next(), Some(header));
            assert_eq!(full.matches(body).count(), 1, "{name}");
            if name == "examples" {
                assert!(body.contains("TOML EXAMPLES"));
                assert!(!full.contains("default_profile ="));
                #[cfg(all(feature = "config", target_os = "linux"))]
                insta::assert_snapshot!(format!("examples_{format}"), section);
                continue;
            }
            if format == "text" {
                assert_eq!(body.lines().nth(1).unwrap(), name.to_ascii_uppercase());
                let mut examples = 0;
                for paragraph in body.split("\n\n") {
                    if paragraph.starts_with("cageforge-cli ") {
                        Cli::try_parse_from(paragraph.split_ascii_whitespace())
                            .unwrap_or_else(|error| panic!("{paragraph}\n{error}"));
                        #[cfg(feature = "config")]
                        {
                            let mut args = paragraph.split_ascii_whitespace().skip(1);
                            assert_eq!(args.next(), Some("explain"));
                            let preview = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
                                .current_dir(examples_dir.path())
                                .env_remove("CAGEFORGE_CONFIG")
                                .arg("explain")
                                .args(args)
                                .output()
                                .unwrap();
                            assert!(
                                preview.status.success(),
                                "{paragraph}\n{}",
                                String::from_utf8_lossy(&preview.stderr)
                            );
                        }
                        examples += 1;
                    }
                }
                assert!(examples > 0, "no command in {name}");
            }
            insta::assert_snapshot!(format!("{name}_{format}"), section);
        }
    }
}

#[test]
fn manual_examples_export_toml_offline() {
    let home = tempfile::tempdir().unwrap();
    let examples = cageforge::CONFIG_TEMPLATES;
    let catalog =
        String::from_utf8(stdout(manual().current_dir(home.path()).arg("examples"))).unwrap();
    let help = String::from_utf8(stdout(manual().args(["examples", "--help"]))).unwrap();
    let short = String::from_utf8(stdout(manual().args(["examples", "-h"]))).unwrap();
    assert!(!examples.is_empty());
    let mut cli = Cli::command();
    cli.build();
    let command = cli
        .find_subcommand("manual")
        .unwrap()
        .find_subcommand("examples")
        .unwrap();
    let names = command
        .get_positionals()
        .next()
        .unwrap()
        .get_possible_values();
    assert!(
        names
            .iter()
            .map(|value| value.get_name())
            .eq(examples.iter().map(|&(name, _)| name))
    );
    let compact = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let choices = examples
        .iter()
        .map(|&(name, _)| name)
        .collect::<Vec<_>>()
        .join(", ");
    assert!(compact(&short).contains(&choices), "{short}");
    let catalog_text = compact(&catalog);
    let help_text = compact(&help);
    #[cfg(target_os = "windows")]
    {
        assert!(catalog.contains("requires Windows ACL setup"));
        assert!(
            catalog.contains(
                r#"cmd.exe /d /c "cageforge-cli manual examples read-only > sandbox.toml""#
            )
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(catalog.contains("\n  cageforge-cli manual examples read-only > sandbox.toml\n"));
    #[cfg(not(feature = "config"))]
    assert!(catalog.contains("config feature") && !catalog.contains(" explain "));
    let mut remaining = catalog_text.as_str();
    for (value, &(name, document)) in names.iter().zip(examples) {
        let summary = document
            .lines()
            .find_map(|line| line.strip_prefix("# "))
            .unwrap();
        let label = summary.trim_end_matches('.');
        assert_eq!(value.get_help().unwrap().to_string(), label);
        assert!(help_text.contains(&format!("- {name}: {label}")), "{help}");
        remaining = remaining
            .split_once(&format!("{name} {summary}"))
            .unwrap_or_else(|| panic!("missing or misplaced {name} in {catalog}"))
            .1;
        let bytes = document.as_bytes();
        assert!(document.starts_with(&format!("default_profile = \"{name}\"\n")));
        assert!(document.ends_with('\n') && !document.ends_with("\n\n"));
        assert!(!document.contains(['\r', '\x1b', '\u{feff}']));
        assert_eq!(stdout(manual().args(["examples", name])), bytes);
        let output = stdout(
            manual()
                .current_dir(home.path())
                .env("CAGEFORGE_NATIVE_DIR", home.path().join("absent"))
                .args([
                    "examples",
                    name,
                    "--format",
                    "text",
                    "--color",
                    "always",
                    "--diagnostic-format",
                    "json",
                ]),
        );
        assert_eq!(output, bytes, "{name}");
    }
    assert!(fs::read_dir(home.path()).unwrap().next().is_none());
}

#[test]
fn manual_reports_a_closed_pipe_before_or_during_export() {
    for args in [&["examples"][..], &["examples", "gateway"]] {
        // A concurrent fork can keep a dropped pipe reader open until exec.
        // Shutdown also closes the read side for those inherited descriptors.
        #[cfg(unix)]
        let writer = {
            let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            reader.shutdown(std::net::Shutdown::Read).unwrap();
            std::os::fd::OwnedFd::from(writer)
        };
        #[cfg(windows)]
        let writer = {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            writer
        };
        let output = manual().args(args).stdout(writer).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("cli_io_failed")
        );
    }
}

#[test]
fn manual_rejects_invalid_input_before_printing_any_document() {
    fn rejected(args: &[&str]) -> String {
        let output = manual()
            .args(["--color", "never"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?} {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains("private-input"));
        assert!(error.contains("cli_usage_error"), "{error}");
        error
    }
    let unknown_topic = rejected(&["private-input"]);
    assert!(unknown_topic.contains("cageforge-cli manual --help"));
    insta::assert_snapshot!("unknown_topic", unknown_topic);
    let unknown_example = rejected(&["examples", "private-input"]);
    assert!(unknown_example.contains("cageforge-cli manual examples"));
    insta::assert_snapshot!("unknown_example", unknown_example);
    for name in [
        "development",
        "build",
        "direct",
        "proxy",
        "list",
        "show",
        "export",
        "read",
        "READ-ONLY",
        "./private-input.toml",
        "https://private-input.test",
    ] {
        assert_eq!(rejected(&["examples", name]), unknown_example);
    }
    rejected(&["examples", "network", "private-input"]);
    rejected(&["examples", "gateway", "--format", "private-input"]);
    for args in [
        ["--format", "man", "examples", "network"],
        ["examples", "ceiling", "--format", "man"],
    ] {
        assert!(rejected(&args).contains("Omit --format man"));
    }
    let json = rejected(&["examples", "private-input", "--diagnostic-format", "json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["code"],
        "cli_usage_error"
    );
}

#[cfg(feature = "config")]
#[test]
fn an_edited_export_uses_the_profile_name_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("read-only.toml");
    let source = String::from_utf8(stdout(manual().args(["examples", "read-only"]))).unwrap();
    fs::write(&file, source.replace("read-only", "review")).unwrap();
    let mut explain = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
    explain.env("CAGEFORGE_CONFIG", &file).arg("explain");
    let preview = String::from_utf8(stdout(&mut explain)).unwrap();
    assert!(preview.contains("TOML profile \"review\""));
    let result = explain.args(["--profile", "read-only"]).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown_profile"));
}

#[cfg(feature = "config")]
#[test]
fn exported_profiles_resolve_by_default_or_name_from_the_document_directory() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("example project");
    for path in ["out", "src", "reports"] {
        fs::create_dir_all(base.join(path)).unwrap();
    }
    let file = base.join("sandbox.toml");
    for &(name, _) in cageforge::CONFIG_TEMPLATES {
        let redirected = stdout(
            manual()
                .current_dir(dir.path())
                .args(["--format", "text", "examples", name])
                .stdout(fs::File::create(&file).unwrap()),
        );
        assert!(redirected.is_empty());
        let bytes = fs::read(&file).unwrap();
        assert_eq!(bytes, stdout(manual().args(["examples", name])));
        let config = Config::from_toml(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(config.profile_names().collect::<Vec<_>>(), [name]);
        assert_eq!(config.default_profile_name(), Some(name));
        for platform in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
            let profile = config.resolve_default_for_platform(platform).unwrap();
            assert_eq!(
                profile,
                config.resolve_for_platform(name, platform).unwrap()
            );
            check_file_policy(name, &profile, &base);
            check_network_policy(name, &profile, platform);
        }

        // The caller is outside the project and the source path contains a space.
        let preview = |explicit: bool, named: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
            command
                .current_dir(dir.path())
                .args(["--color", "never", "explain"]);
            if explicit {
                command
                    .env_remove("CAGEFORGE_CONFIG")
                    .arg("--config")
                    .arg(&file);
            } else {
                command.env("CAGEFORGE_CONFIG", &file);
            }
            if named {
                command.args(["--profile", name]);
            }
            String::from_utf8(stdout(&mut command)).unwrap()
        };
        let default = preview(true, false);
        let selected = preview(false, true);
        assert!(selected.contains(&format!("TOML profile \"{name}\"")));
        assert!(default.contains(&format!("{name} (default)")));
        assert!(default.ends_with(&selected), "{default}\n{selected}");
    }
}

#[cfg(feature = "config")]
fn check_file_policy(example: &str, profile: &ResolvedProfile, base: &Path) {
    use cageforge::FilesystemDecision::{Deny, Read, Write};
    use cageforge::{
        ApprovalPersistence, FilesystemPolicy, PathResolutionContext, PermissionMode, SystemPaths,
    };
    assert_eq!(profile.system(), &SystemPaths::Standard);
    assert!(profile.command().is_none());
    let paths = PathResolutionContext::new()
        .with_workspace_root(base)
        .unwrap();
    let decisions = |files: &FilesystemPolicy| {
        ["job.log", "out/new", "src/input", "reports/result.txt"]
            .map(|path| files.access_for_path(&base.join(path), &paths).unwrap())
    };
    let (rights, directory, mode) = match example {
        "read-only" => ([Read; 4], Some("."), PermissionMode::Disabled),
        "preflight" => ([Read; 4], Some("."), PermissionMode::Preflight),
        "read-write" => (
            [Read, Write, Read, Read],
            Some("."),
            PermissionMode::Disabled,
        ),
        "network" | "gateway" | "network-cidr" => ([Deny; 4], None, PermissionMode::Disabled),
        "on-demand" | "ceiling" => (
            [Deny, Deny, Read, Deny],
            Some("src"),
            PermissionMode::OnDemand,
        ),
        _ => panic!("missing policy expectations for {example}"),
    };
    assert_eq!(
        decisions(profile.policy().filesystem()),
        rights,
        "{example:?}"
    );
    assert_eq!(profile.working_directory(), directory.map(Path::new));
    assert_eq!(profile.approval().mode(), mode);
    if mode != PermissionMode::Disabled {
        assert_eq!(
            profile.approval().persistence(),
            ApprovalPersistence::Launch
        );
    }
    let ceiling = profile.ceiling(base).unwrap();
    if example == "ceiling" {
        let ceiling = ceiling.unwrap();
        let owner = ceiling
            .layers()
            .find(|layer| layer.source().name() == Some("owner"))
            .unwrap();
        assert!(owner.source().filesystem() && owner.source().network());
        assert_eq!(
            decisions(owner.policy().filesystem()),
            [Deny, Deny, Read, Read]
        );
        assert_eq!(
            owner.policy().network().mode(),
            cageforge::NetworkMode::Disabled
        );
    } else {
        assert!(ceiling.is_none());
    }
}

#[cfg(feature = "config")]
fn check_network_policy(example: &str, profile: &ResolvedProfile, platform: PlatformId) {
    use std::time::Duration;

    use cageforge::{
        LocalNetworkAccess, NetworkDecision, NetworkMode, UnixSocketMode, WindowsBackendMode,
        WindowsNamedPipeMode,
    };
    let online = matches!(example, "network" | "gateway" | "network-cidr");
    let network = profile.policy().network();
    assert_eq!(
        network.mode(),
        if online {
            NetworkMode::Enabled
        } else {
            NetworkMode::Disabled
        }
    );
    assert_eq!(network.local_network_access(), LocalNetworkAccess::Deny);
    for destination in [
        "example.org:443",
        "example.org:80",
        "other.example:443",
        "192.168.0.104:443",
        "192.168.0.42:443",
        "192.168.0.104:80",
        "192.168.1.104:443",
    ] {
        let expected = if matches!(
            (example, destination),
            ("network" | "gateway", "example.org:443") | ("network-cidr", "192.168.0.104:443")
        ) {
            NetworkDecision::Allow
        } else {
            NetworkDecision::Deny
        };
        assert_eq!(network.decision_for_domain(destination).unwrap(), expected);
    }
    assert_eq!(
        network
            .decision_for_domain_with_resolved_ips(
                "example.org:443",
                &["127.0.0.1".parse().unwrap()]
            )
            .unwrap(),
        NetworkDecision::Deny
    );
    let windows = platform == PlatformId::Windows;
    let pipes = if windows {
        WindowsNamedPipeMode::OsPolicy
    } else {
        WindowsNamedPipeMode::Strict
    };
    let sockets = if windows && online {
        UnixSocketMode::Enabled
    } else {
        UnixSocketMode::Disabled
    };
    let backend = if windows && example == "read-write" {
        WindowsBackendMode::Acl
    } else {
        WindowsBackendMode::Auto
    };
    assert_eq!(network.windows_named_pipe_mode(), pipes);
    assert_eq!(network.unix_socket_mode(), sockets);
    assert_eq!(profile.windows_backend(), backend);
    let gateway = profile.network_gateway();
    if example == "gateway" {
        assert_eq!(gateway.dns_timeout(), Duration::from_secs(2));
        assert_eq!(gateway.connect_timeout(), Duration::from_secs(5));
        assert_eq!(gateway.relay_byte_limit().unwrap().get(), 1_048_576);
    } else {
        assert_eq!(gateway, &cageforge::GatewayConfig::default());
    }
}
