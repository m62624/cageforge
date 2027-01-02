// SPDX-License-Identifier: Apache-2.0

//! Compare the public configuration schema to the CLI compiled for this OS.
//! Expand each use of a shared type. A profile field does not cover a missing
//! platform override, a missing owner limit or an unrelated field of the same name.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use cageforge_cli::{Cli, CliError, Command, execute};
use clap::{ArgAction, CommandFactory, FromArgMatches, error::ErrorKind};
use serde_json::Value;

type Fields = BTreeMap<String, BTreeSet<String>>;

// Table columns are the TOML path, its primitive type or possible strings,
// and the options that provide the value. [] marks a list and .* a map.
// A path, host or filter option supplies both its target and its action.
type Mapping = (&'static str, &'static str, &'static str);

const SHARED: &[Mapping] = &[
    ("filesystem.system", "standard minimal", "system"),
    ("filesystem.system[]", "string", "system-path"),
    ("filesystem.temp", "disabled private", "temp"),
    ("filesystem.paths[].path", "string", "read read-write deny"),
    ("filesystem.paths[].glob", "string", "deny-glob"),
    (
        "filesystem.paths[].access",
        "read read-write deny",
        "read read-write deny deny-glob",
    ),
    (
        "filesystem.paths[].missing_path",
        "error skip",
        "missing-path",
    ),
    (
        "filesystem.paths[].read_only_subpaths[]",
        "string",
        "read-only-subpath",
    ),
    (
        "filesystem.glob_scan_max_depth",
        "uint",
        "glob-scan-max-depth",
    ),
    (
        "filesystem.additional_protected_paths[]",
        "string",
        "protect",
    ),
    (
        "filesystem.security.dangerously_allow_git_write",
        "boolean",
        "dangerously-allow-git-write",
    ),
    (
        "network.domain_mode",
        "disabled enabled restricted",
        "domain-mode",
    ),
    ("network.domains[].pattern", "string", "net deny-net"),
    ("network.domains[].access", "allow deny", "net deny-net"),
    (
        "network.local_network_access",
        "allow deny",
        "local-network-access",
    ),
    (
        "network.unix_socket_mode",
        "disabled enabled restricted",
        "unix-socket-mode",
    ),
    (
        "network.unix_sockets[].path",
        "string",
        "allow-unix-socket deny-unix-socket",
    ),
    (
        "network.unix_sockets[].access",
        "allow deny",
        "allow-unix-socket deny-unix-socket",
    ),
    ("local_ipc.unix_sockets[]", "string", "ipc-unix-socket"),
    ("network_limits.bytes", "uint64", "network-bytes"),
    (
        "network_limits.connections",
        "uint32",
        "network-connections",
    ),
];

const PROFILE: &[Mapping] = &[
    (
        "filesystem.mode",
        "restricted unrestricted external",
        "filesystem-mode",
    ),
    ("network.mode", "disabled enabled external", "network-mode"),
    (
        "network.gateway.handshake_timeout_ms",
        "uint64",
        "gateway-handshake-timeout-ms",
    ),
    (
        "network.gateway.dns_timeout_ms",
        "uint64",
        "gateway-dns-timeout-ms",
    ),
    (
        "network.gateway.connect_timeout_ms",
        "uint64",
        "gateway-connect-timeout-ms",
    ),
    (
        "network.gateway.response_header_timeout_ms",
        "uint64",
        "gateway-response-header-timeout-ms",
    ),
    (
        "network.gateway.relay_idle_timeout_ms",
        "uint64",
        "gateway-relay-idle-timeout-ms",
    ),
    (
        "network.gateway.max_concurrent_connections",
        "uint64",
        "gateway-max-concurrent-connections",
    ),
    (
        "network.gateway.max_requests_per_connection",
        "uint64",
        "gateway-max-requests-per-connection",
    ),
    (
        "network.gateway.max_resolved_addresses",
        "uint64",
        "gateway-max-resolved-addresses",
    ),
    (
        "network.gateway.http_header_bytes",
        "uint64",
        "gateway-http-header-bytes",
    ),
    (
        "network.gateway.relay_byte_limit",
        "uint64 unlimited",
        "gateway-relay-byte-limit",
    ),
    ("command.working_directory", "string", "cwd"),
    ("command.environment.set.*", "string", "env"),
    ("command.stdio.stdin", "inherit null pipe", "stdin"),
    ("command.stdio.stdout", "inherit null pipe", "stdout"),
    ("command.stdio.stderr", "inherit null pipe", "stderr"),
    (
        "command.timeout.mode",
        "backend-default limit disabled",
        "timeout-mode",
    ),
    ("command.timeout.milliseconds", "uint64", "timeout-ms"),
    (
        "approval.mode",
        "disabled on-demand preflight preflight-and-on-demand",
        "approval-mode",
    ),
    ("approval.timeout_ms", "uint64", "approval-timeout-ms"),
    (
        "approval.persistence",
        "launch session persistent",
        "approval-persistence",
    ),
    (
        "local_ipc.windows_named_pipe_mode",
        "strict os_policy",
        "windows-os-pipes",
    ),
];

const OWNER: &[Mapping] = &[
    ("filesystem.mode", "restricted", "filesystem-mode"),
    ("network.mode", "disabled enabled", "network-mode"),
    (
        "local_ipc.windows_named_pipe_mode",
        "strict os_policy",
        "windows-pipe-mode",
    ),
];

const ENVIRONMENT: &[Mapping] = &[
    ("environment.inherit", "all core none", "env-inherit"),
    (
        "environment.filters.*",
        "include exclude",
        "env-include env-exclude",
    ),
    ("environment.remove[]", "string", "env-remove"),
];

fn visit(root: &Value, node: &Value, path: &str, fields: &mut Fields) {
    if let Some(reference) = node["$ref"].as_str() {
        let definition = root.pointer(reference.strip_prefix('#').unwrap()).unwrap();
        visit(root, definition, path, fields);
    } else if let Some(options) = node["anyOf"]
        .as_array()
        .or_else(|| node["oneOf"].as_array())
    {
        for option in options {
            visit(root, option, path, fields);
        }
        // A ceiling can constrain a shared enum to a proper subset.
        if let Some(allowed) = node["enum"].as_array() {
            let values = fields.get_mut(path).unwrap();
            assert!(allowed.iter().all(|v| values.contains(v.as_str().unwrap())));
            values.retain(|value| allowed.iter().any(|item| item == value));
        }
    } else {
        // TOML cannot represent JSON null. An enum member named "null" is
        // still an ordinary string and is checked like every other choice.
        let ty = &node["type"];
        let kind = ty
            .as_str()
            .or_else(|| {
                let mut types = ty.as_array()?.iter().filter(|value| *value != "null");
                let kind = types.next()?.as_str();
                assert!(types.next().is_none(), "unknown union at {path}");
                kind
            })
            .unwrap_or_else(|| panic!("missing type at {path}: {node}"));
        match kind {
            "object" if node["additionalProperties"].is_object() => {
                assert!(node.get("properties").is_none(), "mixed map at {path}");
                visit(
                    root,
                    &node["additionalProperties"],
                    &format!("{path}.*"),
                    fields,
                );
            }
            "object" => {
                let table = node["properties"].as_object().unwrap();
                assert!(
                    !table.is_empty() && node["additionalProperties"] == false,
                    "{path}"
                );
                for (name, schema) in table {
                    visit(root, schema, &format!("{path}.{name}"), fields);
                }
            }
            "array" => visit(root, &node["items"], &format!("{path}[]"), fields),
            "null" => {}
            _ => {
                let values = fields.entry(path.to_owned()).or_default();
                if let Some(options) = node["enum"].as_array() {
                    assert_eq!(kind, "string");
                    values.extend(options.iter().map(|v| v.as_str().unwrap().to_owned()));
                } else if let Some(value) = node.get("const") {
                    assert_eq!(kind, "string");
                    values.insert(value.as_str().unwrap().to_owned());
                } else {
                    let ty = if kind == "integer" {
                        node["format"].as_str().unwrap()
                    } else {
                        kind
                    };
                    values.insert(ty.to_owned());
                }
            }
        }
    }
}

fn require(fields: &mut Fields, key: &str, expected: &str) {
    let actual = fields
        .remove(key)
        .unwrap_or_else(|| panic!("missing schema entry {key}"));
    assert_eq!(
        actual,
        expected.split_whitespace().map(String::from).collect(),
        "{key}"
    );
}

fn check_argument(arg: &clap::Arg, (field, values, _): Mapping, name: &str, owner: bool) {
    let parsed = arg.get_value_parser();
    let boolean_switch =
        !owner && matches!(name, "windows-os-pipes" | "dangerously-allow-git-write");
    let pair = matches!(name, "missing-path" | "read-only-subpath");
    let expected_type = match (values, name) {
        (
            _,
            "read" | "read-write" | "deny" | "system-path" | "protect" | "cwd" | "missing-path"
            | "read-only-subpath" | "allow-unix-socket" | "deny-unix-socket" | "ipc-unix-socket",
        ) => TypeId::of::<PathBuf>(),
        ("uint64", _) => TypeId::of::<u64>(),
        ("uint32", _) => TypeId::of::<u32>(),
        ("uint", _) => TypeId::of::<usize>(),
        ("boolean", _) | (_, "windows-os-pipes") => TypeId::of::<bool>(),
        _ => TypeId::of::<String>(),
    };
    assert_eq!(parsed.type_id(), expected_type, "{field} --{name}");
    let repeated = field.contains("[]") || field.ends_with(".*");
    let arity = if boolean_switch {
        0
    } else if pair {
        2
    } else {
        1
    };
    assert_eq!(arg.get_num_args(), Some(arity.into()), "--{name}");
    assert_eq!(
        matches!(arg.get_action(), ArgAction::Append),
        repeated,
        "--{name}"
    );

    // Rule actions and missing-path mode are encoded in the option name
    // or the second operand. Relay limits accept both bytes and unlimited.
    if repeated
        || boolean_switch
        || matches!(
            values,
            "boolean" | "uint64 unlimited" | "uint64" | "uint32" | "uint" | "string"
        )
    {
        return;
    }
    let actual: BTreeSet<_> = parsed
        .possible_values()
        .unwrap()
        .map(|v| v.get_name().to_owned())
        .collect();
    // An external boundary cannot be provided by the CLI. "none" encodes
    // an empty array of system paths in the configuration model.
    let mut expected: BTreeSet<_> = values
        .split_whitespace()
        .filter(|v| *v != "external")
        .map(|v| v.replace('_', "-"))
        .collect();
    if name == "system" {
        expected.insert("none".into());
    }
    assert_eq!(actual, expected, "--{name}");
}

fn check(command: &clap::Command, mut fields: Fields) {
    // Only a document defines names, inheritance and the default selection.
    // The inline policy is already selected and can define one owner limit.
    require(&mut fields, ".default_profile", "string");
    require(&mut fields, ".profiles.*.inherits[]", "string");
    require(&mut fields, ".profiles.*.ceiling", "string");

    let mut policy_flags = BTreeSet::new();
    for owner in [false, true] {
        let scope = if owner { ".ceilings.*" } else { ".profiles.*" };
        let env_prefix = if owner { "" } else { "command." };
        let prefix = if owner { "ceiling-" } else { "" };
        let env = ENVIRONMENT
            .iter()
            .map(|&(path, ty, flag)| (format!("{env_prefix}{path}"), (path, ty, flag)));
        let direct = SHARED
            .iter()
            .chain(if owner { OWNER } else { PROFILE })
            .map(|mapping| (mapping.0.to_owned(), *mapping));
        for (path, mapping) in direct.chain(env) {
            for suffix in ["", ".platforms.*"] {
                require(&mut fields, &format!("{scope}{suffix}.{path}"), mapping.1);
            }
            for name in mapping.2.split_whitespace() {
                let flag = format!("{prefix}{name}");
                let arg = command
                    .get_arguments()
                    .find(|a| a.get_long() == Some(flag.as_str()));
                let available =
                    cfg!(windows) || !matches!(name, "windows-os-pipes" | "windows-pipe-mode");
                assert_eq!(arg.is_some(), available, "--{flag}");
                if let Some(arg) = arg {
                    assert!(!arg.is_hide_set(), "--{flag}");
                    check_argument(arg, mapping, name, owner);
                    policy_flags.insert(flag);
                }
            }
        }
    }

    // Display-only text and a single mandatory action after approval timeout.
    // Both profile commands and explicit replacements use native argv after --.
    for prefix in [".profiles.*", ".profiles.*.platforms.*"] {
        for (key, ty) in [
            ("description", "string"),
            ("approval.on_timeout", "deny"),
            ("command.program", "string"),
            ("command.args[]", "string"),
        ] {
            require(&mut fields, &format!("{prefix}.{key}"), ty);
        }
    }
    let argv = command
        .get_positionals()
        .find(|a| a.get_id() == "command")
        .unwrap();
    assert!(argv.is_last_set());
    assert_eq!(argv.get_value_parser().type_id(), TypeId::of::<OsString>());
    for (flag, ty) in [
        ("config", TypeId::of::<PathBuf>()),
        ("profile", TypeId::of::<String>()),
    ] {
        let selector = command
            .get_arguments()
            .find(|a| a.get_long() == Some(flag))
            .unwrap();
        assert_eq!(selector.get_value_parser().type_id(), ty, "--{flag}");
    }

    require(
        &mut fields,
        ".profiles.*.platforms.*.backend",
        "auto acl mxc",
    );
    let display = "disabled auto x11 wayland";
    require(&mut fields, ".profiles.*.platforms.*.gui.mode", display);
    let gui = command
        .get_arguments()
        .find(|arg| arg.get_long() == Some("gui"));
    #[cfg(target_os = "linux")]
    {
        let arg = gui.unwrap();
        check_argument(arg, ("gui.mode", display, "gui"), "gui", false);
        policy_flags.insert("gui".to_owned());
    }
    #[cfg(not(target_os = "linux"))]
    assert!(gui.is_none());
    let backend = command
        .get_arguments()
        .find(|a| a.get_long() == Some("windows-backend"));
    assert_eq!(backend.is_some(), cfg!(windows));
    if let Some(arg) = backend {
        check_argument(
            arg,
            ("backend", "auto acl mxc", "windows-backend"),
            "windows-backend",
            false,
        );
        // --windows-os-sockets abbreviates --unix-socket-mode enabled.
        let sockets = command
            .get_arguments()
            .find(|a| a.get_long() == Some("windows-os-sockets"))
            .unwrap();
        assert!(matches!(sockets.get_action(), ArgAction::SetTrue));
        policy_flags.insert("windows-os-sockets".to_owned());
    }
    assert!(fields.is_empty(), "classify new TOML fields: {fields:?}");

    let options: BTreeSet<_> = inline_arguments(command)
        .map(|arg| arg.get_long().unwrap().to_owned())
        .collect();
    assert_eq!(
        options,
        policy_flags,
        "review CLI coverage for {:?}",
        command.get_name()
    );
}

#[test]
fn every_schema_field_has_a_typed_option_or_a_documented_exclusion() {
    let schema: Value = serde_json::from_str(&cageforge::config_schema_json().unwrap()).unwrap();
    let mut fields = Fields::new();
    visit(&schema, &schema, "", &mut fields);
    let mut cli = Cli::command();
    cli.build();
    for name in ["run", "check", "explain"] {
        check(cli.find_subcommand(name).unwrap(), fields.clone());
    }
}

fn inline_arguments(command: &clap::Command) -> impl Iterator<Item = &clap::Arg> {
    command
        .get_groups()
        .filter(|group| group.get_id().as_str().starts_with("inline_"))
        .flat_map(|group| group.get_args())
        .map(|id| {
            command
                .get_arguments()
                .find(|arg| arg.get_id() == id)
                .unwrap()
        })
}

fn example_args(arg: &clap::Arg) -> Vec<String> {
    let flag = arg.get_long().unwrap();
    let mut example = vec![format!("--{flag}")];
    if arg.get_action().takes_values() {
        let parser = arg.get_value_parser();
        let choices = parser
            .possible_values()
            .and_then(|mut values| values.next());
        let value = match flag.trim_start_matches("ceiling-") {
            "env" => "KEY=value",
            "gateway-http-header-bytes" => "8192",
            "dangerously-allow-git-write" => "false",
            "net" | "deny-net" => "example.org",
            _ => choices.as_ref().map_or("1", |value| value.get_name()),
        };
        example.push(value.into());
        if flag.ends_with("missing-path") {
            example.push("skip".into());
        } else if flag.ends_with("read-only-subpath") {
            example.push("subdir".into());
        }
    }
    example
}

fn verify_conflicts(environment: bool) {
    let mut parser = Cli::command();
    parser.build();
    for name in ["run", "check", "explain"] {
        let options: Vec<_> = inline_arguments(parser.find_subcommand(name).unwrap())
            .map(example_args)
            .collect();
        assert!(!options.is_empty());
        for example in options {
            let parse = |parser: &mut clap::Command, source: &[&str]| {
                parser.try_get_matches_from_mut(
                    ["cageforge-cli", name]
                        .into_iter()
                        .chain(source.iter().copied())
                        .chain(example.iter().map(String::as_str))
                        .chain(["--", "never-run"]),
                )
            };
            if environment {
                let error = parse(&mut parser, &[]).unwrap_err();
                assert_eq!(
                    error.kind(),
                    ErrorKind::ArgumentConflict,
                    "{name} CAGEFORGE_CONFIG {example:?}"
                );
                continue;
            }
            // Each operand must parse on its own. Otherwise a syntax error could
            // obscure whether a source conflict is actually enforced.
            let base = parse(&mut parser, &[]).unwrap();
            for source in [
                &["--config", "not-opened.toml"][..],
                &["--config", "not-opened.toml", "--profile", "read-only"],
            ] {
                let error = parse(&mut parser, source).unwrap_err();
                assert_eq!(
                    error.kind(),
                    ErrorKind::ArgumentConflict,
                    "{name} {source:?} {example:?}"
                );

                // Embedders can fill RunArgs after parsing and bypass clap.
                let mut cli = Cli::from_arg_matches(&base).unwrap();
                let (Command::Run(args) | Command::Check(args) | Command::Explain(args)) =
                    &mut cli.command
                else {
                    unreachable!();
                };
                args.config = Some(source[1].into());
                args.profile = source.get(3).map(|name| (*name).to_owned());
                let result = execute(cli);
                assert!(
                    matches!(result, Err(CliError::PolicyConflict)),
                    "{name} {source:?} {example:?}: {result:?}"
                );
            }

            // Supplying a name alone never chooses an example or falls back to inline rules.
            let mut cli = Cli::from_arg_matches(&base).unwrap();
            let (Command::Run(args) | Command::Check(args) | Command::Explain(args)) =
                &mut cli.command
            else {
                unreachable!();
            };
            args.profile = Some("read-only".to_owned());
            assert!(matches!(execute(cli), Err(CliError::ProfileRequiresConfig)));
        }
    }
}

#[test]
fn every_inline_option_conflicts_with_each_source() {
    // Isolate the real environment from parallel tests. Only two processes
    // are needed for the entire matrix, even when a developer has a config.
    const CONTEXT: &str = "CAGEFORGE_TEST_POLICY_SOURCE";
    const NAME: &str = "fields::every_inline_option_conflicts_with_each_source";
    if let Ok(context) = std::env::var(CONTEXT) {
        return verify_conflicts(context == "environment");
    }
    for context in ["explicit", "environment"] {
        let mut test = std::process::Command::new(std::env::current_exe().unwrap());
        test.args(["--exact", NAME])
            .env(CONTEXT, context)
            .env_remove("CAGEFORGE_CONFIG");
        if context == "environment" {
            test.env("CAGEFORGE_CONFIG", "not-opened.toml");
        }
        let output = test.output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(NAME),
            "{output:?}"
        );
    }
}
