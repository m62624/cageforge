// SPDX-License-Identifier: Apache-2.0

//! Human help and policy previews, exercised without launching a workload.

use std::process::Command as ProcessCommand;

#[cfg(feature = "config")]
use cageforge::{Config, PlatformId};

#[cfg(feature = "config")]
#[test]
fn empty_permission_list_keeps_redirected_output_empty() {
    let dir = tempfile::tempdir().unwrap();
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .args(["permissions", "list", "--permission-store"])
        .arg(dir.path().join("empty.json"))
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());
}

#[test]
fn usage_guidance_follows_the_command_without_repeating_values() {
    for (args, hint) in [
        ("run", "run --help"),
        ("check", "check --help"),
        ("explain", "explain --help"),
        ("permissions revoke", "permissions revoke --help"),
        ("manual", "manual --help"),
        ("doctor", "doctor --help"),
        ("schema", "schema --help"),
    ] {
        let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(["--color", "never"])
            .args(args.split_whitespace())
            .arg("--private-value")
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{args}: {result:?}");
        let text = String::from_utf8(result.stderr).unwrap();
        assert!(text.contains(hint), "{args}: {text}");
        assert!(!text.contains("private-value"));
    }
}

#[test]
fn missing_input_names_the_required_argument() {
    for (args, hint) in [
        (&["run"][..], "-- before a program"),
        (&["permissions", "revoke"], "--id GRANT_ID"),
    ] {
        let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{args:?}: {result:?}");
        assert!(result.stdout.is_empty(), "{args:?}: {result:?}");
        let text = String::from_utf8(result.stderr).unwrap();
        assert!(text.contains(hint), "{args:?}: {text}");
    }
}

#[cfg(feature = "config")]
#[test]
fn inspection_colors_are_optional_and_exports_stay_plain() {
    let render = |args: &[&str], mode: &str, format: &str| {
        let result = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(["--color", mode, "--diagnostic-format", format])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let args = &["explain", "--system", "minimal"];
    let colored = render(args, "always", "human");
    assert!(colored.contains("\x1b[36m"), "{colored:?}");
    let plain = render(args, "never", "human");
    assert_eq!(anstream::adapter::strip_str(&colored).to_string(), plain);
    assert_eq!(render(args, "auto", "human"), plain);
    assert_eq!(render(args, "always", "json"), plain);
    for args in [
        &["manual", "examples", "read-only"][..],
        &["manual", "examples"],
        &["manual"],
        &["manual", "--format", "man"],
        &["schema"],
    ] {
        assert!(!render(args, "always", "human").contains('\x1b'));
    }
}

#[cfg(feature = "config")]
#[test]
fn explain_identifies_the_policy_source_and_requires_explicit_file_selection() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cageforge.toml");
    std::fs::write(
        &path,
        include_str!("../../../cageforge-config/examples/build.toml"),
    )
    .unwrap();
    let explain = || {
        let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        command
            .current_dir(temp.path())
            .env_remove("CAGEFORGE_CONFIG")
            .arg("explain");
        command
    };
    let default = explain().output().unwrap();
    assert!(default.status.success(), "{default:?}");
    let standard = explain().args(["--system", "standard"]).output().unwrap();
    assert!(standard.status.success(), "{standard:?}");
    assert_eq!(default.stdout, standard.stdout);
    let text = String::from_utf8_lossy(&default.stdout);
    for (field, value) in [
        ("Source", "Command line"),
        ("System files", "Standard"),
        ("Temp", "Disabled"),
        ("Network", "Disabled"),
    ] {
        assert!(
            text.lines()
                .any(|line| line.starts_with(field) && line.contains(value)),
            "{text}"
        );
    }
    for folder in ["out", "src", "reports"] {
        std::fs::create_dir(temp.path().join(folder)).unwrap();
    }
    for &(name, source) in cageforge::CONFIG_TEMPLATES {
        let saved = temp.path().join(format!("{name}.toml"));
        std::fs::write(&saved, source).unwrap();
        let config = Config::from_toml(source).unwrap();
        let profile = config.default_profile_name().unwrap();
        let exported = explain().arg("--config").arg(&saved).output().unwrap();
        assert!(exported.status.success(), "{name}: {exported:?}");
        let summary = String::from_utf8(exported.stdout).unwrap();
        assert!(
            summary.contains(&format!("TOML profile \"{profile}\"")),
            "{summary}"
        );
    }
    let file = explain().arg("--config").arg(&path).output().unwrap();
    assert!(file.status.success(), "{file:?}");
    let text = String::from_utf8_lossy(&file.stdout);
    assert!(text.contains("TOML profile \"build\"") && text.contains("cageforge.toml"));
    assert_eq!(
        file.stdout,
        explain()
            .env("CAGEFORGE_CONFIG", &path)
            .output()
            .unwrap()
            .stdout
    );
    let implicit = explain().arg(&path).output().unwrap();
    assert_eq!(implicit.status.code(), Some(2));
    let error = String::from_utf8_lossy(&implicit.stderr);
    assert!(error.contains("explain --help"));
    assert!(!error.contains("cageforge.toml"));
}

#[cfg(feature = "config")]
#[test]
fn documented_tool_profiles_are_file_only_and_preserve_permissions() {
    use cageforge::{
        EnvironmentSpec,
        FilesystemDecision::{Deny, Read, Write},
        NetworkMode, PermissionMode, Sandbox,
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let readme = include_str!("../../README.md").replace("\r\n", "\n");
    let (_, section) = readme.split_once("## Custom profiles\n").unwrap();
    let examples = section
        .split_once("```toml\n")
        .unwrap()
        .1
        .split_once("```")
        .unwrap()
        .0;
    let config = Config::from_toml(examples).unwrap();
    for (name, program, key, value, target) in [
        ("python", "python3", "PYTHONDONTWRITEBYTECODE", "1", Read),
        ("node", "node", "NODE_DISABLE_COMPILE_CACHE", "1", Read),
        ("rust", "cargo", "CARGO_NET_OFFLINE", "true", Write),
    ] {
        let stale = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"))
            .env_remove("CAGEFORGE_CONFIG")
            .args(["explain", "--preset", name])
            .output()
            .unwrap();
        assert_eq!(stale.status.code(), Some(2));
        let profile = config
            .resolve_for_platform(name, PlatformId::current().unwrap())
            .unwrap();
        let runtime = Sandbox::from_profile(&profile, root, None).unwrap();
        assert_eq!(runtime.template(), profile.command());
        let default = runtime.template_command().unwrap().plan().unwrap();
        assert_eq!(default.command().command().program(), program);
        let plan = runtime.command("tool").plan().unwrap();
        assert_eq!(plan.policy(), profile.policy());
        assert_eq!(plan.approval().mode(), PermissionMode::Disabled);
        assert_eq!(plan.policy().network().mode(), NetworkMode::Disabled);
        assert_eq!(
            plan.command().environment(),
            &EnvironmentSpec::inherit_core()
                .with_var(key, value)
                .unwrap()
        );
        let access = |path: &std::path::Path| {
            plan.policy()
                .filesystem()
                .access_for_path(path, plan.context())
                .unwrap()
        };
        assert_eq!(access(root), Read);
        assert_eq!(access(&root.join("dist/file")), Read);
        assert_eq!(access(&root.join("target/file")), target);
        assert_ne!(access(&root.join(".git/config")), Write);
        assert_ne!(access(plan.context().current_directory().unwrap()), Deny);

        let writable = cageforge::Cageforge::builder()
            .current_dir(root)
            .env(key, value)
            .path(root, cageforge::Access::ReadWrite)
            .build()
            .unwrap()
            .command("tool")
            .plan()
            .unwrap();
        assert_eq!(
            writable.command().environment(),
            plan.command().environment()
        );
        let access = |path: &std::path::Path| {
            writable
                .policy()
                .filesystem()
                .access_for_path(path, writable.context())
                .unwrap()
        };
        assert_eq!(access(root), Write);
        assert_eq!(access(&root.join(".git/config")), Read);
    }
}

#[cfg(feature = "config")]
#[test]
fn explain_previews_host_approval_without_authorizing_run_or_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.toml");
    let store = dir.path().join("unused.json");
    insta::allow_duplicates! {
    for mode in ["on-demand", "preflight-and-on-demand"] {
        let toml = format!(
            r#"default_profile = "standard"
[profiles.standard.approval]
mode = "{mode}"
"#,
        );
        std::fs::write(&path, toml).unwrap();
        let cli = |operation: &str| {
            let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_cageforge-cli"));
            command
                .current_dir(dir.path())
                .env_remove("CAGEFORGE_CONFIG")
                .arg(operation)
                .arg("--config")
                .arg(&path);
            command
        };
        let preview = cli("explain").output().unwrap();
        assert!(preview.status.success(), "{preview:?}");
        let text = String::from_utf8(preview.stdout).unwrap();
        assert!(text.contains("OnDemand"));
        assert!(text.contains("Filesystem") && text.contains("Network"));
        assert_eq!(
            text.contains("Approval required"),
            mode == "preflight-and-on-demand"
        );
        for reason in [None, Some("Read the report")] {
            let command = |operation| {
                let mut cmd = cli(operation);
                cmd.arg("--request-read").arg(&path);
                if let Some(text) = reason {
                    cmd.args(["--reason", text]);
                }
                cmd
            };
            let output = command("explain").args(["--", "reader"]).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let preview = String::from_utf8(output.stdout).unwrap();
            let part = preview
                .lines()
                .filter(|line| {
                    line.starts_with("Approval required")
                        || line.starts_with("Reason")
                        || line.starts_with("Requested")
                })
                .collect::<Vec<_>>()
                .join("\n")
                .replace(&format!("{path:?}"), "REPORT");
            if reason.is_some() {
                insta::assert_snapshot!(part, @r#"
                Approval required for this command.
                Reason        Read the report
                Requested     Read REPORT
                "#);
            } else {
                insta::assert_snapshot!(part, @r#"
                Approval required for this command.
                Requested     Read REPORT
                "#);
            }
            let result = command("run")
                .arg("--approve")
                .arg("--permission-store")
                .arg(&store)
                .args(["--diagnostic-format=json", "--", "never-execute"])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert!(result.stdout.is_empty());
            let report: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
            assert_eq!(report["code"], "cli_permission_approval_unavailable");
            assert!(!store.exists());
            assert!(!report.to_string().contains("Read the report"));
        }
        for operation in ["check", "explain", "run"] {
            let result = cli(operation)
                .arg("--request-read")
                .arg(&path)
                .arg("--request-read-write")
                .arg(&path)
                .args(["--diagnostic-format=json", "--", "never-execute"])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            let report: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
            assert_eq!(report["code"], "approval_access_conflict");
            assert!(!store.exists());
        }
    }
    }
}
