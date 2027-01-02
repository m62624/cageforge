// SPDX-License-Identifier: Apache-2.0

//! Read-only CLI operations. Preparation never spawns the requested program,
//! opens a permission store or asks for approval.

mod ceilings;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub(crate) use windows::{check_compatibility, with_backend};

use std::ffi::OsString;
use std::io::{self, Write};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use cageforge::Cageforge;
use cageforge::{FilesystemTarget, LaunchPlan};

use crate::CliError;
use crate::presentation::{MessageStyle, Presentation};

/// Resolve both the name and the path base from the same file.
pub(crate) fn select_with_base(
    config: &cageforge::Config,
    name: Option<&str>,
    platform: cageforge::PlatformId,
) -> Result<(cageforge::ResolvedProfile, std::path::PathBuf), CliError> {
    let base = config
        .base_directory()
        .ok_or(CliError::ProfileRequiresConfig)?;
    let profile = match name {
        Some(name) => config.resolve_for_platform(name, platform),
        None => config.resolve_default_for_platform(platform),
    }
    .map_err(|error| config.report_error(error))?;
    Ok((profile, base.to_owned()))
}

pub(crate) fn probe_program() -> Result<OsString, CliError> {
    #[cfg(target_os = "windows")]
    {
        Ok(cageforge::windows_runtime_roots()
            .into_iter()
            .next()
            .ok_or(CliError::WindowsSystemRootUnavailable)?
            .join("cmd.exe")
            .into_os_string())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok("/bin/echo".into())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(cageforge::NativeSandboxError::UnsupportedPlatform {
            target_os: std::env::consts::OS,
        }
        .into())
    }
}

/// Show only metadata here. Do not resolve other profiles or print command values.
pub(crate) fn profile_overview(
    config: &cageforge::Config,
    platform: cageforge::PlatformId,
    presentation: &Presentation,
) -> Result<(), CliError> {
    let mut out = presentation.terminal_stdout().lock();
    let default = config.default_profile_name();
    writeln!(out, "{}", MessageStyle::Info.paint("Profiles"))?;
    for (name, text) in config.profile_descriptions(Some(platform)) {
        write!(out, "  {name}")?;
        if default == Some(name) {
            write!(out, " (default)")?;
        }
        if let Some(text) = text.filter(|s| !s.trim().is_empty()) {
            write!(out, "  {text}")?;
        }
        writeln!(out)?;
    }
    if default.is_none() {
        writeln!(
            out,
            "Select a profile with --profile NAME or set default_profile in the TOML file."
        )?;
    } else {
        writeln!(out)?;
    }
    Ok(())
}

pub(crate) fn explain(
    plan: &LaunchPlan,
    request: Option<&cageforge::LaunchRequest>,
    requested_network: &[String],
    policy_only: bool,
    source: Option<&cageforge::ResolvedProfile>,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let mut out = presentation.terminal_stdout().lock();
    let label = MessageStyle::Info.paint("Source");
    if let Some(profile) = source {
        let source = profile.source_context();
        write!(out, "{label}        TOML profile {:?}", source.profile())?;
        if let Some(path) = source.config_path() {
            write!(out, " in {path:?}")?;
        }
        writeln!(out)?;
        if let Some(text) = profile.description().filter(|s| !s.trim().is_empty()) {
            writeln!(out, "{}   {text}", MessageStyle::Info.paint("Description"))?;
        }
    } else {
        writeln!(out, "{label}        Command line")?;
    }
    #[cfg(target_os = "windows")]
    writeln!(
        out,
        "Windows backend  {:?} ({:?})",
        plan.selected_windows_backend(request)?,
        plan.windows_backend()
    )?;
    if plan.ceiling_sources().next().is_some() {
        writeln!(out, "Requested policy")?;
    }
    describe(&mut out, plan, policy_only)?;
    ceilings::describe(&mut out, plan)?;
    writeln!(out, "Network route {:?}", plan.network_route())?;
    writeln!(
        out,
        "Policy preview only. Native checks and approval still apply."
    )?;
    if let Some(request) = request {
        describe_request(&mut out, request, requested_network)?;
    }
    Ok(0)
}

pub(crate) fn describe_request(
    mut out: impl Write,
    request: &cageforge::LaunchRequest,
    requested_network: &[String],
) -> io::Result<()> {
    writeln!(out, "Approval required for this command.")?;
    if let Some(reason) = request.reason() {
        writeln!(out, "Reason        {reason}")?;
    }
    let before = request.current_route();
    let after = request.proposed_route();
    if before != after {
        writeln!(out, "Route         {before:?} -> {after:?}")?;
    }
    // Show the original selectors when the effective delta was split or normalized.
    if !requested_network.iter().map(String::as_str).eq(request
        .additional()
        .network()
        .iter()
        .map(|cap| cap.endpoint()))
    {
        for rule in requested_network {
            writeln!(out, "Request flag  --request-net {rule:?}")?;
        }
    }
    for change in request.changes() {
        use cageforge::PermissionChange;
        match change {
            PermissionChange::Path {
                path,
                before,
                after,
            } => {
                writeln!(out, "Change        {before:?} -> {after:?} {path:?}")?;
            }
            PermissionChange::Domain {
                domain,
                before,
                after,
            } => {
                writeln!(out, "Change        {before:?} -> {after:?} {domain:?}")?;
            }
            PermissionChange::Offline | PermissionChange::NetworkLimits { .. } => {}
        }
    }
    for cap in request.additional().filesystem() {
        let access = match cap.operation() {
            cageforge::FilesystemOperation::Write => "ReadWrite",
            _ => "Read",
        };
        writeln!(out, "Requested     {access} {:?}", cap.path())?;
    }
    for cap in request.additional().network() {
        writeln!(out, "Requested     Network {:?}", cap.endpoint())?;
    }
    Ok(())
}

fn describe_rules(
    out: &mut impl Write,
    indent: &str,
    rules: &[cageforge::DomainRule],
    local: cageforge::LocalNetworkAccess,
) -> io::Result<()> {
    let mut prefixes = false;
    for rule in rules {
        let prefix = rule.ip_prefix().is_some();
        prefixes |= prefix;
        let note =
            if prefix && local == cageforge::LocalNetworkAccess::Deny && rule.allows_local_ip() {
                " (explicit local IP exception)"
            } else {
                ""
            };
        writeln!(
            out,
            "{indent}{:?} {:?}{note}",
            rule.access(),
            rule.pattern()
        )?;
    }
    if prefixes {
        writeln!(
            out,
            "{indent}CIDR allows IPs only. CIDR denies also block matching DNS answers."
        )?;
    }
    Ok(())
}

fn describe(mut out: impl Write, plan: &LaunchPlan, policy_only: bool) -> io::Result<()> {
    let command = plan.command();
    let env = command.environment();
    let context = plan.context();
    let fs = plan.policy().filesystem();
    let net = plan.policy().network();
    if policy_only {
        writeln!(out, "Program       (not supplied)")?;
    } else {
        let count = command.command().args().len();
        write!(out, "Program       {:?}", command.command().program())?;
        if count > 0 {
            let noun = if count == 1 { "argument" } else { "arguments" };
            write!(out, " ({count} {noun} hidden)")?;
        }
        writeln!(out)?;
    }
    for root in context.workspace_roots() {
        writeln!(out, "Path base     {root:?}")?;
    }
    if let Some(cwd) = command.working_directory().or(context.current_directory()) {
        writeln!(out, "Directory     {cwd:?}")?;
    }
    writeln!(
        out,
        "Environment   {:?} ({} overrides, {} filters)",
        env.base(),
        env.overrides().len(),
        env.filters().len()
    )?;
    writeln!(out, "Stdin         {:?}", command.stdio().stdin())?;
    writeln!(out, "Stdout        {:?}", command.stdio().stdout())?;
    writeln!(out, "Stderr        {:?}", command.stdio().stderr())?;
    writeln!(out, "Timeout       {:?}", command.timeout_policy())?;
    writeln!(out, "System files  {:?}", plan.system())?;
    writeln!(out, "Temp          {:?}", plan.temp())?;
    #[cfg(target_os = "linux")]
    linux::describe_gui(&mut out, plan.linux_gui())?;
    let approval = plan.approval().mode();
    writeln!(out, "Approval      {approval:?}")?;
    let label = MessageStyle::Info.paint("Network");
    writeln!(
        out,
        "{label}       {:?} (domains {:?}, local {:?})",
        net.mode(),
        net.domain_mode(),
        net.local_network_access()
    )?;
    describe_rules(&mut out, "  ", net.domains(), net.local_network_access())?;
    describe_limits(&mut out, net.network_limits())?;
    let label = MessageStyle::Info.paint("Unix sockets");
    writeln!(out, "{label}  {:?}", net.unix_socket_mode())?;
    for endpoint in net.local_ipc() {
        writeln!(out, "  {:?} {:?}", endpoint.access(), endpoint.endpoint())?;
    }
    #[cfg(target_os = "windows")]
    writeln!(
        out,
        "{}   {:?}",
        MessageStyle::Info.paint("Named pipes"),
        net.windows_named_pipe_mode()
    )?;
    writeln!(
        out,
        "{}    {:?}",
        MessageStyle::Info.paint("Filesystem"),
        fs.mode()
    )?;
    let mut displayed = std::collections::HashSet::new();
    for rule in fs.entries() {
        match rule.target() {
            FilesystemTarget::Scope(selector) => {
                let paths = selector.resolve(context);
                if paths.is_empty() {
                    writeln!(out, "  {:?} {selector:?} (unresolved)", rule.access())?;
                }
                for path in paths {
                    let path = cageforge::normalize_lexical_path(&path).into_owned();
                    if displayed.insert(cageforge::NativePathKey::new(&path)) {
                        let access = fs
                            .access_for_path(&path, context)
                            .map_err(io::Error::other)?;
                        let access = match access {
                            cageforge::FilesystemDecision::Write => {
                                MessageStyle::Attention.paint("Write")
                            }
                            cageforge::FilesystemDecision::Deny => {
                                MessageStyle::Error.paint("Deny")
                            }
                            other => format!("{other:?}"),
                        };
                        writeln!(out, "  {access} {path:?}")?;
                    }
                }
            }
            FilesystemTarget::Glob(pattern) => {
                writeln!(out, "  {:?} glob {:?}", rule.access(), pattern.as_str())?
            }
        }
        for exception in rule.read_only_subpaths() {
            for path in exception.resolve(context) {
                writeln!(out, "    Read only {path:?}")?;
            }
        }
    }
    for path in fs.protected_relative_paths() {
        writeln!(out, "  Protected under writable roots: {path:?}")?;
    }
    Ok(())
}

fn describe_limits(out: &mut impl Write, limits: cageforge::NetworkLimits) -> io::Result<()> {
    if let Some(bytes) = limits.bytes {
        writeln!(out, "  Proxy bytes {bytes}")?;
    }
    if let Some(connections) = limits.connections {
        writeln!(out, "  Connections {connections} at once")?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn inspect_config(
    out: &mut impl Write,
    helpers: Option<cageforge::NativeHelpers>,
) -> Result<cageforge::NativeSandboxConfig, CliError> {
    let helpers = match helpers {
        Some(set) => set,
        None => Cageforge::helpers().resolve()?,
    };
    crate::helpers::show_verified(out, &helpers)?;
    Ok(cageforge::NativeSandboxConfig::new().with_helpers(&helpers)?)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn native_config(
    gateway: cageforge::GatewayConfig,
    helpers: Option<&cageforge::NativeHelpers>,
) -> Result<cageforge::NativeSandboxConfig, CliError> {
    let config = cageforge::NativeSandboxConfig::new().with_network_gateway(gateway);
    if let Some(set) = helpers {
        return Ok(config.with_helpers(set)?);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let config = config.with_helpers(&cageforge::Cageforge::helpers().prepare()?)?;
    Ok(config)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn check(
    plan: &LaunchPlan,
    request: Option<&cageforge::LaunchRequest>,
    requested_network: &[String],
    helpers: Option<&cageforge::NativeHelpers>,
    policy_only: bool,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    if let Some(set) = helpers {
        plan.check_with_helpers(request, set)?;
    } else {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Cageforge::helpers().prepare()?;
        if let Some(request) = request {
            request.check()?;
        } else {
            plan.check()?;
        }
    }
    if let Some(request) = request {
        describe_request(
            presentation.terminal_stdout().lock(),
            request,
            requested_network,
        )?;
    }
    let scope = if policy_only {
        "policy (system program probe)"
    } else {
        "command"
    };
    writeln!(
        presentation.terminal_stdout(),
        "{}: native preparation for {scope}. No workload started or permission granted.",
        MessageStyle::Success.paint("OK")
    )?;
    if policy_only {
        writeln!(
            presentation.terminal_stdout(),
            "Supply -- PROGRAM ARGS to check the final command."
        )?;
    }
    Ok(0)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn doctor_profile(
    explicit: Option<&std::path::Path>,
    name: Option<&str>,
    environment: Option<&std::path::Path>,
) -> Result<(cageforge::ResolvedProfile, Option<std::path::PathBuf>), CliError> {
    // A bare doctor inspects the host, even when a launch config is set in the environment.
    let path = match (explicit, name) {
        (Some(path), _) => path,
        (None, Some(_)) => environment.ok_or(CliError::ProfileRequiresConfig)?,
        (None, None) => {
            let profile = cageforge::Config::from_toml("[profiles.default]")?.resolve("default")?;
            return Ok((profile, None));
        }
    };
    let config = cageforge::Config::from_file_reported(path)?;
    let platform = cageforge::PlatformId::current().map_err(cageforge::PreflightError::from)?;
    let (profile, base) = select_with_base(&config, name, platform)?;
    Ok((profile, Some(base)))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn doctor(
    presentation: &Presentation,
    args: &crate::cli::DoctorArgs,
) -> Result<i32, CliError> {
    let environment = std::env::var_os("CAGEFORGE_CONFIG").map(std::path::PathBuf::from);
    let (profile, base) = doctor_profile(
        args.config.as_deref(),
        args.profile.as_deref(),
        environment.as_deref(),
    )?;
    let helpers = args.helpers.selected()?;
    let mut out = presentation.terminal_stdout().lock();
    writeln!(
        out,
        "Cageforge · {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )?;
    writeln!(out, "System files: {:?}", profile.system())?;
    writeln!(out, "Temp: {:?}", profile.temp())?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = base;
    #[cfg(target_os = "linux")]
    {
        linux::describe_gui(&mut out, profile.policy().linux_gui())?;
        linux::diagnose(&mut out, helpers)?;
    }
    #[cfg(target_os = "macos")]
    macos::diagnose(&mut out, helpers)?;
    #[cfg(target_os = "windows")]
    windows::diagnose(
        &mut out,
        presentation.is_human(),
        &with_backend(profile, args.windows_backend.as_deref())?,
        base.as_deref(),
        args.state_dir.as_deref(),
        helpers,
    )?;
    writeln!(
        out,
        "Backend checks complete. Each launch still requires native policy validation."
    )?;
    Ok(0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn check(
    _: &LaunchPlan,
    _: Option<&cageforge::LaunchRequest>,
    _: &[String],
    _: Option<&cageforge::NativeHelpers>,
    _: bool,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    unsupported_platform(presentation)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn doctor(
    presentation: &Presentation,
    _: &crate::cli::DoctorArgs,
) -> Result<i32, CliError> {
    unsupported_platform(presentation)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn unsupported_platform(_: &Presentation) -> Result<i32, CliError> {
    Err(cageforge::NativeSandboxError::UnsupportedPlatform {
        target_os: std::env::consts::OS,
    }
    .into())
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tests {
    use cageforge::{Config, PlatformId, Sandbox, StdioMode, StdioSpec};
    use clap::Parser;

    // Cover file choice without rescanning installed binaries for each input.
    #[test]
    fn doctor_uses_the_environment_only_for_an_explicit_name_without_a_path() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("profiles.toml");
        let bad = dir.path().join("broken.toml");
        let missing = dir.path().join("missing.toml");
        let unnamed = dir.path().join("unnamed.toml");
        std::fs::write(
            &good,
            "default_profile='tool'\n[profiles.tool]\n[profiles.network]",
        )
        .unwrap();
        std::fs::write(&bad, "invalid").unwrap();
        std::fs::write(&unnamed, "[profiles.network]").unwrap();
        let (host, base) = super::doctor_profile(None, None, Some(&bad)).unwrap();
        assert!(host.source_context().config_path().is_none() && base.is_none());
        for (file, name, env, expected, source) in [
            (Some(&good), None, &bad, "tool", &good),
            (Some(&good), Some("network"), &bad, "network", &good),
            (None, Some("network"), &unnamed, "network", &unnamed),
        ] {
            let (selected, base) =
                super::doctor_profile(file.map(|p| p.as_path()), name, Some(env)).unwrap();
            assert_eq!(selected.source_context().profile(), expected);
            assert_eq!(
                selected.source_context().config_path(),
                Some(source.as_path())
            );
            assert_eq!(base.as_deref(), Some(dir.path()));
        }
        for (path, name, env, code) in [
            (None, Some("network"), None, "cli_usage_error"),
            (
                None,
                Some("network"),
                Some(&missing),
                "config_file_unreadable",
            ),
            (None, Some("network"), Some(&bad), "invalid_toml"),
            (Some(&bad), None, Some(&good), "invalid_toml"),
            (Some(&missing), None, Some(&good), "config_file_unreadable"),
            (Some(&unnamed), None, Some(&good), "missing_default_profile"),
            (Some(&unnamed), Some("tool"), Some(&good), "unknown_profile"),
        ] {
            let error =
                super::doctor_profile(path.map(|p| p.as_path()), name, env.map(|p| p.as_path()))
                    .unwrap_err();
            assert_eq!(error.diagnostic_report().code, code);
        }
    }

    // Exercise the same formatter as explain without launching a CLI process
    // for every platform, source and replacement argv.
    #[test]
    fn stream_matrix_matches_toml_inline_and_replaced_commands() {
        use StdioMode::{Inherit, Null, Pipe};
        let base = std::env::current_dir().unwrap();
        let modes = [("inherit", Inherit), ("pipe", Pipe), ("null", Null)];
        let mut total = 0;
        for (input, stdin) in modes {
            for (out, stdout) in modes {
                for (err, stderr) in modes {
                    let expected = StdioSpec::new(stdin, stdout, stderr);
                    let parsed = crate::Cli::try_parse_from([
                        "cageforge-cli",
                        "explain",
                        "--stdin",
                        input,
                        "--stdout",
                        out,
                        "--stderr",
                        err,
                        "--",
                        "replacement",
                    ])
                    .unwrap();
                    let crate::Command::Explain(args) = parsed.command else {
                        unreachable!()
                    };
                    let config = Config::from_toml(&format!(
                        "[profiles.tool.command]\nprogram='source'\n[profiles.tool.command.stdio]\nstdin='{input}'\nstdout='{out}'\nstderr='{err}'"
                    )).unwrap();
                    for os in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
                        let template = config.resolve_for_platform("tool", os).unwrap();
                        let flags = args
                            .policy
                            .resolve(&base, os, Some("replacement".as_ref()))
                            .unwrap();
                        let bound = Sandbox::from_profile(&template, &base, None).unwrap();
                        let inline = Sandbox::from_profile(&flags, &base, None).unwrap();
                        for command in [
                            bound.template_command().unwrap(),
                            bound.command("replacement"),
                            inline.command(&args.command[0]),
                        ] {
                            let plan = command.plan().unwrap().terminal();
                            assert_eq!(plan.command().stdio(), expected);
                            let mut bytes = Vec::new();
                            super::describe(&mut bytes, &plan, false).unwrap();
                            let text = String::from_utf8(bytes).unwrap();
                            for (key, value) in
                                [("Stdin", stdin), ("Stdout", stdout), ("Stderr", stderr)]
                            {
                                assert!(
                                    text.lines().any(|l| l
                                        .strip_prefix(key)
                                        .is_some_and(|s| s.trim() == format!("{value:?}"))),
                                    "{text}"
                                );
                            }
                        }
                    }
                    total += 1;
                }
            }
        }
        assert_eq!(total, 27);
    }
}
