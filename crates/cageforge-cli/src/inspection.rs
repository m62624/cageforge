// SPDX-License-Identifier: Apache-2.0

//! Read-only CLI operations. Preparation never spawns the requested program,
//! opens a permission store or asks for approval.

#[cfg(target_os = "linux")]
mod host {
    use super::{CliError, native_config, probe_program};
    use cageforge::{Config, GatewayConfig, LinuxBackend, SandboxRuntime};
    use std::io::Write;

    pub(super) fn backend(gateway: GatewayConfig) -> Result<LinuxBackend, CliError> {
        Ok(LinuxBackend::new(native_config(gateway)?)?)
    }

    pub(super) fn diagnose(out: &mut impl Write) -> Result<(), CliError> {
        let backend = backend(GatewayConfig::default())?;
        writeln!(
            out,
            "Bubblewrap and user namespaces: OK ({:?})",
            backend.bubblewrap_path()
        )?;
        writeln!(
            out,
            "Native helper: OK ({:?})",
            backend.hardening_helper_path()
        )?;
        let actions = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")?;
        writeln!(out, "Seccomp actions: {}", actions.trim())?;
        // Preparation probes the actual Landlock socket right, even on a backport.
        let profile = Config::from_toml(
            r#"
            [profiles.probe]
            workspace_roots = { "." = true }
            [profiles.probe.filesystem]
            mode = "restricted"
            rules = [{target="minimal",access="read"}, {target="workspace-root",access="read"}]
            [profiles.probe.network]
            mode="disabled"
            [profiles.probe.platforms.linux.local_ipc]
            unix_sockets=["/run/cageforge-doctor.sock"]
        "#,
        )?
        .resolve_for_platform("probe", cageforge::PlatformId::Linux)?;
        let runtime = SandboxRuntime::from_profile(&profile, &std::env::current_dir()?, None)?;
        let support = runtime.plan(vec![probe_program()?])?.check(&backend);
        match support {
            Ok(()) => writeln!(out, "Landlock ABI 9 offline socket support: available")?,
            Err(e) => writeln!(out, "Optional offline socket support unavailable: {e}")?,
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod host {
    use super::{CliError, native_config};
    use cageforge::{GatewayConfig, MacosBackend};
    use std::io::Write;

    pub(super) fn backend(gateway: GatewayConfig) -> Result<MacosBackend, CliError> {
        Ok(MacosBackend::new(native_config(gateway)?)?)
    }

    pub(super) fn diagnose(out: &mut impl Write) -> Result<(), CliError> {
        backend(GatewayConfig::default())?;
        writeln!(out, "Seatbelt and process identity: OK")?;
        writeln!(
            out,
            "Embedded launch helper: {:?}",
            std::env::current_exe()?
        )?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod host {
    use super::{CliError, native_config, probe_program};
    use cageforge::{Cageforge, GatewayConfig, WindowsBackend};
    use std::io::Write;

    pub(super) fn backend(gateway: GatewayConfig) -> Result<WindowsBackend, CliError> {
        Ok(WindowsBackend::new(native_config(gateway)?)?)
    }

    pub(super) fn diagnose(out: &mut impl Write) -> Result<(), CliError> {
        let backend = backend(GatewayConfig::default())?;
        writeln!(out, "Windows setup and pinned runner resources: OK")?;
        // Check capability availability without creating or launching any workload.
        let runtime = Cageforge::builder()
            .windows_os_pipes()
            .windows_os_sockets()
            .net("example.com:443")
            .build()?;
        match runtime.plan(vec![probe_program()?])?.check(&backend) {
            Ok(()) => writeln!(out, "PSEC proxy preparation: available")?,
            Err(e) => writeln!(out, "PSEC proxy preparation unavailable: {e}")?,
        }
        Ok(())
    }
}

use std::ffi::OsString;
use std::io::{self, Write};

use cageforge::{Cageforge, FilesystemTarget, LaunchPlan, Preset, SandboxRuntime};

use crate::{CliError, ProfileCommand, RunArgs};

fn preset(name: &str) -> Result<Preset, CliError> {
    Preset::ALL
        .into_iter()
        .find(|item| item.name() == name)
        .ok_or(CliError::InvalidOptions)
}

pub(crate) fn profile(command: ProfileCommand) -> Result<i32, CliError> {
    let mut out = io::stdout().lock();
    match command {
        ProfileCommand::List => {
            for item in Preset::ALL {
                writeln!(out, "{:<12} {}", item.name(), item.description())?;
            }
        }
        ProfileCommand::Show { name } => {
            let item = preset(&name)?;
            writeln!(
                out,
                "{} · {}\n\n{}",
                item.name(),
                item.description(),
                item.toml()
            )?;
        }
        ProfileCommand::Export { name } => write!(out, "{}", preset(&name)?.toml())?,
    }
    Ok(0)
}

pub(crate) fn has_overrides(args: &RunArgs) -> bool {
    #[cfg(target_os = "windows")]
    if args.windows_os_pipes || args.windows_os_sockets {
        return true;
    }
    args.preset.is_some()
        || !args.read.is_empty()
        || !args.write.is_empty()
        || !args.net.is_empty()
        || !args.env.is_empty()
}

pub(crate) fn builtin(args: &RunArgs) -> Result<SandboxRuntime, CliError> {
    let selected = preset(args.preset.as_deref().unwrap_or("read-only"))?;
    let mut builder = Cageforge::builder().preset(selected);
    for path in &args.read {
        builder = builder.read(path);
    }
    for path in &args.write {
        builder = builder.write(path);
    }
    for domain in &args.net {
        builder = builder.net(domain);
    }
    for value in &args.env {
        let (k, v) = value.split_once('=').ok_or(CliError::InvalidOptions)?;
        builder = builder.env(k, v);
    }
    #[cfg(target_os = "windows")]
    {
        if args.windows_os_pipes {
            builder = builder.windows_os_pipes();
        }
        if args.windows_os_sockets {
            builder = builder.windows_os_sockets();
        }
    }
    Ok(builder.build()?)
}

pub(crate) fn probe_program() -> Result<OsString, CliError> {
    #[cfg(target_os = "windows")]
    {
        Ok(
            crate::execution::platform_minimal_root(&std::env::current_dir()?)?
                .join("cmd.exe")
                .into_os_string(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok("/bin/echo".into())
    }
}

pub(crate) fn explain(plan: &LaunchPlan, policy_only: bool) -> Result<i32, CliError> {
    let out = io::stdout().lock();
    describe(out, plan, policy_only)?;
    Ok(0)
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
        let noun = if count == 1 { "argument" } else { "arguments" };
        writeln!(
            out,
            "Program       {:?} ({count} {noun} hidden)",
            command.command().program()
        )?;
    }
    for root in context.workspace_roots() {
        writeln!(out, "Workspace     {root:?}")?;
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
    writeln!(out, "Approval      {:?}", plan.approval().mode())?;
    writeln!(
        out,
        "Network       {:?} (domains {:?}, local {:?})",
        net.mode(),
        net.domain_mode(),
        net.local_network_access()
    )?;
    for d in net.domains() {
        writeln!(out, "  {:?} {:?}", d.access(), d.pattern())?;
    }
    writeln!(out, "Unix sockets  {:?}", net.unix_socket_mode())?;
    for endpoint in net.local_ipc() {
        writeln!(out, "  {:?} {:?}", endpoint.access(), endpoint.endpoint())?;
    }
    #[cfg(target_os = "windows")]
    writeln!(out, "Named pipes   {:?}", net.windows_named_pipe_mode())?;
    writeln!(out, "Filesystem    {:?}", fs.mode())?;
    let mut displayed = Vec::new();
    for rule in fs.entries() {
        match rule.target() {
            FilesystemTarget::Scope(selector) => {
                let paths = selector.resolve(context);
                if paths.is_empty() {
                    writeln!(out, "  {:?} {selector:?} (unresolved)", rule.access())?;
                }
                for path in paths {
                    let path = cageforge::normalize_lexical_path(&path).into_owned();
                    if !displayed
                        .iter()
                        .any(|other: &std::path::PathBuf| cageforge::paths_equal(other, &path))
                    {
                        let access = fs
                            .access_for_path(&path, context)
                            .map_err(io::Error::other)?;
                        writeln!(out, "  {access:?} {path:?}")?;
                        displayed.push(path);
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
    for path in context.executable_roots() {
        writeln!(out, "  Executable root {path:?}")?;
    }
    writeln!(
        out,
        "Policy preview only. Native checks and approval still apply."
    )
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn native_config(
    gateway: cageforge::GatewayConfig,
) -> Result<cageforge::NativeSandboxConfig, CliError> {
    let config = cageforge::NativeSandboxConfig::new().with_network_gateway(gateway);
    #[cfg(target_os = "linux")]
    let config = config.with_hardening_helper_path(std::env::current_exe()?);
    #[cfg(target_os = "macos")]
    let config = config.with_helper_executable(std::env::current_exe()?)?;
    Ok(config)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn check(plan: &LaunchPlan, policy_only: bool) -> Result<i32, CliError> {
    let backend = host::backend(plan.gateway().clone())?;
    plan.check(&backend)?;
    let scope = if policy_only {
        "policy (system program probe)"
    } else {
        "command"
    };
    writeln!(
        io::stdout().lock(),
        "OK: native preparation for {scope}. No workload started or permission granted."
    )?;
    Ok(0)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn doctor() -> Result<i32, CliError> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Cageforge · {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )?;
    host::diagnose(&mut out)?;
    writeln!(
        out,
        "Backend checks complete. Each launch still requires native policy validation."
    )?;
    Ok(0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn check(_: &LaunchPlan, _: bool) -> Result<i32, CliError> {
    doctor()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn doctor() -> Result<i32, CliError> {
    Err(cageforge::NativeSandboxError::UnsupportedPlatform {
        target_os: std::env::consts::OS,
    }
    .into())
}
