// SPDX-License-Identifier: Apache-2.0

//! Read-only CLI operations. Preparation never spawns the requested program,
//! opens a permission store or asks for approval.

mod ceilings;

#[cfg(target_os = "linux")]
mod host {
    use super::{CliError, MessageStyle, probe_program};
    use cageforge::{
        Backend, BackendRequest, BubblewrapOrigin, Config, LinuxBackend, ResourceDirectorySource,
        Sandbox,
    };
    use std::io::Write;

    pub(super) fn diagnose(
        out: &mut impl Write,
        helpers: Option<cageforge::NativeHelpers>,
    ) -> Result<(), CliError> {
        // The version is useful even before the user prepares the helpers.
        write_abi(out, landlock_abi())?;
        let backend = LinuxBackend::new(super::inspect_config(out, helpers)?)?;
        writeln!(
            out,
            "Bubblewrap and user namespaces: {}",
            MessageStyle::Success.paint("OK"),
        )?;
        let selected = backend.bubblewrap_path();
        match backend.bubblewrap_origin() {
            BubblewrapOrigin::System => {
                writeln!(out, "  System bwrap: selected ({selected:?})")?;
                if let ResourceDirectorySource::Explicit(dir) =
                    backend.config().resource_directory_source()
                {
                    writeln!(
                        out,
                        "  Embedded bwrap: SHA-256 verified ({:?})",
                        dir.join("bwrap")
                    )?;
                }
            }
            BubblewrapOrigin::Bundled => {
                if let Some(path) = backend.rejected_system_bubblewrap_path() {
                    writeln!(out, "  System bwrap: compatibility check failed ({path:?})")?;
                } else {
                    writeln!(out, "  System bwrap: no usable executable on PATH")?;
                }
                writeln!(out, "  Embedded bwrap: selected ({selected:?})")?;
            }
            BubblewrapOrigin::Explicit => writeln!(out, "  Custom bwrap: selected ({selected:?})")?,
        }
        writeln!(
            out,
            "Native helper: {} ({:?})",
            MessageStyle::Success.paint("OK"),
            backend.hardening_helper_path()
        )?;
        let actions = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")?;
        writeln!(out, "Seccomp actions: {}", actions.trim())?;
        // Test both policies through the backend. A version number cannot
        // establish support for a specific right, including on backports.
        let config = Config::from_toml(include_str!("../assets/linux-doctor.toml"))?;
        let cwd = std::env::current_dir()?;
        // Probe the very helper paths printed above, even for a custom installation.
        let check = |name| -> Result<_, CliError> {
            let profile = config.resolve_for_platform(name, cageforge::PlatformId::Linux)?;
            let plan = Sandbox::from_profile(&profile, &cwd, None)?
                .command(probe_program()?)
                .plan()?;
            let policy = plan.effective_policy()?;
            Ok(backend
                .check_session_policy(BackendRequest::new(plan.command(), &policy), plan.context()))
        };
        check("offline")??;
        offline_report(out, check("probe")?)
    }

    // Linux UAPI on the two supported LP64 targets (asm-generic and x86-64).
    // The CLI only reads the version. All enforcement stays in cageforge-linux.
    #[cfg(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[allow(unsafe_code)]
    fn landlock_abi() -> Option<u32> {
        use std::ffi::c_long;
        const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
        const LANDLOCK_CREATE_RULESET_VERSION: c_long = 1;
        unsafe extern "C" {
            fn syscall(number: c_long, ...) -> c_long;
        }
        // SAFETY: the version query takes a null attribute and size zero. The kernel
        // returns the ABI number or an error, never a ruleset descriptor.
        let result = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<u8>(),
                0_usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        u32::try_from(result).ok().filter(|abi| *abi > 0)
    }

    #[cfg(not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn landlock_abi() -> Option<u32> {
        None
    }

    fn write_abi(out: &mut impl Write, abi: Option<u32>) -> std::io::Result<()> {
        match abi {
            Some(version) => writeln!(out, "Landlock ABI: {version}"),
            None => writeln!(out, "Landlock ABI: unavailable"),
        }
    }

    fn offline_report(
        out: &mut impl Write,
        sockets: Result<(), cageforge::SandboxExecutionError>,
    ) -> Result<(), CliError> {
        let available = MessageStyle::Success.paint("available");
        writeln!(out, "Offline networking (IP blocked): {available}")?;
        if let Err(error) = sockets {
            if !matches!(&error, cageforge::SandboxExecutionError::Prepare { source }
                if matches!(source.downcast_ref::<cageforge::LinuxBackendError>(),
                    Some(cageforge::LinuxBackendError::OfflineUnixSocketUnavailable { .. })))
            {
                return Err(error.into());
            }
            let report = cageforge::native_diagnostic_report(&error);
            writeln!(
                out,
                "Offline Unix sockets (optional): {}",
                MessageStyle::Attention.paint("unavailable")
            )?;
            writeln!(out, "  {}", report.message)?;
        } else {
            writeln!(out, "Offline Unix sockets (optional): {available}")?;
            writeln!(out, "  Socket enforcement: Landlock (RESOLVE_UNIX)")?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cageforge::{LinuxBackendError, SandboxExecutionError};
        use std::io;

        #[test]
        fn offline_capabilities() {
            let mut text = Vec::new();
            for (abi, supported) in [
                (Some(6), false),
                (Some(9), true),
                (None, false),
                (Some(6), true),
                (Some(11), false),
            ] {
                let result = if supported {
                    Ok(())
                } else {
                    Err(SandboxExecutionError::Prepare {
                        source: Box::new(LinuxBackendError::OfflineUnixSocketUnavailable {
                            source: io::ErrorKind::Unsupported.into(),
                        }),
                    })
                };
                write_abi(&mut text, abi).unwrap();
                offline_report(&mut anstream::StripStream::new(&mut text), result).unwrap();
                text.push(b'\n');
            }
            insta::assert_snapshot!(String::from_utf8(text).unwrap());
        }

        #[test]
        fn unrelated_prepare_errors_fail_doctor() {
            let error = SandboxExecutionError::Prepare {
                source: Box::new(io::Error::other("unexpected prepare failure")),
            };
            assert!(offline_report(&mut io::sink(), Err(error)).is_err());
        }
    }
}

#[cfg(target_os = "macos")]
mod host {
    use super::{CliError, MessageStyle};
    use cageforge::MacosBackend;
    use std::io::Write;

    pub(super) fn diagnose(
        out: &mut impl Write,
        helpers: Option<cageforge::NativeHelpers>,
    ) -> Result<(), CliError> {
        MacosBackend::new(super::inspect_config(out, helpers)?)?;
        writeln!(
            out,
            "Seatbelt and process identity: {}",
            MessageStyle::Success.paint("OK")
        )?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod host {
    use super::{CliError, MessageStyle};
    use cageforge::{Cageforge, HelperStatus, WindowsBackend, WindowsSetup, WindowsSetupDetails};
    use std::io::Write;

    pub(super) fn diagnose(
        out: &mut impl Write,
        human: bool,
        mode: cageforge::WindowsBackendMode,
        has_globs: bool,
        state_dir: Option<&std::path::Path>,
        helpers: Option<cageforge::NativeHelpers>,
    ) -> Result<(), CliError> {
        writeln!(out, "Requested backend: {mode:?}")?;
        let support = WindowsBackend::probe_mxc_support();
        match &support {
            Ok(status) => writeln!(
                out,
                "MXC: {}",
                status.legacy_reason().unwrap_or("available")
            )?,
            Err(_) => writeln!(out, "MXC: capability check failed")?,
        }
        let selected = if mode == cageforge::WindowsBackendMode::Acl {
            Ok(mode)
        } else {
            support.and_then(|s| s.select(mode))
        };
        if let Ok(selected) = &selected {
            writeln!(out, "Selected backend: {selected:?}")?;
        }
        // An installed pair can work without a local cache. Inspect both,
        // without opening a launch backend or running journal recovery.
        let installation = WindowsSetup::new(crate::maintenance::setup_config(
            state_dir,
            helpers.as_ref(),
        )?);
        let setup = installation
            .status()
            .and_then(WindowsSetupDetails::try_from);
        let offer_mxc = matches!(selected, Ok(cageforge::WindowsBackendMode::Mxc)) && !has_globs;
        if let Err(cageforge::WindowsSetupError::LegacyAcl) = &setup {
            writeln!(out, "Windows setup: legacy ACL installation")?;
            if human && state_dir.is_none() && helpers.is_none() {
                writeln!(
                    out,
                    "{}",
                    crate::helper_advice::legacy_setup_hint(offer_mxc)
                )?;
            }
        }
        let cache = match helpers {
            Some(set) => Ok(HelperStatus::Verified(set)),
            None => Cageforge::helpers().status(),
        };
        match &cache {
            Ok(HelperStatus::Verified(set)) => crate::helpers::show_verified(out, set)?,
            Ok(HelperStatus::Missing(_)) => {
                writeln!(out, "Optional helper cache: missing")?;
                if human {
                    writeln!(
                        out,
                        "{}",
                        crate::helper_advice::missing_hint(
                            false,
                            crate::helper_advice::preparation_command().as_deref()
                        )
                    )?;
                }
            }
            Err(_) => writeln!(out, "Helper cache: verification failed")?,
        }
        use cageforge::WindowsSetupError;
        match &setup {
            Ok(details) => {
                crate::maintenance::installed(out, &installation, details.backends())?;
                writeln!(
                    out,
                    "Windows setup and pinned runner resources: {}",
                    MessageStyle::Success.paint("OK")
                )?;
            }
            Err(WindowsSetupError::LegacyAcl) => {} // Already explained above.
            Err(WindowsSetupError::Missing { .. }) => writeln!(out, "Windows setup: missing")?,
            Err(_) => writeln!(out, "Windows setup: verification failed")?,
        }
        // Finish the report before propagating a helper or installation error.
        out.flush()?;
        cache?;
        if selected? == cageforge::WindowsBackendMode::Acl {
            if !setup?.backends().includes_acl() {
                return Err(WindowsSetupError::BackendMissing { backend: "acl" }.into());
            }
        } else {
            if let Err(error) = setup
                && !matches!(
                    error,
                    WindowsSetupError::Missing { .. } | WindowsSetupError::LegacyAcl
                )
            {
                return Err(error.into());
            }
            if has_globs {
                return Err(cageforge::WindowsBackendError::MxcGlobUnsupported.into());
            }
        }
        match WindowsBackend::probe_proxy_support() {
            Ok(()) => writeln!(
                out,
                "PSEC proxy support (optional): {}",
                MessageStyle::Success.paint("available")
            )?,
            Err(e) => writeln!(
                out,
                "PSEC proxy support (optional): {}\n  {e}",
                MessageStyle::Attention.paint("unavailable")
            )?,
        }
        Ok(())
    }
}

use std::ffi::OsString;
use std::io::{self, Write};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use cageforge::Cageforge;
use cageforge::{CONFIG_TEMPLATES, FilesystemTarget, LaunchPlan};

use crate::presentation::{MessageStyle, Presentation};
use crate::{CliError, ProfileCommand};

fn template(name: &str) -> Result<(&'static str, &'static str), CliError> {
    CONFIG_TEMPLATES
        .iter()
        .copied()
        .find(|(key, _)| *key == name)
        .ok_or(CliError::UnknownTemplate)
}

fn template_description(document: &str) -> Result<String, CliError> {
    let config = cageforge::Config::from_toml(document)?;
    let profile = config.resolve_default()?;
    Ok(profile.description().unwrap_or_default().to_owned())
}

pub(crate) fn profile(
    command: Option<ProfileCommand>,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let mut out = presentation.terminal_stdout().lock();
    match command.unwrap_or(ProfileCommand::List) {
        ProfileCommand::List => {
            for (name, document) in CONFIG_TEMPLATES {
                let description = template_description(document)?;
                writeln!(
                    out,
                    "{} {}",
                    MessageStyle::Info.paint(&format!("{name:<16}")),
                    description
                )?;
            }
        }
        ProfileCommand::Show { name } => {
            let (name, document) = template(&name)?;
            let description = template_description(document)?;
            writeln!(
                out,
                "{} · {}\n\n{}",
                MessageStyle::Info.paint(name),
                description,
                document
            )?;
        }
        ProfileCommand::Export { name } => write!(out, "{}", template(&name)?.1)?,
    }
    Ok(0)
}

/// A selected file is authoritative even when it contains no matching profile.
pub(crate) fn document(
    path: Option<&std::path::Path>,
    name: Option<&str>,
) -> Result<cageforge::Config, CliError> {
    if let Some(path) = path {
        return Ok(cageforge::Config::from_file_reported(path)?);
    }
    let (_, document) = template(name.ok_or(CliError::InvalidOptions)?)?;
    Ok(cageforge::Config::from_toml(document)?)
}

pub(crate) fn select(
    config: &cageforge::Config,
    name: Option<&str>,
    platform: cageforge::PlatformId,
) -> Result<cageforge::ResolvedProfile, CliError> {
    let resolved = match (config.base_directory(), name) {
        (Some(_), Some(name)) => config.resolve_for_platform(name, platform),
        _ => config.resolve_default_for_platform(platform),
    };
    resolved.map_err(|error| config.report_error(error).into())
}

#[cfg(target_os = "windows")]
pub(crate) fn backend_mode(value: &str) -> Result<cageforge::WindowsBackendMode, CliError> {
    cageforge::WindowsBackendMode::named(value).ok_or(CliError::InvalidOptions)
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
    #[cfg(not(target_os = "windows"))]
    {
        Ok("/bin/echo".into())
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
    policy_only: bool,
    source: Option<&cageforge::ResolvedProfile>,
    template_name: Option<&str>,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let mut out = presentation.terminal_stdout().lock();
    let label = MessageStyle::Info.paint("Source");
    if let Some(profile) = source {
        let source = profile.source_context();
        if let Some(name) = template_name {
            write!(
                out,
                "{label}        Built-in {name:?}, TOML profile {:?}",
                source.profile()
            )?;
        } else {
            write!(out, "{label}        TOML profile {:?}", source.profile())?;
        }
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
        cageforge::WindowsBackend::select_mode(plan.windows_backend())?,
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
        describe_request(&mut out, request)?;
    }
    Ok(0)
}

pub(crate) fn describe_request(
    mut out: impl Write,
    request: &cageforge::LaunchRequest,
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
    for d in net.domains() {
        writeln!(out, "  {:?} {:?}", d.access(), d.pattern())?;
    }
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
    for path in context.executable_roots() {
        writeln!(out, "  Executable root {path:?}")?;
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
        describe_request(presentation.terminal_stdout().lock(), request)?;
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
pub(crate) fn doctor(
    presentation: &Presentation,
    args: &crate::cli::DoctorArgs,
) -> Result<i32, CliError> {
    let from_env = args
        .profile
        .as_ref()
        .and_then(|_| std::env::var_os("CAGEFORGE_CONFIG"));
    let file = args
        .config
        .as_deref()
        .or_else(|| from_env.as_deref().map(std::path::Path::new));
    let profile = if file.is_some() || args.profile.is_some() {
        let config = document(file, args.profile.as_deref())?;
        let platform = cageforge::PlatformId::current().map_err(cageforge::PreflightError::from)?;
        select(&config, args.profile.as_deref(), platform)?
    } else {
        cageforge::Config::from_toml("[profiles.default]")?.resolve("default")?
    };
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
    host::diagnose(&mut out, helpers)?;
    #[cfg(target_os = "windows")]
    host::diagnose(
        &mut out,
        presentation.is_human(),
        args.windows_backend
            .as_deref()
            .map(backend_mode)
            .transpose()?
            .unwrap_or(profile.windows_backend()),
        profile
            .policy()
            .filesystem()
            .entries()
            .iter()
            .any(|rule| matches!(rule.target(), FilesystemTarget::Glob(_))),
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

    // Exercise the same formatter as explain without launching a CLI process
    // for every platform, source and replacement argv.
    #[test]
    fn stream_matrix_matches_toml_inline_and_replaced_commands() {
        use StdioMode::{Inherit, Null, Pipe};
        let base = std::env::current_dir().unwrap();
        let modes = [("inherit", Inherit), ("pipe", Pipe), ("null", Null)];
        let mut total = 0;
        let mut mxc = 0;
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
                    let inherited = [stdin, stdout, stderr]
                        .into_iter()
                        .filter(|m| *m == Inherit)
                        .count();
                    let result = crate::streams::check_mxc(expected);
                    total += 1;
                    if matches!(inherited, 0 | 3) {
                        result.unwrap();
                        mxc += 1;
                    } else {
                        let report = result.unwrap_err().diagnostic_report();
                        assert_eq!(report.code, "windows_mxc_streams_unsupported");
                        assert!(report.message.contains(&format!("{input} / {out} / {err}")));
                    }
                }
            }
        }
        assert_eq!((total, mxc, total - mxc), (27, 9, 18));
    }
}
