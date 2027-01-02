// SPDX-License-Identifier: Apache-2.0

//! Inspect the local Linux kernel and the selected Bubblewrap launcher.

use super::{CliError, MessageStyle, probe_program};
use cageforge::{
    Backend, BackendRequest, BubblewrapOrigin, Config, LinuxBackend, LinuxGuiMode,
    ResourceDirectorySource, Sandbox,
};
use std::io::Write;

pub(super) fn describe_gui(out: &mut impl Write, mode: LinuxGuiMode) -> std::io::Result<()> {
    let protocols = match mode {
        LinuxGuiMode::Disabled => return writeln!(out, "Private display  disabled"),
        LinuxGuiMode::Auto => "Wayland and X11 where available",
        LinuxGuiMode::X11 => "X11 only",
        LinuxGuiMode::Wayland => "Wayland only",
    };
    writeln!(out, "Private display  {} ({protocols})", mode.as_str())?;
    writeln!(
        out,
        "  Offline, software rendering. No host clipboard, session bus or GPU."
    )
}

pub(super) fn diagnose(
    out: &mut impl Write,
    helpers: Option<cageforge::NativeHelpers>,
) -> Result<(), CliError> {
    writeln!(
        out,
        "Optional private display: local desktop, SDL2, XKB data and software rendering.\n\
         Kernel requirements: seccomp tracing, ptrace, PIDFD_THREAD and pidfd_getfd.\n\
         Private Wayland requires libxkbcommon. Private X11 requires Xvfb and xkbcomp."
    )?;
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
    let config = Config::from_toml(include_str!("../../assets/linux-doctor.toml"))?;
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
