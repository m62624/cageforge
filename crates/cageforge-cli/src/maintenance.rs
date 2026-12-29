// SPDX-License-Identifier: Apache-2.0

//! Windows setup reports and explicit edits. The facade resolves the owner
//! directory, validates all settings together and handles concurrent writers.

use std::io::{self, Write};
use std::path::Path;

#[cfg(target_os = "windows")]
use cageforge::{
    WindowsMaintenanceStatus, WindowsSetup, WindowsSetupConfig, WindowsSetupError,
    WindowsSetupTarget,
};

#[cfg(target_os = "windows")]
use crate::{CliError, MaintenanceArgs};

#[cfg(target_os = "windows")]
pub(crate) fn setup_config(
    state_dir: Option<&Path>,
    helpers: Option<&cageforge::NativeHelpers>,
) -> Result<WindowsSetupConfig, CliError> {
    let config = WindowsSetupConfig::new();
    let config = match helpers {
        Some(set) => config.with_helpers(set)?,
        None => config,
    };
    Ok(match state_dir {
        Some(path) => config.with_state_directory(path)?,
        None => config,
    })
}

#[cfg(target_os = "windows")]
pub(crate) fn installed(
    out: &mut impl Write,
    setup: &WindowsSetup,
    backends: WindowsSetupTarget,
) -> Result<(), CliError> {
    writeln!(out, "Installed backends: {backends:?}")?;
    if backends.includes_acl() {
        let status = setup.maintenance()?;
        writeln!(out)?;
        summary(out, &status)?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn configure(
    out: &mut impl Write,
    setup: &WindowsSetup,
    args: MaintenanceArgs,
) -> Result<(), CliError> {
    let mut status = setup.maintenance()?;
    if args != MaintenanceArgs::default() {
        // A malformed file has no reliable starting point for a partial edit.
        if let Some(issue) = status.issue() {
            return Err(WindowsSetupError::MaintenanceInvalid {
                detail: issue.to_owned(),
            }
            .into());
        }
        // Carry the version read by this command through every change. A concurrent
        // edit must be reported to the user, never retried against new values.
        let mut settings = status.settings().clone();
        if let Some(value) = args.enabled {
            settings = settings.with_enabled(value);
        }
        if let Some(value) = args.check_interval_hours {
            settings = settings.with_check_interval_hours(value);
        }
        if let Some(value) = args.unused_days {
            settings = settings.with_unused_days(value);
        }
        if let Some(value) = args.max_database_mib {
            settings = settings.with_max_database_mib(value);
        }
        if let Some(value) = args.target_database_mib {
            settings = settings.with_target_database_mib(value);
        }
        if let Some(value) = args.idle_seconds {
            settings = settings.with_idle_seconds(value);
        }
        status = setup.update_maintenance(settings)?;
    }
    details(out, &status)?;
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn stats(out: &mut impl Write, setup: &WindowsSetup) -> Result<(), CliError> {
    let stats = setup.stats()?;
    inventory(
        out,
        stats.database_bytes,
        stats.objects,
        stats.projects.len(),
    )?;
    match setup.maintenance() {
        Ok(status) => {
            writeln!(out)?;
            details(out, &status)?;
        }
        Err(WindowsSetupError::BackendMissing { backend: "acl" }) => {}
        Err(error) => return Err(error.into()),
    }
    if stats.unassigned {
        writeln!(
            out,
            "Imported permissions require full cleanup. Review with cageforge-cli setup prune --all --dry-run."
        )?;
    }
    for item in stats.projects {
        writeln!(
            out,
            "{}  {} profiles  {:?}",
            item.id, item.profiles, item.root
        )?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn summary(out: &mut impl Write, status: &WindowsMaintenanceStatus) -> io::Result<()> {
    header(
        out,
        status.path(),
        status.settings().enabled(),
        status.uses_defaults(),
        status.issue(),
    )
}

#[cfg(target_os = "windows")]
fn details(out: &mut impl Write, status: &WindowsMaintenanceStatus) -> io::Result<()> {
    summary(out, status)?;
    if status.issue().is_none() {
        let settings = status.settings();
        limits(
            out,
            settings.check_interval_hours(),
            settings.unused_days(),
            settings.max_database_mib(),
            settings.target_database_mib(),
            settings.idle_seconds(),
        )?;
    }
    let last = status.last_cleanup_unix_seconds().map(cleanup_time);
    history(out, last.as_deref(), status.deferred_records())
}

fn header(
    out: &mut impl Write,
    path: &Path,
    enabled: bool,
    defaults: bool,
    issue: Option<&str>,
) -> io::Result<()> {
    if let Some(issue) = issue {
        writeln!(out, "ACL maintenance: Paused\n\n{issue}\n")?;
    } else {
        let state = if enabled { "Enabled" } else { "Disabled" };
        let source = if defaults { " (defaults)" } else { "" };
        writeln!(out, "ACL maintenance: {state}{source}")?;
    }
    writeln!(out, "Settings: {}", path.display())
}

fn limits(
    out: &mut impl Write,
    hours: u32,
    days: u32,
    max_mib: u32,
    target_mib: u32,
    seconds: u32,
) -> io::Result<()> {
    let plural = |n| if n == 1 { "" } else { "s" };
    writeln!(out, "Check interval      {hours} hour{}", plural(hours))?;
    writeln!(out, "Unused permissions  {days} day{}", plural(days))?;
    writeln!(out, "Database limit      {max_mib} MiB")?;
    writeln!(out, "Cleanup target      {target_mib} MiB")?;
    writeln!(
        out,
        "Idle time           {seconds} second{}",
        plural(seconds)
    )
}

fn history(out: &mut impl Write, last: Option<&str>, deferred: u64) -> io::Result<()> {
    writeln!(out, "Last cleanup        {}", last.unwrap_or("Never"))?;
    writeln!(out, "Deferred records    {}", count(deferred))
}

fn inventory(out: &mut impl Write, bytes: u64, objects: usize, projects: usize) -> io::Result<()> {
    const MIB: u64 = 1024 * 1024;
    let size = if bytes < MIB {
        format!("{} bytes", count(bytes))
    } else if bytes.is_multiple_of(MIB) {
        format!("{} MiB", count(bytes / MIB))
    } else {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    };
    writeln!(out, "Database size       {size}")?;
    writeln!(out, "Managed objects     {}", count(objects))?;
    writeln!(out, "Projects            {}", count(projects))
}

fn count(value: impl ToString) -> String {
    let mut digits = value.to_string();
    let mut index = digits.len();
    while index > 3 {
        index -= 3;
        digits.insert(index, ',');
    }
    digits
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn cleanup_time(seconds: u64) -> String {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::FileTimeToSystemTime,
    };

    // FILETIME counts 100-nanosecond intervals from the start of 1601 UTC.
    let ticks = seconds
        .checked_add(11_644_473_600)
        .and_then(|n| n.checked_mul(10_000_000));
    let Some(ticks) = ticks else {
        return format!("{seconds} Unix seconds");
    };
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    // SAFETY: The input and output point to separate, initialized stack values.
    if unsafe { FileTimeToSystemTime(&file, &mut utc) } == 0 {
        return format!("{seconds} Unix seconds");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = r"D:\Cageforge\owner\maintenance.toml";

    #[test]
    fn doctor_and_status_identify_the_settings_for_each_state() {
        let render = |enabled, defaults, issue| {
            let mut out = Vec::new();
            header(&mut out, Path::new(PATH), enabled, defaults, issue).unwrap();
            String::from_utf8(out).unwrap()
        };
        insta::assert_snapshot!("enabled", render(true, false, None));
        insta::assert_snapshot!("disabled", render(false, false, None));
        insta::assert_snapshot!("defaults", render(true, true, None));
        let issue =
            "Invalid setting: target_database_mib\nExpected a value below max_database_mib.";
        insta::assert_snapshot!("paused", render(true, false, Some(issue)));
    }

    #[test]
    fn report_distinguishes_the_current_database_and_the_cleanup_target() {
        let mut out = Vec::new();
        inventory(&mut out, 248 << 20, 123_456, 12).unwrap();
        writeln!(out).unwrap();
        header(&mut out, Path::new(PATH), true, false, None).unwrap();
        limits(&mut out, 24, 30, 512, 384, 60).unwrap();
        history(&mut out, Some("2027-01-10 14:30 UTC"), 42).unwrap();
        insta::assert_snapshot!("stats", String::from_utf8(out).unwrap());
    }

    #[test]
    fn small_databases_and_missing_history_have_unambiguous_units() {
        let mut out = Vec::new();
        inventory(&mut out, 4096, 0, 0).unwrap();
        limits(&mut out, 1, 1, 2, 1, 1).unwrap();
        history(&mut out, None, 0).unwrap();
        insta::assert_snapshot!("initial", String::from_utf8(out).unwrap());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn last_cleanup_uses_utc_and_never_wraps_an_invalid_date() {
        assert_eq!(cleanup_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(cleanup_time(1_709_164_800), "2024-02-29 00:00 UTC");
        assert_eq!(cleanup_time(u64::MAX), format!("{} Unix seconds", u64::MAX));
    }
}
