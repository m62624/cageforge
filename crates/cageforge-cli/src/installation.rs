// SPDX-License-Identifier: Apache-2.0

//! A CLI installation is independent of sandbox setup and the helper cache.
//! The verified, unpacked candidate and doctor inspect the same local records.
//! Ordinary sandbox commands never search PATH or read installer receipts.

mod commit;
mod install;
mod inventory;
mod records;
mod report;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
mod windows_path;

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use semver::Version;
use sha2::{Digest, Sha256};

use crate::presentation::Presentation;
use inventory::Inventory;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as platform;
#[cfg(target_os = "windows")]
use windows_path as platform;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TARGET: &str = env!("CAGEFORGE_CLI_TARGET");

#[cfg(target_os = "windows")]
const FILES: &[&str] = &[
    "cageforge-cli.exe",
    "cageforge-windows-setup.exe",
    "cageforge-windows-command-runner.exe",
];
#[cfg(any(target_os = "linux", target_os = "macos"))]
const FILES: &[&str] = &["cageforge-cli"];
const EXE: &str = FILES[0];

#[derive(Debug)]
struct Locations {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    home: PathBuf,
    default_bin: PathBuf,
    config: PathBuf,
    fallback_config: Option<PathBuf>,
    cargo: Vec<PathBuf>,
    path: Vec<PathBuf>,
    running: PathBuf,
}

impl Locations {
    fn discover() -> io::Result<Self> {
        let home =
            env::home_dir().ok_or_else(|| io::Error::other("Cannot find the home directory."))?;
        let (default_bin, default_config) = platform::locations(&home)?;
        let config = value("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_config.clone())
            .join("cageforge-cli");
        let previous = default_config.join("cageforge-cli");
        let fallback_config = (!same(&config, &previous)).then_some(previous);
        let mut cargo = vec![home.join(".cargo")];
        for root in ["CARGO_HOME", "CARGO_INSTALL_ROOT"]
            .into_iter()
            .filter_map(value)
            .map(PathBuf::from)
        {
            if !cargo.contains(&root) {
                cargo.push(root);
            }
        }
        let path = value("PATH")
            .map(|s| env::split_paths(&s).collect())
            .unwrap_or_default();
        let running = env::current_exe()?;
        Ok(Self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            home,
            default_bin,
            config,
            fallback_config,
            cargo,
            path,
            running,
        })
    }

    fn receipt(&self) -> PathBuf {
        self.config.join("cageforge-cli-receipt.json")
    }
}

fn value(key: &str) -> Option<OsString> {
    env::var_os(key).filter(|v| !v.is_empty())
}

fn safe_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && platform::local(path)
}

fn same(a: &Path, b: &Path) -> bool {
    a == b || (safe_path(a) && safe_path(b) && same_file::is_same_file(a, b).unwrap_or(false))
}

fn digest(path: &Path) -> io::Result<String> {
    if !safe_path(path) || !path.is_file() {
        return Err(io::Error::other("Expected a local file."));
    }
    let mut h = Sha256::new();
    let mut file = File::open(path)?;
    let mut buf = [0u8; 32768];
    loop {
        let n = io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn checksum(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn display(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
            .chars()
            .collect::<Vec<_>>()
        })
        .collect()
}

fn command(path: &Path) -> String {
    platform::quote(&display(path))
}

fn version() -> Version {
    VERSION.parse().expect("Cargo supplies a semantic version")
}

fn regular(path: &Path) -> bool {
    safe_path(path) && fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !platform::link(&m))
}

pub(crate) fn diagnose(presentation: &mut Presentation) -> io::Result<()> {
    let locations = match Locations::discover() {
        Ok(paths) => paths,
        Err(e) => {
            presentation.warning(
                "cli_scan_incomplete",
                &format!("Could not inspect CLI installations. {e}"),
            );
            return Ok(());
        }
    };
    let inventory = Inventory::scan(&locations, None);
    if presentation.is_human() {
        writeln!(
            presentation.terminal_stdout(),
            "{}",
            inventory.summary(&locations.running)
        )?;
    }
    if presentation.is_human() && inventory.copies.len() == 1 {
        writeln!(
            presentation.terminal_stdout(),
            "{}",
            inventory.path_status()
        )?;
    }
    for (code, message) in inventory.warnings(&locations.running) {
        presentation.warning(code, &message);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn after_setup_removal(pending: bool) -> String {
    let Ok(loc) = Locations::discover() else {
        return "The CLI is still installed. Keep it until cleanup is complete.".into();
    };
    let inv = Inventory::scan(&loc, None);
    let cache = !pending
        && matches!(
            cageforge::Cageforge::helpers().status(),
            Ok(cageforge::HelperStatus::Verified(_))
        );
    inv.removal_hint(&loc.running, pending, cache)
}

// Only the binary accepts the staging protocol. No new public CLI command,
// builder or entry point in the library. A PATH lookup never starts this mode.
pub(crate) fn from_installer() -> Option<i32> {
    let mut args = env::args_os().skip(1);
    let verify = match args.next()?.to_str()? {
        "__install" => false,
        #[cfg(target_os = "windows")]
        "__verify-msi" => true,
        _ => return None,
    };
    if args.next().as_deref() != Some(VERSION.as_ref())
        || args.next().as_deref() != Some(TARGET.as_ref())
        || args.next().is_some()
        || value("CAGEFORGE_CLI_RECEIPT_TEMPLATE").is_none()
    {
        eprintln!("The installer does not match this CLI package.");
        return Some(1);
    }
    Some(
        match Locations::discover().and_then(|paths| install::run(&paths, verify)) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("Could not install Cageforge CLI. {e}");
                1
            }
        },
    )
}
