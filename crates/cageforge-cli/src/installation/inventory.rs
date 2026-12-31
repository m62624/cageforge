// SPDX-License-Identifier: Apache-2.0

//! Keep PATH order, recorded ownership and observed identity separate.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;

use super::records::{self, CargoRecord, Receipt};
use super::{EXE, Locations, digest, display, platform, safe_path, same, version};

#[derive(Debug, Default)]
pub(super) struct Inventory {
    pub copies: Vec<Installation>,
    pub first: Option<PathBuf>,
    #[cfg(target_os = "windows")]
    pub fresh: Option<Option<PathBuf>>,
    pub incomplete: Vec<String>,
    pub invalid_records: bool,
    pub stale: Vec<String>,
    // A missing program can still have an owner. Keep the receipt separate
    // from an upgrade so no file can be replaced on the strength of a record.
    pub vacant_receipt: Option<Receipt>,
    pub reserved: bool,
}

#[cfg(target_os = "windows")]
struct WindowsSources {
    fresh_path: std::io::Result<std::ffi::OsString>,
    registrations: std::io::Result<Vec<(PathBuf, String)>>,
    program_files: Option<PathBuf>,
}

#[derive(Debug, PartialEq)]
pub(super) struct Installation {
    pub path: PathBuf,
    pub aliases: Vec<PathBuf>,
    pub version: Option<Version>,
    pub owner: Owner,
    pub conflicts: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub(super) enum Owner {
    Script(Receipt),
    Cargo(CargoRecord),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Brew,
    #[cfg(target_os = "windows")]
    Msi,
    Unknown,
}

impl Inventory {
    pub fn scan(loc: &Locations, destination: Option<&Path>) -> Self {
        let releases = records::legacy_hashes().collect::<Vec<_>>();
        Self::scan_files(
            loc,
            destination,
            &releases,
            #[cfg(target_os = "windows")]
            WindowsSources {
                fresh_path: super::windows::fresh_path(),
                registrations: super::windows::msi_installations(),
                program_files: super::value("ProgramFiles").map(PathBuf::from),
            },
        )
    }

    fn scan_files(
        loc: &Locations,
        destination: Option<&Path>,
        releases: &[(Version, Vec<&str>)],
        #[cfg(target_os = "windows")] windows: WindowsSources,
    ) -> Self {
        let mut out = Self::default();
        let receipts = records::receipts(loc, &mut out.incomplete);
        out.invalid_records = !out.incomplete.is_empty();
        let mut candidates = Vec::new();
        let mut add = |p: PathBuf| {
            if !candidates.contains(&p) {
                candidates.push(p)
            }
        };
        let mut path = loc.path.clone();
        #[cfg(target_os = "windows")]
        let fresh = match windows.fresh_path {
            Ok(s) => Some(std::env::split_paths(&s).collect::<Vec<_>>()),
            Err(_) => {
                out.incomplete
                    .push("Windows could not determine the next terminal's PATH.".into());
                None
            }
        };
        #[cfg(target_os = "windows")]
        let msi = windows.registrations.unwrap_or_else(|_| {
            out.invalid_records = true;
            out.incomplete
                .push("Could not read Windows Installer registrations.".into());
            vec![]
        });
        #[cfg(target_os = "windows")]
        {
            for (p, _) in &msi {
                add(p.clone())
            }
            if let Some(new_path) = &fresh {
                path.extend(new_path.iter().cloned());
            }
            if let Some(root) = windows.program_files {
                add(root.join("cageforge-cli").join("bin").join(EXE))
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            #[cfg(target_os = "linux")]
            path.push(PathBuf::from("/home/linuxbrew/.linuxbrew/bin"));
            #[cfg(target_os = "macos")]
            path.push(PathBuf::from("/opt/homebrew/bin"));
            path.push(PathBuf::from("/usr/local/bin"));
            if let Some(root) = super::value("HOMEBREW_PREFIX") {
                path.push(PathBuf::from(root).join("bin"))
            }
        }
        for dir in &path {
            #[cfg(target_os = "windows")]
            if dir.as_os_str().is_empty() {
                continue;
            }
            if !safe_path(dir) {
                out.incomplete.push(format!(
                    "Skipped an unresolved or non-local PATH directory: {}",
                    display(dir)
                ));
            } else {
                add(dir.join(EXE));
            }
        }
        if let Some(root) = super::value("CAGEFORGE_CLI_INSTALL_DIR") {
            add(PathBuf::from(root).join("bin").join(EXE));
        }
        for dir in &loc.cargo {
            add(dir.join("bin").join(EXE))
        }
        add(loc.default_bin.join(EXE));
        for r in &receipts {
            add(r.bin.join(EXE))
        }
        match destination {
            None => add(loc.running.clone()),
            Some(p) => add(p.to_owned()),
        }
        for p in candidates {
            if !safe_path(&p) {
                out.incomplete
                    .push(format!("Skipped a non-local path: {}", display(&p)));
                continue;
            }
            if destination.is_some() && p == loc.running {
                continue;
            }
            let is_cargo = loc.cargo.iter().any(|dir| p == dir.join("bin").join(EXE));
            let known = is_cargo
                || receipts.iter().any(|r| r.bin.join(EXE) == p)
                || destination == Some(&p);
            #[cfg(target_os = "windows")]
            let known = known || msi.iter().any(|(path, _)| path == &p);
            let exists = match fs::metadata(&p) {
                Ok(m) if m.is_file() => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                _ => {
                    out.incomplete
                        .push(format!("Cannot inspect {}.", display(&p)));
                    continue;
                }
            };
            #[cfg(target_os = "windows")]
            if !exists
                && !known
                && destination.is_none()
                && p == loc.default_bin.join(EXE)
                && path.iter().any(|d| same(d, &loc.default_bin))
            {
                out.stale.push(format!(
                    "{} includes {}, but {} is missing. Check the entry in Windows Environment Variables. Keep it if another tool uses it.",
                    platform::path_scope(&loc.default_bin),
                    display(&loc.default_bin), display(&p)
                ));
            }
            if !exists && !known {
                continue;
            }
            let mut conflicts = Vec::new();
            let mut cargo = None;
            if let Some(root) = p
                .parent()
                .filter(|bin| {
                    bin.file_name()
                        .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
                })
                .and_then(Path::parent)
            {
                match records::cargo(root) {
                    Ok(owner) => cargo = owner,
                    Err(e) => conflicts.push(format!(
                        "Could not verify Cargo records for {}. {e}",
                        display(&p)
                    )),
                }
            }
            if !exists {
                if destination == Some(&p) {
                    let bin = p.parent().expect("absolute executable path");
                    let mut matching = receipts.iter().filter(|r| same(&r.bin, bin));
                    out.vacant_receipt = matching.next().cloned();
                    out.reserved =
                        cargo.is_some() || !conflicts.is_empty() || matching.next().is_some();
                    #[cfg(target_os = "windows")]
                    if msi
                        .iter()
                        .any(|(file, _)| file.parent().is_some_and(|d| same(d, bin)))
                    {
                        out.reserved = true;
                    }
                }
                if let Some(c) = cargo {
                    out.stale.push(format!(
                        "Cargo lists {}, but the file is missing. Check {} before reinstalling.",
                        display(&p),
                        display(&c.records[0])
                    ));
                }
                for receipt in receipts.iter().filter(|r| r.bin.join(EXE) == p) {
                    out.stale.push(format!(
                        "{} lists {}, but the file is missing. Check the receipt at {} before reinstalling.",
                        platform::SCRIPT, display(&p), display(&receipt.path)
                    ));
                }
                #[cfg(target_os = "windows")]
                if msi.iter().any(|(path, _)| path == &p) {
                    out.invalid_records = true;
                    out.incomplete.push(format!("Windows Installer lists {}, but the file is missing. Repair the MSI installation first.",display(&p)));
                }
                out.incomplete.extend(conflicts);
                continue;
            }
            if let Some(copy) = out.copies.iter_mut().find(|c| same(&p, &c.path)) {
                // Different case and drive spelling can name the same directory.
                #[cfg(target_os = "windows")]
                if p.parent()
                    .zip(copy.path.parent())
                    .is_some_and(|(a, b)| same(a, b))
                {
                    continue;
                }
                // A Homebrew link and its target in the keg are one installation.
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if matches!(copy.owner, Owner::Brew)
                    && cargo.is_none()
                    && conflicts.is_empty()
                    && platform::brew_version(&p).is_some()
                    && fs::canonicalize(&p)
                        .is_ok_and(|v| fs::canonicalize(&copy.path).as_ref().ok() == Some(&v))
                {
                    continue;
                }
                if cargo.is_some() && !matches!(copy.owner, Owner::Cargo(_)) {
                    copy.conflicts.push(format!(
                        "Cargo also lists {}. Check the links before removing this file.",
                        display(&p)
                    ));
                }
                copy.conflicts.extend(conflicts);
                copy.aliases.push(p);
                continue;
            }
            let bin = p.parent().expect("absolute executable path");
            let mut owners = Vec::new();
            let mut detected = if destination.is_none() && same(&p, &loc.running) {
                Some(version())
            } else {
                None
            };
            let hash = match digest(&p) {
                Ok(hash) => Some(hash),
                Err(_) => {
                    out.incomplete.push(format!(
                        "Could not read {} to verify its contents.",
                        display(&p)
                    ));
                    None
                }
            };
            let release = releases
                .iter()
                .find(|(_, h)| h.first().copied() == hash.as_deref());
            if let Some((v, _)) = release {
                detected = Some(v.clone());
            }
            #[cfg(target_os = "windows")]
            {
                if detected.is_none() {
                    detected = super::windows::file_version(&p).and_then(|s| s.parse().ok())
                }
                for (_, v) in msi.iter().filter(|(file, _)| same(file, &p)) {
                    let ver = v.parse().ok();
                    if detected.is_some() && detected != ver {
                        conflicts
                            .push(format!("MSI lists {v}. Check the files in Installed apps."));
                    }
                    detected = detected.or(ver);
                    owners.push(Owner::Msi)
                }
                if let Some((_, hashes)) = release {
                    for (name, h) in super::FILES.iter().zip(hashes).skip(1) {
                        let file = bin.join(name);
                        if !safe_path(&file)
                            || (file.is_file() && digest(&file).as_deref().ok() != Some(h))
                        {
                            conflicts.push(format!(
                                "{} does not match the CLI package. Check the original installer.",
                                display(&file)
                            ));
                        }
                    }
                } else if let Some(cli) = &detected {
                    // Cargo distributes just the CLI. A missing neighbour is
                    // normal, while a different version suggests a mixed kit.
                    for (index, name) in super::FILES.iter().enumerate().skip(1) {
                        let file = bin.join(name);
                        if super::regular(&file)
                            && let Some(v) = super::windows::file_version(&file).or_else(|| {
                                // Older helpers shipped without a PE version resource.
                                let hash = digest(&file).ok()?;
                                releases
                                    .iter()
                                    .find(|(_, pins)| pins.get(index) == Some(&hash.as_str()))
                                    .map(|(v, _)| v.to_string())
                            })
                            && v != cli.to_string()
                        {
                            conflicts.push(format!(
                                "CLI {cli} and {} ({v}) are from different versions. Check the original installer.",
                                display(&file)
                            ));
                        }
                    }
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(v) = platform::brew_version(&p) {
                detected = detected.or(Some(v));
                owners.push(Owner::Brew);
            }
            if let Some(c) = cargo {
                if detected.as_ref().is_some_and(|v| *v != c.version) {
                    conflicts.push(format!(
                        "Cargo lists {}. Check {}.",
                        c.version,
                        display(&c.records[0])
                    ));
                }
                owners.push(Owner::Cargo(c));
            }
            for r in receipts.iter().filter(|r| same(&r.bin.join(EXE), &p)) {
                if let Err(e) = r.verify() {
                    conflicts.push(format!("{e}. Check {}", display(&r.path)));
                } else if detected.as_ref().is_some_and(|v| *v != r.version) {
                    conflicts.push(format!(
                        "The {} receipt lists {} at {}.",
                        platform::SCRIPT,
                        r.version,
                        display(&r.path)
                    ));
                } else {
                    detected = Some(r.version.clone());
                }
                owners.push(Owner::Script(r.clone()));
            }
            if owners.len() > 1 {
                let detail = owners
                    .iter()
                    .map(Owner::source)
                    .collect::<Vec<_>>()
                    .join("\n  ");
                conflicts.push(format!("Several records refer to this one file.\n  {detail}\nRemoving it through either installer could delete the only copy."));
            }
            let owner = if owners.len() > 1 {
                Owner::Unknown
            } else {
                owners.pop().unwrap_or(Owner::Unknown)
            };
            #[cfg(target_os = "windows")]
            if detected.is_none() && matches!(owner, Owner::Msi) {
                conflicts.push("Check the registered MSI version.".into());
            }
            if matches!(owner, Owner::Script(_) | Owner::Cargo(_))
                && (!records::bin_is_safe(bin) || !super::regular(&p))
            {
                conflicts.push("This location contains a link. Check the original path before removing any files.".into());
            }
            out.copies.push(Installation {
                path: p,
                version: detected,
                owner,
                conflicts,
                aliases: vec![],
            });
        }
        out.first = out.first_in(&loc.path);
        #[cfg(target_os = "windows")]
        {
            out.fresh = fresh.map(|path| out.first_in(&path));
        }
        out
    }

    pub fn first_in(&self, path: &[PathBuf]) -> Option<PathBuf> {
        path.iter()
            .filter(|bin| safe_path(bin))
            .map(|bin| bin.join(EXE))
            .find(|p| self.find(p).is_some() && platform::executable(p))
    }

    pub fn find(&self, path: &Path) -> Option<&Installation> {
        self.copies.iter().find(|c| {
            c.path == path || c.aliases.iter().any(|alias| alias == path) || same(path, &c.path)
        })
    }
}

impl Owner {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Script(_) => platform::SCRIPT,
            Self::Cargo(c) if c.binstall => "cargo-binstall",
            Self::Cargo(_) => "Cargo / cargo-binstall",
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Brew => "Homebrew",
            #[cfg(target_os = "windows")]
            Self::Msi => "MSI",
            Self::Unknown => "Unknown",
        }
    }

    fn source(&self) -> String {
        match self {
            Self::Script(r) => format!(
                "{} receipt {} at {}",
                self.name(),
                r.version,
                display(&r.path)
            ),
            Self::Cargo(c) => format!("Cargo record {} at {}", c.version, display(&c.records[0])),
            _ => self.name().to_string(),
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
#[path = "windows_cases.rs"]
mod windows_cases;
