// SPDX-License-Identifier: Apache-2.0

//! Correlate package records with one installed executable. An index entry or
//! a matching file hash alone never authorizes an in-place upgrade.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use semver::Version;
use serde_json::Value;

use super::{EXE, FILES, Locations, TARGET, digest, display, platform, regular, safe_path};

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Receipt {
    pub path: PathBuf,
    pub bin: PathBuf,
    pub version: Version,
    pub legacy: bool,
    pub hashes: Vec<String>,
    pub added_path: bool,
    pub fingerprint: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct CargoRecord {
    pub version: Version,
    pub registry: bool,
    pub binstall: bool,
    pub pinned: bool,
    pub tracked: bool,
    pub records: Vec<PathBuf>,
}

// Allow installation data, not arbitrary streams or large files substituted
// for a receipt. Reject a truncated document instead of parsing its prefix.
pub(super) fn read(path: &Path) -> io::Result<Option<String>> {
    if !safe_path(path) {
        return Err(io::Error::other("not a local absolute path"));
    }
    if !path.try_exists()? {
        return Ok(None);
    }
    if !regular(path) {
        return Err(io::Error::other("not a regular file"));
    }
    let mut s = String::new();
    const LIMIT: u64 = 8 * 1024 * 1024;
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut s)?;
    if s.len() > LIMIT as usize {
        return Err(io::Error::other("installer record exceeds 8 MiB"));
    }
    Ok(Some(s))
}

impl Receipt {
    fn parse(path: &Path, text: &str) -> Option<Self> {
        // Older PowerShell hosts may add a UTF-8 BOM. Keep it in the
        // fingerprint so replacement still verifies the original bytes.
        let doc: Value =
            serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(text)).ok()?;
        let source = &doc["source"];
        let root = PathBuf::from(doc["install_prefix"].as_str()?);
        if !safe_path(&root)
            || source["release_type"] != "github"
            || source["owner"] != "m62624"
            || source["name"] != "cageforge"
            || source["app_name"] != "cageforge-cli"
            || doc["provider"]["source"] != "cargo-dist"
            || doc["provider"]["version"]
                .as_str()?
                .parse::<Version>()
                .is_err()
            || !matches!(
                doc["install_layout"].as_str()?,
                "cargo-home" | "hierarchical"
            )
            || doc["binaries"].as_array()?.len() != FILES.len()
            || !FILES.iter().all(|name| {
                doc["binaries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == name)
            })
        {
            return None;
        }
        let version: Version = doc["version"].as_str()?.parse().ok()?;
        let legacy = doc.get("cageforge").is_none();
        let hashes = if legacy {
            legacy_hashes()
                .find(|(v, _)| *v == version)
                .map(|(_, h)| h.into_iter().map(str::to_owned).collect())
                .unwrap_or_default()
        } else {
            let info = &doc["cageforge"];
            if info["target"] != TARGET {
                return None;
            }
            FILES
                .iter()
                .map(|name| info["sha256"][*name].as_str().map(String::from))
                .collect::<Option<Vec<_>>>()?
        };
        Some(Self {
            fingerprint: super::checksum(text.as_bytes()),
            path: path.to_owned(),
            bin: root.join("bin"),
            version,
            legacy,
            hashes,
            added_path: doc["cageforge"]["added_path"].as_bool().unwrap_or(false),
        })
    }

    pub fn verify(&self) -> io::Result<()> {
        for (n, name) in FILES.iter().enumerate() {
            let file = self.bin.join(name);
            if !regular(&file)
                || !self
                    .hashes
                    .get(n)
                    .is_some_and(|h| digest(&file).as_ref().ok() == Some(h))
            {
                return Err(io::Error::other(format!(
                    "Missing, changed or unverified file: {}",
                    display(&file)
                )));
            }
        }
        Ok(())
    }
}

// File digests, in FILES order, extracted from the verified GitHub release
// archives for the pre-receipt-hash releases. Only embed the matching target.
pub(super) fn legacy_hashes() -> impl Iterator<Item = (Version, Vec<&'static str>)> {
    include_str!(concat!(env!("OUT_DIR"), "/legacy.txt"))
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            Some((fields.next()?.parse().ok()?, fields.collect()))
        })
}

pub(super) fn receipts(loc: &Locations, errors: &mut Vec<String>) -> Vec<Receipt> {
    let mut paths = Vec::new();
    for config in std::iter::once(&loc.config).chain(&loc.fallback_config) {
        paths.push(config.join("cageforge-cli-receipt.json"));
        let folder = config.join("installations");
        if safe_path(&folder) && folder.is_dir() {
            match fs::read_dir(&folder) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(e) if e.path().extension().is_some_and(|x| x == "json") => {
                                paths.push(e.path())
                            }
                            Err(e) => errors.push(format!("{}: {e}", display(&folder))),
                            _ => {}
                        }
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", display(&folder))),
            }
        }
    }
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            match read(&path) {
                Ok(Some(text)) => {
                    if let Some(r) = Receipt::parse(&path, &text) {
                        return Some(r);
                    } else {
                        errors.push(format!("Invalid installer receipt at {}", display(&path)))
                    }
                }
                Ok(None) => {}
                Err(e) => errors.push(format!("{}: {e}", display(&path))),
            }
            None
        })
        .collect()
}

pub(super) fn cargo(root: &Path) -> io::Result<Option<CargoRecord>> {
    let mut found: Option<CargoRecord> = None;
    let mut pinned = false;
    let mut other_source: Option<String> = None;
    let conflict = || {
        io::Error::other(format!(
            "Check Cargo's installation records in {}",
            display(root)
        ))
    };
    let mut record = |path: &Path, version: &str, source: &str, binstall: bool| -> io::Result<()> {
        let version = version.parse::<Version>().map_err(|_| conflict())?;
        let source = source
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(source);
        let registry = matches!(
            source,
            "registry+https://github.com/rust-lang/crates.io-index"
                | "sparse+https://index.crates.io/"
                | "https://github.com/rust-lang/crates.io-index"
        );
        // Cargo prefixes local file URLs with the source kind. Binstall
        // stores that kind separately and writes the bare URL.
        let source = source
            .strip_prefix("path+")
            .filter(|url| url.starts_with("file:"))
            .unwrap_or(source);
        let info = found.get_or_insert_with(|| CargoRecord {
            version: version.clone(),
            registry,
            binstall,
            pinned: false,
            tracked: false,
            records: vec![],
        });
        if info.version != version
            || info.registry != registry
            || (!registry
                && (source.is_empty()
                    || other_source.get_or_insert_with(|| source.to_owned()) != source))
        {
            return Err(conflict());
        }
        info.binstall |= binstall;
        info.tracked |= !binstall;
        info.records.push(path.to_path_buf());
        Ok(())
    };
    let path = root.join(".crates.toml");
    if let Some(text) = read(&path)?.filter(|s| !s.is_empty()) {
        let doc: toml::Table = toml::from_str(&text).map_err(|_| conflict())?;
        for (package, bins) in doc
            .get("v1")
            .and_then(|v| v.as_table())
            .ok_or_else(conflict)?
        {
            if bins
                .as_array()
                .ok_or_else(conflict)?
                .iter()
                .any(|v| v.as_str() == Some(EXE))
            {
                let tail = package
                    .strip_prefix("cageforge-cli ")
                    .ok_or_else(conflict)?;
                let (v, source) = tail.split_once(' ').ok_or_else(conflict)?;
                record(&path, v, source, false)?;
            }
        }
    }
    let path = root.join(".crates2.json");
    if let Some(text) = read(&path)?.filter(|s| !s.is_empty()) {
        let doc: Value = serde_json::from_str(&text).map_err(|_| conflict())?;
        for (package, entry) in doc["installs"].as_object().ok_or_else(conflict)? {
            if entry["bins"]
                .as_array()
                .ok_or_else(conflict)?
                .iter()
                .any(|v| v == EXE)
            {
                let tail = package
                    .strip_prefix("cageforge-cli ")
                    .ok_or_else(conflict)?;
                pinned |= entry["version_req"].as_str().is_some_and(|v| v != "*");
                let (v, source) = tail.split_once(' ').ok_or_else(conflict)?;
                record(&path, v, source, false)?;
            }
        }
    }
    let path = root.join("binstall/crates-v1.json");
    if let Some(text) = read(&path)? {
        for row in serde_json::Deserializer::from_str(&text).into_iter::<Value>() {
            let row = row.map_err(|_| conflict())?;
            if row["name"] == "cageforge-cli"
                && row["bins"]
                    .as_array()
                    .ok_or_else(conflict)?
                    .iter()
                    .any(|v| v == EXE || v == "cageforge-cli")
            {
                pinned |= row["version_req"].as_str().is_some_and(|v| v != "*");
                record(
                    &path,
                    row["current_version"].as_str().ok_or_else(conflict)?,
                    row["source"]["url"].as_str().unwrap_or(""),
                    true,
                )?;
            }
        }
    }
    if let Some(entry) = &mut found {
        entry.pinned = pinned;
    }
    Ok(found)
}

pub(super) fn bin_is_safe(bin: &Path) -> bool {
    safe_path(bin)
        && bin.ancestors().all(|dir| match fs::symlink_metadata(dir) {
            Ok(m) => m.is_dir() && !platform::link(&m),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        })
}
