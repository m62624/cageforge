// SPDX-License-Identifier: Apache-2.0

//! Private handoff from the generated, checksum-verifying installers. The
//! caller may select a destination but cannot grant ownership of a file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::commit::Batch;
use super::inventory::{Inventory, Owner};
use super::records::{self, Receipt};
use super::{
    EXE, FILES, Locations, TARGET, VERSION, digest, display, platform, regular, safe_path, same,
    value, version,
};

struct Options {
    explicit: Option<PathBuf>,
    path: bool,
    receipt: bool,
}

enum Plan<'a> {
    Copy(PathBuf, Option<&'a Receipt>),
    Current(PathBuf),
    #[cfg(target_os = "windows")]
    Msi,
}

impl Options {
    fn load() -> io::Result<Self> {
        let unmanaged = value("CAGEFORGE_CLI_UNMANAGED_INSTALL").map(PathBuf::from);
        let explicit = value("CAGEFORGE_CLI_INSTALL_DIR")
            .or_else(|| value("CARGO_DIST_FORCE_INSTALL_DIR"))
            .map(|root| PathBuf::from(root).join("bin"))
            .or_else(|| unmanaged.clone());
        if let Some(path) = &explicit {
            validate(path)?;
        }
        Ok(Self {
            explicit,
            path: unmanaged.is_none() && !enabled("CAGEFORGE_CLI_NO_MODIFY_PATH"),
            receipt: unmanaged.is_none() && !enabled("CAGEFORGE_CLI_DISABLE_UPDATE"),
        })
    }
}

fn enabled(name: &str) -> bool {
    value(name).is_some_and(|s| s != "0")
}

fn validate(path: &Path) -> io::Result<()> {
    if !safe_path(path)
        || path
            .to_str()
            .is_none_or(|s| s.chars().any(char::is_control))
        || std::env::join_paths([path]).is_err()
        || !records::bin_is_safe(path)
    {
        return Err(io::Error::other(format!(
            "Choose a local absolute path without links. Check {}.",
            display(path)
        )));
    }
    Ok(())
}

pub(super) fn line(answer: &str) -> io::Result<String> {
    let raw = answer
        .strip_suffix('\n')
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(raw.strip_suffix('\r').unwrap_or(raw).to_ascii_lowercase())
}

fn confirm(question: &str, enter: bool) -> io::Result<()> {
    let prompt = format!("{question} {}", if enter { "[Y/n]" } else { "[y/N]" });
    match platform::answer(&prompt).as_deref() {
        Ok("y" | "yes") => Ok(()),
        Ok("") if enter => Ok(()),
        Err(_) => Err(io::Error::other(
            "Open an interactive terminal to confirm. No files changed.",
        )),
        _ => Err(io::Error::other("Cancelled. No files changed.")),
    }
}

fn plan<'a>(
    loc: &Locations,
    options: &Options,
    inventory: &'a Inventory,
    hashes: &[String],
) -> io::Result<Plan<'a>> {
    let explicit = options.explicit.as_ref();
    let requested = explicit.unwrap_or(&loc.default_bin);
    let target = requested.join(EXE);
    for issue in inventory.incomplete.iter().chain(&inventory.stale) {
        eprintln!("Warning: {issue}")
    }
    if !inventory.copies.is_empty() {
        eprintln!("{}", inventory.path_status());
    }
    for copy in &inventory.copies {
        eprintln!("{}", copy.label());
        for conflict in &copy.conflicts {
            eprintln!("Warning: {conflict}")
        }
        if !matches!(copy.owner, Owner::Script(_)) {
            eprintln!("{}", copy.advice(true))
        }
    }
    if explicit.is_none() && inventory.copies.len() > 1 {
        eprintln!(
            "To update one script installation, set CAGEFORGE_CLI_INSTALL_DIR to its root (the folder above bin)."
        );
    }
    let selected = if explicit.is_some() || inventory.copies.len() > 1 {
        inventory.find(&target)
    } else {
        inventory.copies.first()
    };
    if let Some(copy) = selected
        && copy.conflicts.is_empty()
        && copy.aliases.is_empty()
    {
        match &copy.owner {
            Owner::Script(r) => {
                validate(&r.bin)?;
                if !options.receipt {
                    return Err(io::Error::other(
                        "Updating this installation requires updating its receipt. Choose an empty destination or enable receipt updates.",
                    ));
                }
                if inventory.invalid_records {
                    return Err(io::Error::other(
                        "Could not verify all installation records. No files changed.",
                    ));
                }
                if r.version > version() {
                    return Err(io::Error::other(format!(
                        "Kept newer version {} at {}.",
                        r.version,
                        display(&copy.path)
                    )));
                }
                if r.version == version() {
                    if r.hashes == hashes {
                        return Ok(Plan::Current(copy.path.clone()));
                    }
                    return Err(io::Error::other(
                        "This version has different files. Check the package before reinstalling.",
                    ));
                }
                if r.legacy
                    || (explicit.is_none() && !same(&r.bin, &loc.default_bin))
                    || inventory.copies.len() > 1
                    || loc.cargo.iter().any(|root| same(&r.bin, &root.join("bin")))
                {
                    confirm(
                        &format!(
                            "The previous installer put {} at {}. Update it to {VERSION} here?",
                            r.version,
                            display(&copy.path)
                        ),
                        false,
                    )?;
                }
                return Ok(Plan::Copy(r.bin.clone(), Some(r)));
            }
            #[cfg(target_os = "windows")]
            Owner::Msi if explicit.is_none() && inventory.copies.len() == 1 => {
                if inventory.invalid_records {
                    return Err(io::Error::other(
                        "Could not verify the complete MSI registration. Check Installed apps before updating.",
                    ));
                }
                let old = copy
                    .version
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Check the MSI version in Installed apps."))?;
                if *old == version() {
                    let bin = copy.path.parent().expect("MSI executable");
                    for (name, hash) in FILES.iter().zip(hashes) {
                        let file = bin.join(name);
                        if !regular(&file) || digest(&file).as_ref().ok() != Some(hash) {
                            return Err(io::Error::other(format!(
                                "{} is missing or differs from this package. Check the MSI in Installed apps.",
                                display(&file)
                            )));
                        }
                    }
                    return Ok(Plan::Current(copy.path.clone()));
                }
                if *old > version() {
                    return Err(io::Error::other(format!("Kept newer MSI {old}.")));
                }
                eprintln!(
                    "Cageforge CLI {old} is already installed via MSI.\n\n  {}\n",
                    display(copy.path.parent().unwrap())
                );
                confirm(
                    &format!("Update this installation to {VERSION} using MSI?"),
                    true,
                )?;
                return Ok(Plan::Msi);
            }
            _ => {}
        }
    }
    validate(requested)?;
    for name in FILES {
        let path = requested.join(name);
        if !fs::symlink_metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            return Err(io::Error::other(format!(
                "Will not replace {}. Check its owner or choose an empty installation root with CAGEFORGE_CLI_INSTALL_DIR.",
                display(&path)
            )));
        }
    }
    if inventory.reserved {
        return Err(io::Error::other(format!(
            "Another installer may still manage {}. Check the records above or choose an empty installation root.",
            display(&target)
        )));
    }
    if let Some(r) = &inventory.vacant_receipt {
        if !options.receipt || inventory.invalid_records {
            return Err(io::Error::other(format!(
                "Check the previous receipt at {} before reinstalling. No files changed.",
                display(&r.path)
            )));
        }
        confirm(
            &format!(
                "Reinstall {VERSION} at {} and update the existing receipt at {}?",
                display(&target),
                display(&r.path)
            ),
            false,
        )?;
    } else if !inventory.copies.is_empty()
        || inventory.invalid_records
        || !inventory.stale.is_empty()
    {
        eprintln!("Separate installation: {}  {VERSION}", display(&target));
        let first = loc.path.iter().find_map(|bin| {
            if same(bin, requested) {
                Some(format!("{VERSION}  {}", display(&target)))
            } else if let Some(c) = inventory.find(&bin.join(EXE))
                && platform::executable(&c.path)
            {
                Some(c.label())
            } else {
                None
            }
        });
        eprintln!(
            "After installation, the current PATH will select: {}",
            first.as_deref().unwrap_or("No executable found")
        );
        if options.path {
            eprintln!(
                "The installer will append {} to your user PATH if needed. Existing entries keep their order.",
                display(requested)
            )
        } else {
            eprintln!("PATH will stay unchanged.")
        }
        confirm("Install a separate copy?", false)?;
    }
    Ok(Plan::Copy(requested.clone(), None))
}

fn receipt_path(loc: &Locations, dir: &Path, prior: Option<&Receipt>) -> io::Result<PathBuf> {
    if let Some(r) = prior {
        return Ok(r.path.clone());
    }
    let primary = loc.receipt();
    if !primary.try_exists()? {
        return Ok(primary);
    }
    let id = Sha256::digest(dir.as_os_str().as_encoded_bytes());
    Ok(loc
        .config
        .join("installations")
        .join(format!("{}.json", super::hex(&id))))
}

fn receipt_bytes(root: &Path, hashes: &[String], added: bool, modify: bool) -> io::Result<Vec<u8>> {
    let template = value("CAGEFORGE_CLI_RECEIPT_TEMPLATE")
        .ok_or_else(|| io::Error::other("Missing installer template."))?;
    let mut doc: Value = serde_json::from_str(&template.to_string_lossy())?;
    if doc["version"] != VERSION
        || doc["source"]["app_name"] != "cageforge-cli"
        || doc["provider"]["source"] != "cargo-dist"
        || doc["source"]["owner"] != "m62624"
        || doc["source"]["name"] != "cageforge"
    {
        return Err(io::Error::other("Invalid installer template."));
    }
    let pins = FILES
        .iter()
        .zip(hashes)
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect::<serde_json::Map<_, _>>();
    doc["install_prefix"] = json!(root);
    doc["install_layout"] = json!("cargo-home");
    doc["binaries"] = json!(FILES);
    doc["cdylibs"] = json!([]);
    doc["cstaticlibs"] = json!([]);
    doc["modify_path"] = json!(modify);
    doc["cageforge"] = json!({"target":TARGET,"sha256":pins,"added_path":added});
    Ok(serde_json::to_vec(&doc)?)
}

pub(super) fn run(loc: &Locations, verify: bool) -> io::Result<i32> {
    let options = Options::load()?;
    let requested = options
        .explicit
        .as_ref()
        .unwrap_or(&loc.default_bin)
        .join(EXE);
    let inventory = Inventory::scan(loc, Some(&requested));
    let source = loc
        .running
        .parent()
        .ok_or_else(|| io::Error::other("Missing staging folder."))?;
    let mut hashes = Vec::new();
    for name in FILES {
        let file = source.join(name);
        if !regular(&file) {
            return Err(io::Error::other(format!("Missing staged program: {name}")));
        }
        hashes.push(digest(&file)?);
    }
    if verify {
        #[cfg(target_os = "windows")]
        {
            println!("{}", inventory.path_status());
            if let [copy] = inventory
                .copies
                .iter()
                .filter(|c| matches!(c.owner, Owner::Msi))
                .collect::<Vec<_>>()
                .as_slice()
            {
                println!("Registered installation: {}", copy.label());
                let bin = copy.path.parent().unwrap();
                if inventory.fresh.is_some()
                    && copy.version == Some(version())
                    && copy.conflicts.is_empty()
                    && FILES
                        .iter()
                        .zip(&hashes)
                        .all(|(name, hash)| digest(&bin.join(name)).as_ref().ok() == Some(hash))
                {
                    inventory.after_install(&copy.path);
                    return Ok(0);
                }
            }
        }
        return Err(io::Error::other(
            "Check the installation in Installed apps and the MSI log.",
        ));
    }
    let choice = plan(loc, &options, &inventory, &hashes)?;
    let (bin, prior) = match choice {
        Plan::Current(p) => {
            println!(
                "Cageforge CLI {VERSION} is already installed at {}. No files changed.",
                display(&p)
            );
            inventory.after_install(&p);
            return Ok(0);
        }
        #[cfg(target_os = "windows")]
        Plan::Msi => return Ok(42),
        Plan::Copy(bin, prior) => (bin, prior),
    };
    #[cfg(target_os = "windows")]
    if options.path && bin.to_string_lossy().contains([';', '%']) {
        return Err(io::Error::other(
            "Cannot safely append this directory to Windows PATH. Choose another path or set CAGEFORGE_CLI_NO_MODIFY_PATH=1.",
        ));
    }
    let exe = bin.join(EXE);
    let mut batch = Batch::begin(&bin)?;
    // A prompt may have been open while another manager changed the target.
    let current = Inventory::scan(loc, Some(&exe));
    if current.find(&exe) != inventory.find(&exe)
        || current.invalid_records != inventory.invalid_records
        || current.stale != inventory.stale
        || current.reserved != inventory.reserved
        || current.vacant_receipt != inventory.vacant_receipt
    {
        return Err(io::Error::other(
            "Installation records changed. Run the installer again.",
        ));
    }
    for (i, name) in FILES.iter().enumerate() {
        let bytes = fs::read(source.join(name))?;
        if super::hex(&Sha256::digest(&bytes)) != hashes[i] {
            return Err(io::Error::other("Staged file changed."));
        }
        batch.stage(
            &bin.join(name),
            prior.map(|r| r.hashes[i].as_str()),
            &bytes,
            true,
        )?;
    }
    let modify = options.path && !loc.path.iter().any(|p| same(p, &bin));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let added = if let Some(profile) = if modify {
        platform::profile(loc, &bin)?
    } else {
        None
    } {
        batch.stage(
            &profile.path,
            profile.previous.as_deref(),
            &profile.contents,
            false,
        )?;
        true
    } else {
        false
    };
    #[cfg(target_os = "windows")]
    let added = modify
        && !super::windows::fresh_path()
            .is_ok_and(|p| std::env::split_paths(&p).any(|d| same(&d, &bin)));
    if options.receipt {
        let prior = prior.or(inventory.vacant_receipt.as_ref());
        let receipt = receipt_path(loc, &bin, prior)?;
        let bytes = receipt_bytes(
            bin.parent().unwrap(),
            &hashes,
            added || prior.is_some_and(|r| r.added_path),
            options.path,
        )?;
        batch.stage(
            &receipt,
            prior.map(|r| r.fingerprint.as_str()),
            &bytes,
            false,
        )?;
    }
    batch.commit(|| {
        #[cfg(target_os = "windows")]
        if added {
            platform::append_path(&bin)?;
        }
        Ok(())
    })?;
    if let Some(old) = prior {
        println!(
            "Updated Cageforge CLI from {} to {VERSION} at {}.",
            old.version,
            display(&exe)
        )
    } else {
        println!("Installed Cageforge CLI {VERSION} at {}", display(&exe))
    }
    if !options.path {
        println!("PATH was left unchanged.")
    }
    Inventory::scan(loc, Some(&exe)).after_install(&exe);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::line;

    #[test]
    fn enter_and_end_of_input_are_distinct() {
        assert_eq!(line("\n").unwrap(), "");
        assert_eq!(line("\r\n").unwrap(), "");
        assert_eq!(line("Y\n").unwrap(), "y");
        assert_eq!(line("N\r\n").unwrap(), "n");
        for incomplete in ["", "Y", "yes", "\r"] {
            assert!(line(incomplete).is_err());
        }
    }
}
