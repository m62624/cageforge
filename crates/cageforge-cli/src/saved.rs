// SPDX-License-Identifier: Apache-2.0

//! Explicit, per-user copies of trusted TOML documents. The default list reads names only.
//! Use explain to inspect one profile in a saved document.

use std::collections::BinaryHeap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use cageforge::{
    CONFIG_TEMPLATES, Config, OwnerDirectoryPolicy, contains_parent_traversal, open_owner_directory,
};
use tempfile::NamedTempFile;

use crate::{CLI_NAME, CliError, SavedConfigError};

pub(crate) fn overview(out: &mut impl Write) -> Result<i32, CliError> {
    write!(
        out,
        include_str!("../assets/profile-help.txt"),
        directory = directory()?,
        cli = CLI_NAME,
        reserved = CONFIG_TEMPLATES
            .iter()
            .map(|item| item.0)
            .collect::<Vec<_>>()
            .join(", "),
    )?;
    Ok(0)
}

pub(crate) fn load(name: &str) -> Result<Config, CliError> {
    validate_name(name)?;
    let root = checked_directory(false)?.ok_or(SavedConfigError::Missing)?;
    let path = root.join(format!("{name}.toml"));
    if !regular_file(&path)? {
        return Err(SavedConfigError::Missing.into());
    }
    Ok(Config::from_file_reported(path)?)
}

pub(crate) fn save(
    out: &mut impl Write,
    source: &Path,
    name: Option<&str>,
    replace: bool,
) -> Result<(), CliError> {
    let name = name
        .or_else(|| source.file_stem()?.to_str())
        .ok_or(SavedConfigError::InvalidName)?;
    validate_name(name)?;
    if !regular_file(source)? {
        return Err(SavedConfigError::Source.into());
    }
    let text = fs::read_to_string(source).map_err(|_| SavedConfigError::Source)?;
    let config = Config::from_toml_reported(&text)?;
    if config.profile_names().next().is_none() {
        return Err(SavedConfigError::Empty.into());
    }
    let root = checked_directory(true)?.ok_or(SavedConfigError::Directory)?;
    let path = root.join(format!("{name}.toml"));
    if regular_file(&path)? && !replace {
        return Err(SavedConfigError::Exists.into());
    }

    // Publish the exact bytes we validated. Never truncate the old copy, even
    // when a second writer wins the race after the existence check.
    let mut copy = NamedTempFile::new_in(root)?;
    copy.write_all(text.as_bytes())?;
    copy.as_file().sync_all()?;
    if replace {
        copy.persist(&path).map_err(|e| e.error)?;
    } else if let Err(e) = copy.persist_noclobber(&path) {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            return Err(SavedConfigError::Exists.into());
        }
        return Err(e.error.into());
    }
    writeln!(out, "Saved {name} to {path:?}")?;
    writeln!(out, "Preview with {CLI_NAME} explain --saved {name}")?;
    Ok(())
}

pub(crate) fn list(out: &mut impl Write, limit: u16, after: Option<&str>) -> Result<(), CliError> {
    if !(1..=100).contains(&limit) {
        return Err(CliError::InvalidOptions);
    }
    if let Some(cursor) = after {
        validate_name(cursor)?;
    }
    // Directory iteration is unordered. Keep only the smallest page of names.
    let mut page = BinaryHeap::new();
    let mut more = false;
    if let Some(root) = checked_directory(false)? {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let file = entry.file_name();
            let Some(name) = file.to_str().and_then(|s| s.strip_suffix(".toml")) else {
                continue;
            };
            if after.is_some_and(|a| name <= a)
                || validate_name(name).is_err()
                || !is_regular(&entry.metadata()?)
            {
                continue;
            }
            page.push(name.to_owned());
            if page.len() > usize::from(limit) {
                page.pop();
                more = true;
            }
        }
    }
    let names = page.into_sorted_vec();
    for name in &names {
        writeln!(out, "{name}")?;
    }
    if io::stdout().is_terminal() {
        if more && let Some(last) = names.last() {
            writeln!(
                out,
                "\nNext: {CLI_NAME} profile list --saved --limit {limit} --after {last}"
            )?;
        } else if names.is_empty() {
            writeln!(
                out,
                "No saved configurations on this page. Use {CLI_NAME} profile save FILE.toml to add one."
            )?;
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), SavedConfigError> {
    if !name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SavedConfigError::InvalidName);
    }
    if CONFIG_TEMPLATES
        .iter()
        .any(|p| p.0.eq_ignore_ascii_case(name))
    {
        return Err(SavedConfigError::ReservedName);
    }
    let upper = name.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
    {
        return Err(SavedConfigError::DeviceName);
    }
    Ok(())
}

fn directory() -> Result<PathBuf, SavedConfigError> {
    let variable = |key: &str| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    #[cfg(target_os = "linux")]
    let root = variable("XDG_CONFIG_HOME")
        .or_else(|| variable("HOME").map(|home| home.join(".config")))
        .map(|base| base.join("cageforge"));
    #[cfg(target_os = "macos")]
    let root = variable("HOME").map(|home| home.join("Library/Application Support/Cageforge"));
    #[cfg(windows)]
    let root = variable("LOCALAPPDATA").map(|base| base.join("Cageforge"));
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let root = variable("HOME").map(|home| home.join(".config/cageforge"));
    let root = root
        .filter(|p| p.is_absolute() && !contains_parent_traversal(p))
        .ok_or(SavedConfigError::Directory)?;
    Ok(root.join("profiles"))
}

// The platform configuration root is trusted. Check both managed components
// before descending, so a linked application directory cannot redirect a save.
fn checked_directory(create: bool) -> Result<Option<PathBuf>, CliError> {
    let root = directory()?;
    let application = root.parent().ok_or(SavedConfigError::Directory)?;
    #[cfg(windows)]
    if create {
        fs::create_dir_all(application.parent().ok_or(SavedConfigError::Directory)?)
            .map_err(|_| SavedConfigError::Directory)?;
    }
    for path in [application, &root] {
        #[cfg(windows)]
        if create {
            // Elevated Windows tokens can default to a group owner. Set the
            // user owner at creation and verify existing directories unchanged.
            match cageforge::create_owner_directory(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(SavedConfigError::Directory.into()),
            }
        }
        #[cfg(not(windows))]
        if create {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .recursive(true)
                .create(path)
                .map_err(|_| SavedConfigError::Directory)?;
        }
        if !create && let Err(error) = fs::symlink_metadata(path) {
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(SavedConfigError::Directory.into());
        }
        open_owner_directory(path, OwnerDirectoryPolicy::ExclusiveWrite)
            .map_err(|_| SavedConfigError::Directory)?;
    }
    Ok(Some(root))
}

fn regular_file(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_regular(&meta) => Ok(true),
        Ok(_) => Err(SavedConfigError::UnsafeFile.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn is_regular(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    metadata.is_file()
}
