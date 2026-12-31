// SPDX-License-Identifier: Apache-2.0

//! Shell integration. Never source a profile while inspecting PATH.

use std::fs::{self, Metadata};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use semver::Version;
use serde_json::Value;

use super::{Locations, command, records, safe_path, value};

pub(super) const SCRIPT: &str = "Shell";
pub(super) const CHECK: &str = "command -v cageforge-cli";
pub(super) const PREFIX: &str = "";

pub(super) fn locations(home: &Path) -> io::Result<(PathBuf, PathBuf)> {
    Ok((home.join(".local/bin"), home.join(".config")))
}

pub(super) fn link(meta: &Metadata) -> bool {
    meta.is_symlink()
}

pub(super) fn local(_path: &Path) -> bool {
    true
}

pub(super) fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub(super) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(super) fn brew_prefix(path: &Path) -> Option<PathBuf> {
    let resolved = fs::canonicalize(path).ok()?;
    let cellar = resolved.ancestors().nth(4)?;
    (cellar.file_name()? == "Cellar").then(|| cellar.parent().map(Path::to_owned))?
}

pub(super) fn brew_version(path: &Path) -> Option<Version> {
    let resolved = fs::canonicalize(path).ok()?;
    let keg = resolved.parent()?.parent()?;
    if !keg.parent()?.ends_with("Cellar/cageforge-cli") || !safe_path(keg) {
        return None;
    }
    let receipt = records::read(&keg.join("INSTALL_RECEIPT.json")).ok()??;
    let doc: Value = serde_json::from_str(&receipt).ok()?;
    let source = &doc["source"];
    if !source["path"].as_str()?.ends_with("/cageforge-cli.rb") {
        return None;
    }
    source["versions"]["stable"].as_str()?.parse().ok()
}

pub(super) fn answer(question: &str) -> io::Result<String> {
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    write!(tty, "{question} ")?;
    tty.flush()?;
    let mut answer = String::new();
    if io::BufReader::new(tty).read_line(&mut answer)? == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    super::install::line(&answer)
}

pub(super) struct ProfileEdit {
    pub path: PathBuf,
    pub previous: Option<String>,
    pub contents: Vec<u8>,
}

pub(super) fn profile(loc: &Locations, dir: &Path) -> io::Result<Option<ProfileEdit>> {
    let shell = value("SHELL").map(PathBuf::from);
    let shell = shell
        .as_deref()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str());
    let path = match shell {
        Some("zsh") => value("ZDOTDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| loc.home.clone())
            .join(".zshrc"),
        Some("bash") => [".bash_profile", ".bash_login", ".profile", ".bashrc"]
            .iter()
            .map(|f| loc.home.join(f))
            .find(|p| p.is_file())
            .unwrap_or_else(|| loc.home.join(".profile")),
        Some("fish") => loc
            .config
            .parent()
            .unwrap()
            .join("fish/conf.d/cageforge-cli.env.fish"),
        _ => loc.home.join(".profile"),
    };
    let old = records::read(&path)?;
    let previous = old.as_ref().map(|s| super::checksum(s.as_bytes()));
    let mut text = old.unwrap_or_default();
    let add = if shell == Some("fish") {
        let p = dir
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('\'', "\\'");
        format!("fish_add_path --append --path '{p}'")
    } else {
        let p = command(dir);
        format!("case \":$PATH:\" in *:{p}:*) ;; *) export PATH=\"${{PATH:+$PATH:}}\"{p} ;; esac")
    };
    if text.lines().any(|line| line == add) {
        return Ok(None);
    }
    text.push_str("\n# Cageforge CLI\n");
    text.push_str(&add);
    text.push('\n');
    Ok(Some(ProfileEdit {
        path,
        previous,
        contents: text.into_bytes(),
    }))
}
