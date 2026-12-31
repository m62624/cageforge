// SPDX-License-Identifier: Apache-2.0

//! Inspect local paths without following junctions or other reparse points.
//! Only update the current user's unexpanded Path, after committing the files.

use std::ffi::OsString;
use std::fs::Metadata;
use std::io::{self, IsTerminal, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetDriveTypeW};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ,
    REG_SZ, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows_sys::core::w;

use super::{same, value};

pub(super) const SCRIPT: &str = "PowerShell";
pub(super) const CHECK: &str = "Get-Command cageforge-cli -All";
pub(super) const PREFIX: &str = "& ";

struct EnvironmentKey(HKEY);

pub(super) fn locations(_: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let local = PathBuf::from(
        value("LOCALAPPDATA").ok_or_else(|| io::Error::other("LOCALAPPDATA is missing."))?,
    );
    Ok((local.join("Programs").join("Cageforge").join("bin"), local))
}

pub(super) fn link(meta: &Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[allow(unsafe_code)]
pub(super) fn local(path: &Path) -> bool {
    let mut components = path.components();
    let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) =
        (components.next(), components.next())
    else {
        return false;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return false;
    };
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a terminated drive root. Only fixed, removable or RAM disks.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6) {
        return false;
    }
    if !components
        .all(|c| matches!(c, Component::Normal(s) if !s.as_encoded_bytes().contains(&b':')))
    {
        return false;
    }
    // Inspect one component at a time from the drive down. Reading the leaf
    // first would already have followed a parent junction onto a remote share.
    // Missing components are expected for a new destination.
    for part in path
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .skip(1)
    {
        match std::fs::symlink_metadata(part) {
            Ok(meta) if !link(&meta) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
            _ => return false,
        }
    }
    true
}

pub(super) fn executable(path: &Path) -> bool {
    local(path) && path.is_file()
}

pub(super) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub(super) fn answer(question: &str) -> io::Result<String> {
    if value("CAGEFORGE_CLI_NONINTERACTIVE").is_some() || !io::stdin().is_terminal() {
        return Err(io::Error::other("No interactive terminal."));
    }
    eprint!("{question} ");
    io::stderr().flush()?;
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    super::install::line(&answer)
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[allow(unsafe_code)]
impl Drop for EnvironmentKey {
    fn drop(&mut self) {
        // SAFETY: successful open transferred exactly one registry handle.
        unsafe { RegCloseKey(self.0) };
    }
}

#[allow(unsafe_code)]
impl EnvironmentKey {
    fn read(&self) -> io::Result<(u32, OsString)> {
        let mut buf = vec![0u16; 32768];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = 0;
        // SAFETY: a live key and a writable, byte-counted UTF-16 buffer.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                w!("Path"),
                null(),
                &mut kind,
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok((REG_EXPAND_SZ, OsString::new()));
        }
        check(code)?;
        if !matches!(kind, REG_SZ | REG_EXPAND_SZ) || !bytes.is_multiple_of(2) {
            return Err(io::Error::other("Cannot safely update the user's Path."));
        }
        let units = &buf[..bytes as usize / 2];
        let units = units.strip_suffix(&[0]).unwrap_or(units);
        if units.contains(&0) {
            return Err(io::Error::other("Unexpected NUL in Path."));
        }
        Ok((kind, OsString::from_wide(units)))
    }
}

// Only attribute a stale directory. Lookup order comes from the actual
// environment and CreateEnvironmentBlock, never these separate values.
#[allow(unsafe_code)]
pub(super) fn path_scope(dir: &Path) -> &'static str {
    let includes = |root, key| {
        let mut buffer = vec![0u16; 32768];
        let mut bytes = (buffer.len() * 2) as u32;
        // SAFETY: The predefined roots and static UTF-16 names below remain
        // valid. The byte count describes the entire writable buffer.
        let rc = unsafe {
            RegGetValueW(
                root,
                key,
                w!("Path"),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc != ERROR_SUCCESS || !bytes.is_multiple_of(2) {
            return false;
        }
        let path = &buffer[..bytes as usize / 2];
        let path = OsString::from_wide(path.strip_suffix(&[0]).unwrap_or(path));
        std::env::split_paths(&path).any(|p| same(&p, dir))
    };
    let user = includes(HKEY_CURRENT_USER, w!("Environment"));
    let system = includes(
        HKEY_LOCAL_MACHINE,
        w!("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"),
    );
    match (user, system) {
        (true, true) => "User and System PATH",
        (true, false) => "User PATH",
        (false, true) => "System PATH",
        _ => "PATH (source unknown)",
    }
}

#[allow(unsafe_code)]
pub(super) fn append_path(dir: &Path) -> io::Result<bool> {
    let mut key = null_mut();
    // SAFETY: the constant is terminated and key is an output location.
    check(unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!("Environment"),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut key,
        )
    })?;
    let key = EnvironmentKey(key);
    let old = key.read()?;
    if std::env::split_paths(&old.1).any(|p| same(&p, dir)) {
        return Ok(false);
    }
    let mut new = old.1.clone();
    if !new.is_empty() && !new.to_string_lossy().ends_with(';') {
        new.push(";")
    }
    new.push(dir);
    let units: Vec<_> = new.encode_wide().chain([0]).collect();
    if units.len() > 32767 || old != key.read()? {
        return Err(io::Error::other(
            "Path changed or would exceed the Windows limit.",
        ));
    }
    // SAFETY: terminated UTF-16 and size include the final NUL. Notify shell
    // windows after success without passing any pointer owned by another app.
    unsafe {
        check(RegSetValueExW(
            key.0,
            w!("Path"),
            0,
            old.0,
            units.as_ptr().cast(),
            (units.len() * 2) as u32,
        ))?;
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w!("Environment") as isize,
            SMTO_ABORTIFHUNG,
            1000,
            null_mut(),
        );
    }
    Ok(true)
}

// MoveFileExW alone cannot replace a destination that we keep open to
// validate its identity. std::fs::rename supports this on modern NTFS.
// Require delete sharing first so that a busy executable blocks the update.
pub(super) fn replace(
    mut file: tempfile::NamedTempFile,
    dest: &Path,
) -> Result<std::fs::File, tempfile::PersistError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let result = std::fs::File::options()
        .access_mode(DELETE)
        .open(dest)
        .and_then(|_guard| std::fs::rename(file.path(), dest));
    if let Err(error) = result {
        return Err(tempfile::PersistError { error, file });
    }
    file.disable_cleanup(true);
    Ok(file.into_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_absolute_local_paths_are_candidates() {
        for path in [
            r"\\server\share\bin",
            r"\\?\UNC\server\share\bin",
            r"\\.\pipe\test",
            r"\bin",
            r"C:bin",
            r"C:\bin\..\other",
            r"C:\bin\file:stream",
        ] {
            assert!(!local(Path::new(path)), "{path}");
        }
        let root = tempfile::tempdir().unwrap();
        assert!(local(root.path()));
        assert!(local(&root.path().join(r"new\bin\cageforge-cli.exe")));
    }
}
