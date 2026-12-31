// SPDX-License-Identifier: Apache-2.0

//! Immediate, read-only Windows Installer actions. AppSearch runs before
//! CustomizeDlg and is not repeated for an edited target. Check the actual
//! directory in the execute sequence before removing any older MSI.
//!
//! This module is embedded in the MSI, never installed or run as a program.
//! It takes no commands, parses no script and never launches another process.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::{Path, PathBuf, Prefix};
use std::ptr::null;

const INSTALL_FAILURE: u32 = 1603;
const MACHINE: i32 = 4;
const LOCAL: i32 = 3;
const REPARSE_POINT: u32 = 0x400;
const FILES: [(&str, &str); 3] = [
    ("cageforge-cli.exe", env!("CAGEFORGE_MSI_CLI")),
    ("cageforge-windows-setup.exe", env!("CAGEFORGE_MSI_SETUP")),
    (
        "cageforge-windows-command-runner.exe",
        env!("CAGEFORGE_MSI_RUNNER"),
    ),
];

#[repr(C)]
#[derive(Default)]
struct FileStandardInfo {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
}

// The two 64-bit MSI targets use the same Windows system ABI. Keep this
// bootstrap independent of the application and the guest's Rust registry.
#[link(name = "msi")]
unsafe extern "system" {
    fn MsiGetPropertyW(msi: u32, key: *const u16, out: *mut u16, size: *mut u32) -> u32;
    fn MsiSetPropertyW(msi: u32, key: *const u16, value: *const u16) -> u32;
    fn MsiGetTargetPathW(msi: u32, name: *const u16, out: *mut u16, size: *mut u32) -> u32;
    fn MsiEnumRelatedProductsW(code: *const u16, reserved: u32, index: u32, out: *mut u16) -> u32;
    fn MsiGetComponentPathExW(
        product: *const u16,
        id: *const u16,
        sid: *const u16,
        context: i32,
        out: *mut u16,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetFileInformationByHandleEx(
        file: RawHandle,
        class: i32,
        out: *mut FileStandardInfo,
        size: u32,
    ) -> i32;
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn read(msi: u32, key: &str, target: bool) -> Option<PathBuf> {
    let mut buffer = vec![0; 32_768];
    let mut size = buffer.len() as u32;
    let call = if target {
        MsiGetTargetPathW
    } else {
        MsiGetPropertyW
    };
    // SAFETY: MSI supplies a session handle. The key is terminated and
    // buffer has size WCHARs, including space for the trailing zero.
    let result = unsafe { call(msi, wide(key).as_ptr(), buffer.as_mut_ptr(), &mut size) };
    (result == 0 && size != 0).then(|| PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
}

fn report(msi: u32, key: &str, value: &OsStr) -> u32 {
    // SAFETY: Both strings remain valid for the entire call. Property names
    // are private literals. No discovered value is used as a command or path
    // to change the installation.
    unsafe { MsiSetPropertyW(msi, wide(key).as_ptr(), wide(value).as_ptr()) }
}

// Skip network roots and reject links at every existing level, including
// the chosen destination itself. Missing parent directories are expected.
fn exists(path: &Path) -> Result<bool, ()> {
    let Some(std::path::Component::Prefix(prefix)) = path.components().next() else {
        return Err(());
    };
    if !path.is_absolute() || !matches!(prefix.kind(), Prefix::Disk(_)) {
        return Err(());
    }
    let root = path.ancestors().last().ok_or(())?;
    // SAFETY: The local drive root is a terminated Unicode path.
    if !matches!(unsafe { GetDriveTypeW(wide(root).as_ptr()) }, 2 | 3 | 6) {
        return Err(());
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(());
        }
        current.push(component);
        if current == prefix.as_os_str() || current == root {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_attributes() & REPARSE_POINT == 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            _ => return Err(()),
        }
    }
    Ok(true)
}

fn single_file(path: &Path) -> bool {
    // A registered path may now be a hard link to an unrelated file.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_STANDARD_INFO: i32 = 1;
    let Ok(file) = fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let mut info = FileStandardInfo::default();
    // SAFETY: The handle is borrowed from the open file and the structure
    // matches FILE_STANDARD_INFO for the requested information class.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_STANDARD_INFO,
            &mut info,
            size_of::<FileStandardInfo>() as u32,
        )
    };
    ok != 0
        && info.number_of_links == 1
        && info.delete_pending == 0
        && info.directory == 0
        && file
            .metadata()
            .is_ok_and(|m| m.file_attributes() & REPARSE_POINT == 0)
}

fn owned(path: &Path, component: &str) -> bool {
    let family = wide(env!("CAGEFORGE_MSI_UPGRADE"));
    let component = wide(component);
    let mut registered = vec![0; 32_768];
    let mut product = [0; 39];
    for index in 0.. {
        // SAFETY: The family GUID is terminated. Product GUIDs fit exactly
        // 39 WCHARs, including braces and a trailing zero.
        if unsafe { MsiEnumRelatedProductsW(family.as_ptr(), 0, index, product.as_mut_ptr()) } != 0
        {
            break;
        }
        let mut size = registered.len() as u32;
        // SAFETY: Use only the machine context with its required null SID.
        let state = unsafe {
            MsiGetComponentPathExW(
                product.as_ptr(),
                component.as_ptr(),
                null(),
                MACHINE,
                registered.as_mut_ptr(),
                &mut size,
            )
        };
        if state == LOCAL && OsString::from_wide(&registered[..size as usize]) == path.as_os_str() {
            return true;
        }
    }
    false
}

#[unsafe(no_mangle)]
pub extern "system" fn CheckDestination(msi: u32) -> u32 {
    let Some(bin) = read(msi, "Bin", true) else {
        return INSTALL_FAILURE;
    };
    for (filename, component) in FILES {
        let path = bin.join(filename);
        match exists(&path) {
            Ok(false) => {}
            Ok(true) if owned(&path, component) && single_file(&path) => {}
            _ => return report(msi, "CageforgeConflict", path.as_os_str()),
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn FindUserCopies(msi: u32) -> u32 {
    // Use Windows Installer's client folder. The service account's
    // environment must never be mistaken for the initiating user's.
    let Some(local) = read(msi, "LocalAppDataFolder", false) else {
        return 0;
    };
    let mut roots = vec![local.join(r"Programs\Cageforge")];
    if let Some(profile) = local.parent().and_then(Path::parent)
        && profile
            .join(r"AppData\Local")
            .as_os_str()
            .eq_ignore_ascii_case(local.as_os_str().to_string_lossy().trim_end_matches('\\'))
    {
        roots.push(profile.join(".cargo"));
    }
    if std::env::var_os("LOCALAPPDATA").is_some_and(|dir| Path::new(&dir) == local) {
        for key in ["CARGO_HOME", "CAGEFORGE_CLI_INSTALL_DIR"] {
            if let Some(dir) = std::env::var_os(key) {
                roots.push(PathBuf::from(dir));
            }
        }
    }
    let mut paths = Vec::new();
    for root in roots {
        let path = root.join(r"bin\cageforge-cli.exe");
        if exists(&path) == Ok(true) && path.is_file() && !paths.contains(&path) {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        return 0;
    }
    let lines = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join("\r\n");
    report(msi, "CageforgeCopies", OsStr::new(&lines))
}
