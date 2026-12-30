// SPDX-License-Identifier: Apache-2.0

//! Cache transactions commit the validated file list last. An interrupted
//! transaction leaves a pending record which prevents mixed generations.

use super::{HelperError, Layout, MAX_RECORD, Manifest, NEXT, NativeHelpers, Payload, RECORD};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    Read(Layout),
    Write,
}

pub(super) fn root() -> Result<PathBuf, HelperError> {
    let env = |k| {
        std::env::var_os(k)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    #[cfg(target_os = "linux")]
    {
        Ok(env("XDG_DATA_HOME")
            .or_else(|| env("HOME").map(|p| p.join(".local/share")))
            .ok_or(HelperError::Directory)?
            .join("cageforge/helpers"))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(env("HOME")
            .ok_or(HelperError::Directory)?
            .join("Library/Application Support/Cageforge/helpers"))
    }
    #[cfg(windows)]
    {
        Ok(env("LOCALAPPDATA")
            .ok_or(HelperError::Directory)?
            .join("Cageforge")
            .join("helpers"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = env;
        Err(HelperError::Directory)
    }
}

pub(super) fn absolute(path: &Path) -> Result<(), HelperError> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err(HelperError::Unsafe(path.to_owned()));
    }
    Ok(())
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, HelperError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => Err(HelperError::Unsafe(path.into())),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn exists(path: &Path) -> Result<bool, HelperError> {
    Ok(metadata(path)?.is_some())
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(super) fn uid() -> u32 {
    // SAFETY: geteuid takes no parameters or pointers.
    unsafe { libc::geteuid() }
}

fn check(
    path: &Path,
    m: &fs::Metadata,
    dir: bool,
    leaf: bool,
    access: Access,
) -> Result<(), HelperError> {
    if (dir && !m.is_dir()) || (!dir && !m.is_file()) {
        return Err(HelperError::Unsafe(path.into()));
    }
    #[cfg(unix)]
    {
        // User namespaces may map the filesystem root owner to an overflow UID.
        let system = dir && !leaf && m.uid() == fs::metadata("/")?.uid();
        let sticky = system && m.mode() & 0o1000 != 0;
        if !dir && m.nlink() != 1 {
            return Err(HelperError::Unsafe(path.into()));
        }
        // Package input is never a cache or a trust root. Authenticate the
        // private executable copy even if the installer used umask 002.
        let forbidden = match access {
            Access::Read(Layout::Package) => 0o002,
            Access::Read(Layout::Managed) | Access::Write => 0o022,
        };
        let reason = if m.uid() != uid() && m.uid() != 0 && !system {
            cageforge_permissions::OwnerDirectoryError::OwnerMismatch
        } else if !sticky && m.mode() & forbidden != 0 {
            cageforge_permissions::OwnerDirectoryError::ExcessAccess
        } else {
            return Ok(());
        };
        if access == Access::Read(Layout::Package) {
            return Err(HelperError::Permissions(path.into(), reason));
        }
        Err(HelperError::Unsafe(path.into()))
    }
    #[cfg(windows)]
    {
        let _ = (leaf, access);
        super::windows::check(path, m)
    }
    #[cfg(not(any(windows, unix)))]
    Err(HelperError::Unsafe(path.into()))
}

pub(super) fn directory(path: &Path, create: bool) -> Result<bool, HelperError> {
    inspect(
        path,
        if create {
            Access::Write
        } else {
            Access::Read(Layout::Managed)
        },
    )
}

pub(super) fn inspect(path: &Path, access: Access) -> Result<bool, HelperError> {
    absolute(path)?;
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if !part.has_root() {
            continue;
        }
        let m = match metadata(part)? {
            Some(m) => m,
            None if access != Access::Write => return Ok(false),
            None => {
                #[cfg(windows)]
                let created = cageforge_permissions::create_owner_directory(part);
                #[cfg(not(windows))]
                let created = {
                    let builder = fs::DirBuilder::new();
                    #[cfg(unix)]
                    let mut builder = builder;
                    #[cfg(unix)]
                    builder.mode(0o700);
                    builder.create(part)
                };
                match created {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e.into()),
                }
                fs::symlink_metadata(part)?
            }
        };
        check(part, &m, true, part == path, access)?;
    }
    match access {
        Access::Read(Layout::Package) => cageforge_permissions::open_package_directory(path),
        Access::Read(Layout::Managed) | Access::Write => {
            cageforge_permissions::open_owner_directory(
                path,
                cageforge_permissions::OwnerDirectoryPolicy::ExclusiveWrite,
            )
        }
    }
    .map_err(|source| HelperError::Permissions(path.into(), source))?;
    Ok(true)
}

fn open(path: &Path, access: Access) -> Result<File, HelperError> {
    let write = access == Access::Write;
    if let Some(m) = metadata(path)? {
        check(path, &m, false, true, access)?
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(write);
    #[cfg(not(windows))]
    opts.create(write);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(windows)]
    let file = if write {
        match cageforge_permissions::create_owner_file(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => opts.open(path)?,
            Err(e) => return Err(e.into()),
        }
    } else {
        opts.open(path)?
    };
    #[cfg(not(windows))]
    let file = opts.open(path)?;
    check(path, &file.metadata()?, false, true, access)?;
    #[cfg(windows)]
    super::windows::check_links(path, &file)?;
    match access {
        Access::Read(Layout::Package) => cageforge_permissions::verify_package_file(&file),
        #[cfg(windows)]
        Access::Read(Layout::Managed) | Access::Write => cageforge_permissions::verify_owner_file(
            &file,
            cageforge_permissions::OwnerDirectoryPolicy::ExclusiveWrite,
        ),
        #[cfg(not(windows))]
        Access::Read(Layout::Managed) | Access::Write => Ok(()),
    }
    .map_err(|source| HelperError::Permissions(path.into(), source))?;
    Ok(file)
}

pub(super) fn lock(dir: &Path) -> Result<File, HelperError> {
    let file = open(&dir.join(".cageforge.lock"), Access::Write)?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>, HelperError> {
    read_component(path, limit, Layout::Managed, false)
}

pub(super) fn read_component(
    path: &Path,
    limit: u64,
    layout: Layout,
    executable: bool,
) -> Result<Vec<u8>, HelperError> {
    let file = open(path, Access::Read(layout))?;
    #[cfg(unix)]
    if executable && file.metadata()?.mode() & 0o6100 != 0o100 {
        return Err(HelperError::Unsafe(path.into()));
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(HelperError::Unsafe(path.into()));
    }
    Ok(bytes)
}

fn stage(
    dir: &Path,
    bytes: &[u8],
    executable: bool,
) -> Result<tempfile::NamedTempFile, HelperError> {
    #[cfg(windows)]
    let mut temp =
        tempfile::Builder::new().make_in(dir, cageforge_permissions::create_owner_file)?;
    #[cfg(not(windows))]
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    temp.as_file().sync_all()?;
    Ok(temp)
}

pub(super) fn publish(
    set: &NativeHelpers,
    content: Vec<Payload>,
    replace: bool,
) -> Result<(), HelperError> {
    if content.len() != set.files().len() {
        return Err(HelperError::InvalidManifest);
    }
    for (file, payload) in set.files().iter().zip(&content) {
        if payload.name != file.name || payload.bytes.len() as u64 > super::MAX_FILE {
            return Err(HelperError::InvalidManifest);
        }
        file.check(&payload.bytes, set.role(file)?)?;
    }
    let dir = set.directory();
    let record = set.manifest()?;
    let pending = dir.join(NEXT);
    let committed = dir.join(RECORD);
    let mut existing = false;
    for path in [&pending, &committed] {
        if !exists(path)? {
            continue;
        }
        existing = true;
        let old: Manifest = serde_json::from_slice(&read(path, MAX_RECORD)?)?;
        if !replace
            || old.schema != 1
            || old.target != set.target()
            || old.version != set.version()
            || old
                .files
                .iter()
                .map(|f| &f.name)
                .ne(set.files().iter().map(|f| &f.name))
        {
            return Err(HelperError::Conflict(dir.to_owned()));
        }
    }
    let mut staged = Vec::new();
    for (file, payload) in set.files().iter().zip(content) {
        let path = dir.join(&file.name);
        let occupied = exists(&path)?;
        if occupied {
            // Windows exposes the link count and ownership checks through the open handle.
            open(&path, Access::Read(Layout::Managed))?;
            if !existing {
                return Err(HelperError::Conflict(dir.to_owned()));
            }
        }
        staged.push((
            stage(dir, &payload.bytes, set.role(file)?.executable())?,
            path,
            occupied,
        ));
    }
    stage(dir, &record, false)?
        .persist(&pending)
        .map_err(|e| e.error)?;
    for (temp, path, occupied) in staged {
        if occupied {
            temp.persist(path)
        } else {
            temp.persist_noclobber(path)
        }
        .map_err(|e| e.error)?;
    }
    set.verify()?;
    fs::rename(&pending, &committed)?;
    Ok(())
}

pub(super) fn remove(set: &NativeHelpers) -> Result<(), HelperError> {
    let pending = set.directory.join(NEXT);
    fs::rename(set.directory.join(RECORD), &pending)?;
    for file in set.files() {
        fs::remove_file(set.directory.join(&file.name))?;
    }
    fs::remove_file(pending)?;
    Ok(())
}

pub(super) fn native_binary(data: &[u8]) -> bool {
    let arm = cfg!(target_arch = "aarch64");
    if !arm && !cfg!(target_arch = "x86_64") {
        return false;
    }
    if cfg!(target_os = "linux") {
        data.starts_with(b"\x7fELF\x02\x01")
            && data.get(18..20) == Some(if arm { &[183, 0] } else { &[62, 0] })
    } else if cfg!(target_os = "macos") {
        data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe, if arm { 12 } else { 7 }, 0, 0, 1])
    } else if cfg!(windows) {
        pe_machine(data) == Some(if arm { 0xaa64 } else { 0x8664 })
    } else {
        false
    }
}

// PE/COFF places the file offset of the PE signature in the final
// four bytes of the 64-byte DOS header. Machine follows the signature.
pub(super) fn pe_machine(data: &[u8]) -> Option<u16> {
    const DOS_HEADER_SIZE: usize = 64;
    let dos = data.get(..DOS_HEADER_SIZE)?;
    if !dos.starts_with(b"MZ") {
        return None;
    }
    let offset = u32::from_le_bytes(dos[0x3c..].try_into().ok()?) as usize;
    if offset < DOS_HEADER_SIZE {
        return None;
    }
    let coff = data.get(offset..)?.strip_prefix(b"PE\0\0")?;
    Some(u16::from_le_bytes(coff.get(..2)?.try_into().ok()?))
}
