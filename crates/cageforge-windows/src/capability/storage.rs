// SPDX-License-Identifier: Apache-2.0

//! Protected files shared by the installer and runtime. Byte zero controls
//! SQLite mutations. The same handle checks apply to settings under byte five.
//! Setup and the runtime use their own descriptor verifiers on these exact handles.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL,
    FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
    FileRenameInfo, GetFileInformationByHandle, MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL,
    SetFileInformationByHandle,
};

use super::{
    CAPABILITY_STATE_NAME, CapabilityState, CapabilityStateError,
    database::{DatabaseError, Migration},
    journal,
};
use crate::{native_strings::wide_path, setup_pinned_file};

pub(crate) struct Files<'a> {
    pub(crate) path: &'a Path,
    pub(crate) owner: &'a str,
    pub(crate) verify: fn(&Path, &File, &str) -> io::Result<()>,
}

/// Hold verified, non-delete-shared handles for the whole SQLite connection
/// lifetime. The database engine must never create files by an unchecked path.
pub(crate) struct ProtectedDatabase {
    pub(super) path: PathBuf,
    pub(super) file: File,
    pub(super) read_only: bool,
    pub(super) staged: bool,
    _rollback: Option<File>,
    _directory: File,
}

struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

type Result<T> = std::result::Result<T, DatabaseError>;

impl Files<'_> {
    // The caller holds the mutation lock. Leave all recovery to open().
    #[allow(dead_code)] // Elevated setup never reuses launch snapshots.
    pub(crate) fn clean_database(&self) -> Result<Option<ProtectedDatabase>> {
        if !exists(self.path)?
            || !exists(&self.path.with_extension("db-journal"))?
            || exists(&self.path.with_extension("intent"))?
            || exists(&self.path.with_extension("db.next"))?
        {
            return Ok(None);
        }
        let db = self.database(self.path, false, false)?;
        if let Some(journal) = &db._rollback
            && journal.metadata()?.len() == 0
        {
            return Ok(Some(db));
        }
        Ok(None)
    }

    // An archive is published by renaming the checkpoint, without a
    // rollback file. Inspect it like an unpublished read-only checkpoint
    // until the first retry creates its own protected rollback sidecar.
    pub(crate) fn read_retired(&self, group: Option<&str>) -> Result<(usize, ProtectedDatabase)> {
        if retired_group(self.path)? != group {
            return Err(DatabaseError::Invalid);
        }
        self.require_settled_files()?;
        let no_rollback = !exists(&self.path.with_extension("db-journal"))?;
        let db = self.database(self.path, true, no_rollback)?;
        if let Some(rollback) = &db._rollback
            && rollback.metadata()?.len() != 0
        {
            return Err(DatabaseError::Invalid);
        }
        let image = db.read()?;
        let state = image.state;
        let name = state.retired_name(group)?;
        if self.path.file_name() != Some(std::ffi::OsStr::new(&name))
            || image.active.is_some()
            || image.migration.is_some()
            || !state.named_pipe_acls.is_empty()
            || state.pending_acl_mutation.is_some()
            || state.pending_inherited_acl_release.is_some()
            || state.pending_materialization.is_some()
        {
            return Err(DatabaseError::Invalid);
        }
        // A validated pending removal points at a materialized object
        // already counted here. Discard never executes that operation.
        self.recheck(self.path, &db.file)?;
        self.require_settled_files()?;
        let journal = self.path.with_extension("db-journal");
        if let Some(rollback) = &db._rollback {
            self.recheck(&journal, rollback)?;
        } else if exists(&journal)? {
            return Err(DatabaseError::Invalid);
        }
        Ok((
            state.acl_objects.paths.len() + state.materialized_objects.len(),
            db,
        ))
    }

    // The caller holds the mutation lock and has validated this checkpoint.
    // Reopen it for deletion, then repeat the digest and ownership checks
    // on the same handle that will be passed to rename or delete.
    pub(crate) fn retire_handle(&self, digest: [u8; 32]) -> Result<File> {
        let live = self.path.file_name() == Some(std::ffi::OsStr::new(CAPABILITY_STATE_NAME));
        if !live {
            retired_group(self.path)?;
        }
        self.require_settled_files()?;
        let db = self.open_file(self.path, DELETE)?;
        if cleanup_digest(&db)? != digest {
            return Err(DatabaseError::Invalid);
        }
        let journal = self.path.with_extension("db-journal");
        let rollback = if live || exists(&journal)? {
            let file = self.open_file(&journal, DELETE)?;
            if file.metadata()?.len() != 0 {
                return Err(DatabaseError::Invalid);
            }
            Some(file)
        } else {
            None
        };
        self.require_settled_files()?;
        self.recheck(self.path, &db)?;
        if let Some(file) = rollback {
            self.recheck(&journal, &file)?;
            delete(&file)?;
        } else if exists(&journal)? {
            return Err(DatabaseError::Invalid);
        }
        Ok(db)
    }

    pub(crate) fn recheck(&self, path: &Path, file: &File) -> Result<()> {
        setup_pinned_file::verify_open_path(path, file.as_raw_handle() as _, false)?;
        self.check(path, file)
    }

    // No replay, migration, SQLite recovery or sidecar creation during
    // inspection or discard. An interrupted write requires normal recovery.
    pub(crate) fn require_settled_files(&self) -> Result<()> {
        for extension in [
            "intent",
            "db.next",
            "db-wal",
            "db-shm",
            "json",
            "json.backup",
            "json.next",
        ] {
            if exists(&self.path.with_extension(extension))? {
                return Err(DatabaseError::Invalid);
            }
        }
        Ok(())
    }

    #[allow(dead_code)] // Elevated setup always uses a mutating open.
    pub(crate) fn inspect(&self) -> Result<CapabilityState> {
        self.inspect_with_maintenance().map(|(state, _)| state)
    }

    pub(crate) fn inspect_with_maintenance(
        &self,
    ) -> Result<(CapabilityState, Option<super::database::Maintenance>)> {
        if !exists(self.path)? {
            let file = self.open_file(&self.path.with_extension("json"), 0)?;
            return Ok((CapabilityState::decode(&read_all(file)?)?, None));
        }
        let mut snapshot = self.database(self.path, true, false)?.read()?;
        if let Some(seed) = snapshot.active {
            let wal = self.open_file(&self.path.with_extension("intent"), 0)?;
            snapshot.state.replay_log(seed, &read_all(wal)?)?;
        }
        Ok((snapshot.state, snapshot.maintenance))
    }

    /// Only elevated installation without a setup marker supplies a constructor.
    pub(crate) fn open(
        &self,
        fresh: Option<fn() -> std::result::Result<CapabilityState, CapabilityStateError>>,
    ) -> Result<(CapabilityState, ProtectedDatabase)> {
        let stage = self.path.with_extension("db.next");
        if !exists(self.path)? {
            if exists(&self.path.with_extension("intent"))?
                || exists(&self.path.with_extension("db-journal"))?
            {
                return Err(DatabaseError::Invalid);
            }
            return self.initialize(&stage, fresh);
        }
        let file = self.database(self.path, false, false)?;
        let mut snapshot = file.read()?;
        self.remove_if_present(&stage)?;
        if let Some(source) = snapshot.migration {
            self.finish_migration(&file, &source)?;
        }
        let log = self.path.with_extension("intent");
        if let Some(seed) = snapshot.active {
            let mut wal = self.open_file(&log, DELETE)?;
            let mut bytes = Vec::new();
            wal.read_to_end(&mut bytes)?;
            snapshot.state.acl_objects.changed = Some(Default::default());
            let pins = snapshot.state.replay_log(seed, &bytes)?;
            file.checkpoint(&mut snapshot.state, None)?;
            delete(&wal)?;
            drop(pins);
        } else {
            // Creation precedes arming, and disarming precedes deletion.
            self.remove_if_present(&log)?;
        }
        Ok((snapshot.state, file))
    }

    fn initialize(
        &self,
        stage: &Path,
        fresh: Option<fn() -> std::result::Result<CapabilityState, CapabilityStateError>>,
    ) -> Result<(CapabilityState, ProtectedDatabase)> {
        let legacy = self.path.with_extension("json");
        let backup = self.path.with_extension("json.backup");
        let use_backup = !exists(&legacy)?;
        let (mut state, source) = if !use_backup || exists(&backup)? {
            let path = if use_backup { &backup } else { &legacy };
            let bytes = read_all(self.open_file(path, 0)?)?;
            let state = CapabilityState::decode(&bytes)?;
            (
                state,
                Some(Migration {
                    backup: use_backup,
                    digest: journal::digest(&bytes),
                }),
            )
        } else {
            if exists(&self.path.with_extension("json.next"))? {
                return Err(DatabaseError::Invalid);
            }
            (fresh.ok_or(DatabaseError::Invalid)?()?, None)
        };
        self.remove_if_present(stage)?;
        drop(self.create(stage)?);
        self.database(stage, false, true)?
            .checkpoint(&mut state, source.as_ref())?;
        self.database(stage, true, true)?
            .verify_checkpoint(&mut state, source.as_ref())?;
        publish(stage, self.path)?;
        let file = self.database(self.path, false, false)?;
        file.verify_checkpoint(&mut state, source.as_ref())?;
        if let Some(source) = source {
            self.finish_migration(&file, &source)?;
        }
        Ok((state, file))
    }

    fn finish_migration(&self, db: &ProtectedDatabase, source: &Migration) -> Result<()> {
        let path = self
            .path
            .with_extension(if source.backup { "json.backup" } else { "json" });
        if exists(&path)? {
            let mut file = self.open_file(&path, DELETE)?;
            let mut original = Vec::new();
            file.read_to_end(&mut original)?;
            if journal::digest(&original) != source.digest {
                return Err(DatabaseError::Invalid);
            }
            self.remove_if_present(&self.path.with_extension("json.next"))?;
            if !source.backup {
                self.remove_if_present(&self.path.with_extension("json.backup"))?;
            }
            delete(&file)?;
        }
        db.retire_source()
    }

    pub(crate) fn database(
        &self,
        path: &Path,
        read_only: bool,
        staged: bool,
    ) -> Result<ProtectedDatabase> {
        let directory = setup_pinned_file::open_with_options(
            path.parent().ok_or(DatabaseError::Invalid)?,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            true,
            true,
        )?;
        let pin = |path: &Path| -> Result<File> {
            let file = setup_pinned_file::open_with_options(
                path,
                FILE_GENERIC_READ | READ_CONTROL | if read_only { 0 } else { FILE_GENERIC_WRITE },
                FILE_SHARE_READ | if read_only { 0 } else { FILE_SHARE_WRITE },
                false,
                true,
            )?;
            self.check(path, &file)?;
            Ok(file)
        };
        let file = pin(path)?;
        // Reject a foreign SQLite journal mode before SQLite can open any
        // auxiliary paths. Only the rollback journal is part of this store.
        let suffix = |name: &str| {
            let mut value = path.as_os_str().to_owned();
            value.push(name);
            PathBuf::from(value)
        };
        let journal = suffix("-journal");
        if exists(&suffix("-wal"))? || exists(&suffix("-shm"))? || (staged && exists(&journal)?) {
            return Err(DatabaseError::Invalid);
        }
        let len = file.metadata()?.len();
        if !staged || read_only {
            let mut header = [0; 20];
            (&file).read_exact(&mut header)?;
            if !header.starts_with(b"SQLite format 3\0") || header[18..] != [1, 1] {
                return Err(DatabaseError::Invalid);
            }
        } else if len != 0 {
            return Err(DatabaseError::Invalid);
        }
        let rollback = if staged {
            None
        } else {
            if !exists(&journal)? {
                if read_only {
                    return Err(DatabaseError::Invalid);
                }
                drop(self.create(&journal)?);
            }
            Some(pin(&journal)?)
        };
        Ok(ProtectedDatabase {
            path: path.to_owned(),
            file,
            read_only,
            staged,
            _rollback: rollback,
            _directory: directory,
        })
    }

    pub(crate) fn open_file(&self, path: &Path, extra: u32) -> Result<File> {
        let file = setup_pinned_file::open_with_options(
            path,
            FILE_GENERIC_READ | READ_CONTROL | extra,
            FILE_SHARE_READ,
            false,
            true,
        )?;
        self.check(path, &file)?;
        Ok(file)
    }

    fn check(&self, path: &Path, file: &File) -> Result<()> {
        single_link_identity(file)?;
        (self.verify)(path, file, self.owner)?;
        Ok(())
    }

    pub(crate) fn remove_if_present(&self, path: &Path) -> Result<()> {
        if exists(path)? {
            delete(&self.open_file(path, DELETE)?)?;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn create(&self, path: &Path) -> Result<File> {
        let parent = path.parent().ok_or(DatabaseError::Invalid)?;
        let _parent = setup_pinned_file::open_with_options(
            parent,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            true,
            true,
        )?;
        let descriptor = LocalSecurityDescriptor::new(self.owner)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateFileW(
                wide_path(path).as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL | DELETE,
                FILE_SHARE_READ,
                &raw const attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_handle(handle as _) };
        setup_pinned_file::verify_open_path(path, handle, false)?;
        self.check(path, &file)?;
        Ok(file)
    }
}

impl ProtectedDatabase {
    #[allow(dead_code)] // Elevated setup never reuses launch snapshots.
    pub(crate) fn image_len(&self) -> Option<usize> {
        self.file.metadata().ok()?.len().try_into().ok()
    }

    /// Read through the verified handle only, under the SQLite transaction.
    /// A short, failed or inconsistent read cannot confirm an image.
    #[allow(dead_code)] // Elevated setup never reuses launch snapshots.
    pub(crate) fn visit_image(&self, visit: impl FnMut(&[u8]) -> bool) -> Option<()> {
        visit_image(&self.file, visit)
    }

    pub(crate) fn cleanup_digest(&self) -> Result<[u8; 32]> {
        cleanup_digest(&self.file)
    }

    #[allow(dead_code)] // Only the runtime reopens launch snapshots.
    pub(crate) fn identity(&self) -> Result<(u32, u32, u32)> {
        single_link_identity(&self.file)
    }
}

impl LocalSecurityDescriptor {
    #[allow(unsafe_code)]
    fn new(owner: &str) -> Result<Self> {
        if owner.contains('\0') {
            return Err(DatabaseError::Invalid);
        }
        let sddl = format!("O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner})");
        let wide = sddl
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut ptr = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut ptr,
                std::ptr::null_mut(),
            )
        } == 0
            || ptr.is_null()
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(ptr))
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0 as HLOCAL);
        }
    }
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn read_all(mut file: File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[allow(unsafe_code)]
fn publish(staged: &Path, path: &Path) -> io::Result<()> {
    if unsafe {
        MoveFileExW(
            wide_path(staged).as_ptr(),
            wide_path(path).as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Rename a verified, single-link handle in the pinned directory. Only
// settings updates replace an existing file. A recovery archive never does.
#[allow(unsafe_code)]
pub(crate) fn rename(file: &File, path: &Path, replace: bool) -> io::Result<()> {
    let name: Vec<u16> = path.as_os_str().encode_wide().collect();
    let bytes = size_of_val(name.as_slice());
    let length = size_of::<FILE_RENAME_INFO>() + bytes;
    let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).FileNameLength = bytes.try_into().map_err(io::Error::other)?;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
        if SetFileInformationByHandle(
            file.as_raw_handle() as _,
            FileRenameInfo,
            info.cast(),
            length.try_into().map_err(io::Error::other)?,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn delete(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as _,
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn single_link_identity(file: &File) -> Result<(u32, u32, u32)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &raw mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if info.nNumberOfLinks != 1 {
        return Err(DatabaseError::Invalid);
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

// Retired databases never occupy a live setup name. Bind the original
// group to the namespace so an earlier installation cannot be confused
// with the group now registered under the same Windows name.
impl CapabilityState {
    pub(crate) fn retired_name(&self, group: Option<&str>) -> Result<String> {
        use sha2::{Digest, Sha256};
        if let Some(sid) = group
            && (!sid.starts_with("S-1-5-21-") || super::canonical_sid(sid)? != sid)
        {
            return Err(DatabaseError::Invalid);
        }
        let group = group.unwrap_or("none");
        let mut hash = Sha256::new();
        hash.update(self.namespace_sid.as_bytes());
        hash.update([0]);
        hash.update(group.as_bytes());
        let tag: String = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(format!("recovery-{group}.{tag}.db"))
    }
}

pub(crate) fn retired_databases(directory: &Path) -> Result<Vec<(PathBuf, Option<String>)>> {
    let mut records = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with("recovery-") && name.ends_with(".db"))
        {
            let group = retired_group(&path)?.map(str::to_owned);
            records.push((path, group));
        }
    }
    records.sort_unstable();
    Ok(records)
}

pub(crate) fn retired_group(path: &Path) -> Result<Option<&str>> {
    let (group, tag) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("recovery-"))
        .and_then(|n| n.strip_suffix(".db"))
        .and_then(|n| n.split_once('.'))
        .ok_or(DatabaseError::Invalid)?;
    if tag.len() != 64 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DatabaseError::Invalid);
    }
    if group == "none" {
        return Ok(None);
    }
    if !group.starts_with("S-1-5-21-") || super::canonical_sid(group)? != group {
        return Err(DatabaseError::Invalid);
    }
    Ok(Some(group))
}

fn visit_image(file: &File, mut visit: impl FnMut(&[u8]) -> bool) -> Option<()> {
    use std::os::windows::fs::FileExt;
    let length = file.metadata().ok()?.len();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut offset = 0;
    while offset < length {
        let n = file.seek_read(&mut buffer, offset).ok()?;
        if n == 0 || !visit(&buffer[..n]) {
            return None;
        }
        offset += n as u64;
    }
    (offset == length && file.metadata().ok()?.len() == length).then_some(())
}

fn cleanup_digest(file: &File) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    visit_image(file, |block| {
        hash.update(block);
        true
    })
    .ok_or(DatabaseError::Invalid)?;
    Ok(hash.finalize().into())
}
