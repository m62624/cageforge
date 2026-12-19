// SPDX-License-Identifier: Apache-2.0

//! Persistent grants, snapshot pagination and owner-only replacement.
//! Every mutation holds the same advisory lock across read, edit and commit.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    GrantId, PermissionGrant, PermissionRequest, PermissionScope, PermissionSet, PlatformId,
    canonical_digest, unix_timestamp,
};

/// Safe metadata returned when listing persistent grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSummary {
    /// Stable grant identity.
    pub id: GrantId,
    /// Requesting tool identifier.
    pub tool_id: String,
    /// Requesting tool version.
    pub tool_version: String,
    /// Target platform.
    pub platform: PlatformId,
    /// Target architecture.
    pub architecture: String,
    /// Grant lifetime.
    pub scope: PermissionScope,
    /// Unix timestamp at which the grant was issued.
    pub issued_at: u64,
    /// Optional Unix expiration timestamp.
    pub expires_at: Option<u64>,
}

/// Opaque continuation token for one stable store snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPageCursor {
    snapshot: GrantId,
    last_id: GrantId,
}

/// One bounded page of persistent grant metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPage {
    entries: Vec<GrantSummary>,
    next_cursor: Option<GrantPageCursor>,
}

/// Input for one bounded persistent-grant listing operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPageRequest {
    page_size: NonZeroUsize,
    cursor: Option<GrantPageCursor>,
}

/// Result of removing one persistent grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeResult {
    /// Exactly one grant was removed.
    Revoked,
    /// No grant with that identity existed.
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGrant {
    request_digest: String,
    tool_id: String,
    tool_version: String,
    manifest_digest: String,
    config_digest: String,
    platform: PlatformId,
    architecture: String,
    approved: PermissionSet,
    scope: PermissionScope,
    expires_at: Option<u64>,
    issued_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoreDocument {
    schema_version: u32,
    #[serde(default)]
    grants: BTreeMap<String, StoredGrant>,
}

/// A versioned host-owned grant store whose current document is indexed per operation.
pub struct PermissionStore {
    path: PathBuf,
}

impl std::fmt::Debug for PermissionStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PermissionStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl PermissionStore {
    /// The current on-disk schema version.
    pub const SCHEMA_VERSION: u32 = 2;

    /// Opens an existing store or creates an empty in-memory store.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(StoreError::PathNotAbsolute { path });
        }
        if path.exists() {
            read_document(&path)?;
        }
        Ok(Self { path })
    }

    /// Returns the store path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Looks up a grant for an exact request digest.
    pub fn get(&self, request: &PermissionRequest) -> Result<Option<PermissionGrant>, StoreError> {
        // Refresh an existing file under the kernel lock so another process
        // cannot make this host observe a stale approval. Avoid creating a
        // lock sidecar for a store that has not been persisted yet. The OS
        // lock is the authority for cross-process coordination.
        let document = if self.path.exists() {
            let _lock = acquire_file_lock(&self.path)?;
            read_document(&self.path)?
        } else {
            empty_document()
        };
        Ok(document.grants.get(&request.digest()).and_then(|stored| {
            let metadata_matches = stored.request_digest == request.digest()
                && stored.tool_id == request.tool_id
                && stored.tool_version == request.tool_version
                && stored.manifest_digest == request.manifest_digest
                && stored.config_digest == request.config_digest
                && stored.platform == request.platform
                && stored.architecture == request.architecture;
            let grant = PermissionGrant {
                request_digest: stored.request_digest.clone(),
                approved: stored.approved.clone(),
                scope: stored.scope,
                expires_at: stored.expires_at,
                issued_at: stored.issued_at,
            };
            (metadata_matches
                && stored.scope == PermissionScope::Persistent
                && grant.matches(request)
                && grant.is_valid_at(unix_timestamp()))
            .then_some(grant)
        }))
    }

    /// Stores a grant and atomically replaces the document on disk.
    pub fn put(
        &self,
        grant: &PermissionGrant,
        request: &PermissionRequest,
    ) -> Result<(), StoreError> {
        if !grant.matches(request) {
            return Err(StoreError::GrantMismatch);
        }
        if grant.scope != PermissionScope::Persistent {
            return Err(StoreError::NonPersistentGrant);
        }
        let _lock = acquire_file_lock(&self.path)?;
        let mut document = if self.path.exists() {
            read_document(&self.path)?
        } else {
            empty_document()
        };
        document.grants.insert(
            request.digest(),
            StoredGrant {
                request_digest: grant.request_digest.clone(),
                tool_id: request.tool_id.clone(),
                tool_version: request.tool_version.clone(),
                manifest_digest: request.manifest_digest.clone(),
                config_digest: request.config_digest.clone(),
                platform: request.platform,
                architecture: request.architecture.clone(),
                approved: grant.approved.clone(),
                scope: grant.scope,
                expires_at: grant.expires_at,
                issued_at: grant.issued_at,
            },
        );
        write_document(&self.path, &document)?;
        Ok(())
    }

    /// Lists one bounded page of safe grant metadata.
    pub fn list_page(&self, request: GrantPageRequest) -> Result<GrantPage, StoreError> {
        let document = self.read_current_document()?;
        let snapshot = GrantId(canonical_digest(&document));
        if request
            .cursor()
            .is_some_and(|cursor| cursor.snapshot != snapshot)
        {
            return Err(StoreError::ListingSnapshotExpired);
        }

        let after = request.cursor().map(|cursor| cursor.last_id);
        let mut entries = Vec::with_capacity(request.page_size());
        let mut has_more = false;
        for (key, stored) in &document.grants {
            let id = GrantId::from_hex(key).map_err(|_| StoreError::InvalidGrantId)?;
            if after.is_some_and(|after| id <= after) {
                continue;
            }
            if entries.len() == request.page_size() {
                has_more = true;
                break;
            }
            entries.push(summary_from_stored(id, stored));
        }
        let next_cursor = if has_more {
            entries.last().map(|entry| GrantPageCursor {
                snapshot,
                last_id: entry.id,
            })
        } else {
            None
        };
        Ok(GrantPage {
            entries,
            next_cursor,
        })
    }

    /// Revokes one persistent grant for future launches.
    pub fn revoke(&self, id: GrantId) -> Result<RevokeResult, StoreError> {
        if !self.path.exists() {
            return Ok(RevokeResult::NotFound);
        }
        let _lock = acquire_file_lock(&self.path)?;
        let mut document = read_document(&self.path)?;
        if document.grants.remove(&id.to_hex()).is_none() {
            return Ok(RevokeResult::NotFound);
        }
        write_document(&self.path, &document)?;
        Ok(RevokeResult::Revoked)
    }

    /// Revokes all persistent grants while retaining the store file.
    pub fn revoke_all(&self) -> Result<(), StoreError> {
        if !self.path.exists() {
            return Ok(());
        }
        let _lock = acquire_file_lock(&self.path)?;
        let mut document = read_document(&self.path)?;
        document.grants.clear();
        write_document(&self.path, &document)?;
        Ok(())
    }

    fn read_current_document(&self) -> Result<StoreDocument, StoreError> {
        let document = if self.path.exists() {
            let _lock = acquire_file_lock(&self.path)?;
            read_document(&self.path)?
        } else {
            empty_document()
        };
        Ok(document)
    }
}

/// Errors returned by the persistent grant store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The store path must identify an absolute host-owned location.
    #[error("permission store path must be absolute: {path:?}")]
    PathNotAbsolute {
        /// The rejected path.
        path: PathBuf,
    },
    /// The store could not be read.
    #[error("cannot read permission store: {message}")]
    Read {
        /// The underlying I/O message.
        message: String,
    },
    /// The store contained invalid JSON or an invalid document.
    #[error("invalid permission store: {message}")]
    Format {
        /// The parser or validation message.
        message: String,
    },
    /// The store schema is newer than this library understands.
    #[error("unsupported permission store schema version {0}")]
    UnsupportedSchema(u32),
    /// The current process cannot safely use the store lock.
    #[error("permission store lock is poisoned")]
    Poisoned,
    /// The supplied grant does not match the supplied request.
    #[error("permission grant does not match request")]
    GrantMismatch,
    /// Session and launch grants must not be written to persistent storage.
    #[error("only persistent grants may be written to the permission store")]
    NonPersistentGrant,
    /// The store could not be written atomically.
    #[error("cannot write permission store: {message}")]
    Write {
        /// The underlying I/O or serialization message.
        message: String,
    },
    /// The requested grant identifier is invalid.
    #[error("invalid grant id")]
    InvalidGrantId,
    /// The requested grant does not exist.
    #[error("permission grant was not found")]
    GrantNotFound,
    /// The store changed between two pages.
    #[error("permission grant listing snapshot expired")]
    ListingSnapshotExpired,
    /// The page size is zero or exceeds the safe maximum.
    #[error("invalid permission grant page size {requested}; maximum is {maximum}")]
    InvalidPageSize {
        /// The requested page size.
        requested: usize,
        /// The maximum supported page size.
        maximum: usize,
    },
    /// The cursor was not produced by this store API.
    #[error("invalid permission grant listing cursor")]
    InvalidCursor,
    /// The operating-system lock could not be acquired.
    #[error("permission store lock failed: {message}")]
    StoreLocked {
        /// The underlying lock error.
        message: String,
    },
}

impl StoreError {
    fn read(error: io::Error) -> Self {
        Self::Read {
            message: error.to_string(),
        }
    }
    fn format(error: serde_json::Error) -> Self {
        Self::Format {
            message: error.to_string(),
        }
    }
    fn write(error: io::Error) -> Self {
        Self::Write {
            message: error.to_string(),
        }
    }
}

impl GrantPageCursor {
    /// Serializes the opaque cursor for a CLI or language binding.
    pub fn to_token(&self) -> String {
        format!("v1.{}.{}", self.snapshot, self.last_id)
    }

    /// Parses a cursor previously returned by [`GrantPage::next_cursor`].
    pub fn from_token(value: &str) -> Result<Self, StoreError> {
        let parts: Vec<_> = value.split('.').collect();
        if parts.len() != 3 || parts[0] != "v1" {
            return Err(StoreError::InvalidCursor);
        }
        let snapshot = GrantId::from_hex(parts[1]).map_err(|_| StoreError::InvalidCursor)?;
        let last_id = GrantId::from_hex(parts[2]).map_err(|_| StoreError::InvalidCursor)?;
        Ok(Self { snapshot, last_id })
    }
}

impl GrantPageRequest {
    /// Maximum number of summaries returned by one page.
    pub const MAX_PAGE_SIZE: usize = 1_000;

    /// Creates a bounded page request.
    pub fn new(page_size: usize, cursor: Option<GrantPageCursor>) -> Result<Self, StoreError> {
        let page_size = NonZeroUsize::new(page_size).ok_or(StoreError::InvalidPageSize {
            requested: page_size,
            maximum: Self::MAX_PAGE_SIZE,
        })?;
        if page_size.get() > Self::MAX_PAGE_SIZE {
            return Err(StoreError::InvalidPageSize {
                requested: page_size.get(),
                maximum: Self::MAX_PAGE_SIZE,
            });
        }
        Ok(Self { page_size, cursor })
    }

    /// Returns the requested page size.
    pub const fn page_size(&self) -> usize {
        self.page_size.get()
    }

    /// Returns the opaque continuation cursor, if any.
    pub fn cursor(&self) -> Option<&GrantPageCursor> {
        self.cursor.as_ref()
    }
}

impl GrantPage {
    /// Returns the summaries in this page.
    pub fn entries(&self) -> &[GrantSummary] {
        &self.entries
    }

    /// Returns the cursor for the next page, if this is not the end.
    pub fn next_cursor(&self) -> Option<&GrantPageCursor> {
        self.next_cursor.as_ref()
    }
}

fn summary_from_stored(id: GrantId, stored: &StoredGrant) -> GrantSummary {
    GrantSummary {
        id,
        tool_id: stored.tool_id.clone(),
        tool_version: stored.tool_version.clone(),
        platform: stored.platform,
        architecture: stored.architecture.clone(),
        scope: stored.scope,
        issued_at: stored.issued_at,
        expires_at: stored.expires_at,
    }
}

fn empty_document() -> StoreDocument {
    StoreDocument {
        schema_version: PermissionStore::SCHEMA_VERSION,
        grants: BTreeMap::new(),
    }
}

fn read_document(path: &Path) -> Result<StoreDocument, StoreError> {
    ensure_owner_only_permissions(path).map_err(StoreError::write)?;
    let bytes = fs::read(path).map_err(StoreError::read)?;
    let document: StoreDocument = serde_json::from_slice(&bytes).map_err(StoreError::format)?;
    if document.schema_version != PermissionStore::SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchema(document.schema_version));
    }
    for (key, grant) in &document.grants {
        let id = GrantId::from_hex(key).map_err(|_| StoreError::InvalidGrantId)?;
        if id.to_hex() != *key {
            return Err(StoreError::InvalidGrantId);
        }
        if grant.request_digest != *key {
            return Err(StoreError::Format {
                message: "grant key does not match request digest".to_owned(),
            });
        }
    }
    Ok(document)
}

fn write_document(path: &Path, document: &StoreDocument) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(StoreError::write)?;
    let bytes = serde_json::to_vec_pretty(document).map_err(StoreError::format)?;
    let mut staged = tempfile::Builder::new()
        .prefix("permissions.json.tmp.")
        .tempfile_in(parent)
        .map_err(StoreError::write)?;
    set_owner_only_permissions(staged.path()).map_err(StoreError::write)?;
    staged.write_all(&bytes).map_err(StoreError::write)?;
    staged.as_file().sync_all().map_err(StoreError::write)?;
    // Close the writer before replacement. TempPath owns cleanup on every error.
    staged
        .into_temp_path()
        .persist(path)
        .map_err(|error| StoreError::write(error.error))?;
    ensure_owner_only_permissions(path).map_err(StoreError::write)
}

fn acquire_file_lock(path: &Path) -> Result<FileLock, StoreError> {
    let lock_path = path.with_extension("json.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(StoreError::write)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(&lock_path).map_err(StoreError::write)?;
    set_owner_only_permissions(&lock_path).map_err(StoreError::write)?;
    ensure_owner_only_permissions(&lock_path).map_err(StoreError::write)?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LockFileEx};
        use windows_sys::Win32::System::IO::OVERLAPPED;
        let mut overlapped = OVERLAPPED::default();
        #[allow(unsafe_code)]
        let result = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if result == 0 {
            return Err(StoreError::StoreLocked {
                message: io::Error::last_os_error().to_string(),
            });
        }
        Ok(FileLock {
            file,
            #[allow(unused_mut)]
            overlapped,
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        #[allow(unsafe_code)]
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if result != 0 {
            return Err(StoreError::StoreLocked {
                message: io::Error::last_os_error().to_string(),
            });
        }
        Ok(FileLock { file })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(StoreError::write(io::Error::new(
            io::ErrorKind::Unsupported,
            "permission store locking is unsupported on this target",
        )))
    }
}

struct FileLock {
    file: std::fs::File,
    #[cfg(windows)]
    overlapped: windows_sys::Win32::System::IO::OVERLAPPED,
}

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        #[allow(unsafe_code)]
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
        unsafe {
            UnlockFileEx(
                self.file.as_raw_handle() as _,
                0,
                1,
                0,
                &mut self.overlapped,
            );
        }
    }
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(unix)]
fn ensure_owner_only_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission store is accessible by group or other users",
        ));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{GetLastError, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW};

    let path = wide_path(path)?;
    let descriptor_text = wide_text("D:P(A;;FA;;;OW)");
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor_text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    let result =
        if unsafe { SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, descriptor) } == 0 {
            Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ))
        } else {
            Ok(())
        };
    unsafe {
        LocalFree(descriptor as HLOCAL);
    }
    result
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn ensure_owner_only_permissions(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{GetLastError, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    let path = wide_path(path)?;
    let mut descriptor = std::ptr::null_mut();
    let error = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 || descriptor.is_null() {
        return Err(io::Error::from_raw_os_error(if error != 0 {
            error as i32
        } else {
            unsafe { GetLastError() as i32 }
        }));
    }
    let mut text = std::ptr::null_mut();
    let mut length = 0;
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            &mut length,
        )
    } != 0;
    let value = if converted && !text.is_null() {
        let value = unsafe { std::slice::from_raw_parts(text, length as usize) };
        String::from_utf16_lossy(value)
            .trim_end_matches('\0')
            .to_owned()
    } else {
        String::new()
    };
    unsafe {
        LocalFree(text as HLOCAL);
        LocalFree(descriptor as HLOCAL);
    }
    if !converted {
        return Err(io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    if value != "D:P(A;;FA;;;OW)" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission store must have an owner-only protected DACL",
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn set_owner_only_permissions(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "owner-only permission store protection is unsupported on this target",
    ))
}

#[cfg(not(any(unix, windows)))]
fn ensure_owner_only_permissions(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "owner-only permission store protection is unsupported on this target",
    ))
}

#[cfg(windows)]
fn wide_text(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let value = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission store path is not valid Unicode on Windows",
        )
    })?;
    Ok(wide_text(value))
}

#[cfg(test)]
mod tests {
    use super::{StoreError, empty_document, write_document};
    use std::fs;

    #[test]
    fn failed_replacement_removes_only_the_staged_file() {
        let parent = tempfile::tempdir().unwrap();
        // A directory cannot be replaced by a regular file on any supported OS.
        let destination = parent.path().join("permissions.json");
        fs::create_dir(&destination).unwrap();
        let sentinel = destination.join("keep");
        fs::write(&sentinel, b"original").unwrap();

        let result = write_document(&destination, &empty_document());

        assert!(matches!(result, Err(StoreError::Write { .. })));
        assert_eq!(fs::read(&sentinel).unwrap(), b"original");
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
    }
}
