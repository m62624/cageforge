// SPDX-License-Identifier: Apache-2.0

//! Handle-pinned Windows filesystem paths for ACL enforcement.

use std::ffi::OsString;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::ValidatedPathError;
use cageforge_path::{contains_parent_traversal, paths_equal};
use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo,
    GetDriveTypeW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetLongPathNameW,
    OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS, VOLUME_NAME_NT, WRITE_DAC,
};

use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

enum BatchTarget<'a> {
    Child(&'a ValidatedPath),
    Ancestor(&'a ValidatedPath),
}

pub(crate) struct ValidatedPath {
    handle: OwnedHandle,
    final_path: PathBuf,
    identity: FilesystemObjectIdentity,
    is_directory: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FilesystemObjectIdentity {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

/// Reused only for encoding names. The handle, identity and resolved name
/// are obtained anew on every open.
#[derive(Default)]
pub(super) struct PathBuffers {
    input: Vec<u16>,
    output: Vec<u16>,
    pub(super) nt_base: Option<Vec<u16>>,
}

impl ValidatedPath {
    /// Pin a policy boundary without requesting permission to change its DACL.
    pub(super) fn open_for_container(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(super) fn open_for_acl_inspection(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE)
    }

    pub(crate) fn open_for_acl(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    // Metadata-only handles do not reliably deny rename on NTFS. Take a
    // data/list handle for the duration of each background DACL restoration.
    // If the caller lacks this right, leave the record for a later pass.
    pub(super) fn pin_for_maintenance(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | WRITE_DAC | FILE_READ_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(crate) fn open_file_for_readback(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    // Use a metadata-only handle on the same directory, never a raw volume.
    // Share delete so that an idle session does not prevent a rename.
    pub(super) fn journal_reader(&self) -> Option<File> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE};
        let reader = Self::open(
            self.final_path(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .ok()?;
        (reader.identity() == self.identity()).then(|| File::from(reader.handle))
    }

    pub(crate) fn open_file_for_execution(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(path, READ_CONTROL | FILE_GENERIC_READ, FILE_SHARE_READ)
    }

    pub(crate) fn open_for_cleanup(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | WRITE_DAC | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(crate) fn open_file_for_cleanup(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | WRITE_DAC | DELETE | FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(crate) fn final_path(&self) -> &Path {
        &self.final_path
    }

    pub(super) fn into_pin(self) -> File {
        File::from(self.handle)
    }

    pub(super) fn into_final_path(self) -> PathBuf {
        self.final_path
    }

    pub(crate) fn raw_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.as_raw_handle() as _
    }

    pub(crate) fn identity(&self) -> &FilesystemObjectIdentity {
        &self.identity
    }

    pub(crate) const fn is_directory(&self) -> bool {
        self.is_directory
    }

    pub(crate) fn try_clone_file(&self) -> std::io::Result<File> {
        self.handle.try_clone().map(File::from)
    }

    /// Query once per candidate batch. The drive type is a scheduling
    /// hint only. Each child still needs an independently verified handle.
    #[allow(unsafe_code)]
    pub(super) fn is_fixed_directory(&self) -> bool {
        let Some(Component::Prefix(prefix)) = self.final_path.components().next() else {
            return false;
        };
        let Prefix::VerbatimDisk(letter) = prefix.kind() else {
            return false;
        };
        let drive = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
        self.is_directory && unsafe { GetDriveTypeW(drive.as_ptr()) } == DRIVE_FIXED
    }

    // Check the live name and identity again after the group intent reaches disk.
    #[allow(unsafe_code)]
    pub(super) fn is_current_leaf(
        &self,
        buffers: &mut PathBuffers,
    ) -> Result<bool, ValidatedPathError> {
        let path = self.final_path();
        if validate_object_kind(path, self.raw_handle())?
            || object_identity(path, self.raw_handle())? != self.identity
        {
            return Ok(false);
        }
        let n = buffers.read_units(path, true, |_, p, n| unsafe {
            GetFinalPathNameByHandleW(self.raw_handle(), p, n, VOLUME_NAME_DOS)
        })?;
        Ok(path
            .as_os_str()
            .encode_wide()
            .eq(buffers.output[..n].iter().copied()))
    }

    pub(super) fn is_current_directory(&self) -> Result<bool, ValidatedPathError> {
        Ok(validate_object_kind(&self.final_path, self.raw_handle())?
            && object_identity(&self.final_path, self.raw_handle())? == self.identity)
    }

    // Bind the volume-relative spelling to the retained directory. If either
    // spelling is unavailable or ambiguous, use full DOS verification instead.
    #[allow(unsafe_code)]
    pub(super) fn batch_name(&self) -> Option<Vec<u16>> {
        if !self.is_fixed_directory() {
            return None;
        }
        let path = self.final_path();
        let mut b = PathBuffers::default();
        let dos = b
            .query(path, true, |_, p, n| unsafe {
                GetFinalPathNameByHandleW(self.raw_handle(), p, n, VOLUME_NAME_DOS)
            })
            .ok()?;
        if dos.as_os_str() != path.as_os_str() {
            return None;
        }
        let nt = b
            .query(path, true, |_, p, n| unsafe {
                GetFinalPathNameByHandleW(self.raw_handle(), p, n, VOLUME_NAME_NT)
            })
            .ok()?;
        let device = nt.to_str()?.strip_prefix(r"\Device\HarddiskVolume")?;
        let (id, suffix) = device.split_once('\\')?;
        let (letter, relative) = path.to_str()?.strip_prefix(r"\\?\")?.split_once(r":\")?;
        if id.is_empty()
            || !id.bytes().all(|c| c.is_ascii_digit())
            || letter.len() != 1
            || relative.is_empty()
            || relative != suffix
            || relative.contains(['~', ':'])
        {
            return None;
        }
        // Include the separator so a longer sibling prefix cannot match.
        Some(
            nt.as_os_str()
                .encode_wide()
                .chain([u16::from(b'\\')])
                .collect(),
        )
    }

    // NTFS can ignore share flags on metadata-only handles. Request data
    // access (list access on a directory) so a rename conflicts with the pin.
    // Never read file contents. If pinning fails, do not start a group.
    pub(super) fn pin_batch_member(path: &Path) -> Result<Self, ValidatedPathError> {
        Self::open(
            path,
            READ_CONTROL | FILE_READ_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(super) fn pin_batch_child(
        &self,
        path: &Path,
        buffers: &mut PathBuffers,
    ) -> Result<Self, ValidatedPathError> {
        Self::open_buffered(
            path,
            READ_CONTROL | FILE_READ_DATA | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            buffers,
            Some(BatchTarget::Child(self)),
        )
    }

    pub(super) fn open_acl_child(
        &self,
        path: &Path,
        buffers: &mut PathBuffers,
    ) -> Result<Self, ValidatedPathError> {
        Self::open_buffered(
            path,
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            buffers,
            Some(BatchTarget::Child(self)),
        )
    }

    /// Reopen the pinned directory itself, never an intermediate directory
    /// or another path that happens to share its volume.
    pub(super) fn reopen_acl_ancestor(
        &self,
        buffers: &mut PathBuffers,
    ) -> Result<Self, ValidatedPathError> {
        Self::open_buffered(
            self.final_path(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            buffers,
            Some(BatchTarget::Ancestor(self)),
        )
    }

    fn open(path: &Path, access: u32, share_mode: u32) -> Result<Self, ValidatedPathError> {
        Self::open_buffered(path, access, share_mode, &mut PathBuffers::default(), None)
    }

    pub(super) fn open_acl_buffered(
        path: &Path,
        buffers: &mut PathBuffers,
    ) -> Result<Self, ValidatedPathError> {
        Self::open_buffered(
            path,
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            buffers,
            None,
        )
    }

    #[allow(unsafe_code)]
    fn open_buffered(
        path: &Path,
        access: u32,
        share_mode: u32,
        buffers: &mut PathBuffers,
        target: Option<BatchTarget<'_>>,
    ) -> Result<Self, ValidatedPathError> {
        buffers.encode(path)?;
        let handle = unsafe {
            CreateFileW(
                buffers.input.as_ptr(),
                access,
                share_mode,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let code = unsafe { GetLastError() };
            return Err(ValidatedPathError::Open {
                path: path.to_path_buf(),
                code,
            });
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
        let is_directory = validate_object_kind(path, handle.as_raw_handle() as _)?;
        let identity = object_identity(path, handle.as_raw_handle() as _)?;
        let parent = match target {
            Some(BatchTarget::Child(directory)) => Some(directory),
            _ => None,
        };
        let leaf = parent
            .filter(|directory| {
                !is_directory
                    && identity.volume_serial_number == directory.identity.volume_serial_number
            })
            .and_then(|directory| direct_leaf(path, &directory.final_path));
        let same_ancestor = matches!(target, Some(BatchTarget::Ancestor(root))
            if is_directory && identity == root.identity);
        if (same_ancestor || leaf.is_some())
            && buffers.nt_base.is_some()
            && let Ok(len) = buffers.read_units(path, true, |_, p, n| unsafe {
                GetFinalPathNameByHandleW(handle.as_raw_handle() as _, p, n, VOLUME_NAME_NT)
            })
            && let Some(base) = buffers.nt_base.as_deref()
            && match leaf {
                Some(name) => exact_nt_child(&buffers.output[..len], base, name),
                None => exact_nt_directory(&buffers.output[..len], base),
            }
        {
            return Ok(Self {
                handle,
                final_path: path.to_path_buf(),
                identity,
                is_directory,
            });
        }
        let final_path = buffers.query(path, true, |_, out, len| unsafe {
            GetFinalPathNameByHandleW(handle.as_raw_handle() as _, out, len, VOLUME_NAME_DOS)
        })?;
        // GetFinalPathNameByHandleW returned the normalized DOS name.
        // Skip the second pathname lookup only for an exact, same-volume
        // direct child of the retained directory. Short-name candidates,
        // streams, directories and spelling differences use full validation.
        let exact_child = parent.is_some_and(|directory| {
            !is_directory
                && identity.volume_serial_number == directory.identity.volume_serial_number
                && path.as_os_str() == final_path.as_os_str()
                && path.parent().map(Path::as_os_str) == Some(directory.final_path.as_os_str())
                && !buffers.input.contains(&u16::from(b'~'))
                && path
                    .file_name()
                    .is_some_and(|name| !name.encode_wide().any(|u| u == u16::from(b':')))
        });
        if !exact_child {
            let expanded_path = buffers.query(path, false, |input, out, len| unsafe {
                GetLongPathNameW(input, out, len)
            })?;
            if !paths_equal(&expanded_path, &final_path) {
                return Err(ValidatedPathError::FinalPathMismatch {
                    requested: path.to_path_buf(),
                    final_path,
                });
            }
        }
        Ok(Self {
            handle,
            final_path,
            identity,
            is_directory,
        })
    }
}

/// Read a path identity for host approval. Never request permission to change its ACL.
#[doc(hidden)]
pub fn approval_identity(path: &Path) -> Result<(u64, [u8; 16]), ValidatedPathError> {
    let opened = ValidatedPath::open_for_container(path)?;
    Ok((
        opened.identity.volume_serial_number,
        opened.identity.file_id,
    ))
}

impl FilesystemObjectIdentity {
    pub(crate) const fn volume_serial_number(&self) -> u64 {
        self.volume_serial_number
    }

    pub(crate) const fn file_id(&self) -> &[u8; 16] {
        &self.file_id
    }
}

impl PathBuffers {
    fn encode(&mut self, path: &Path) -> Result<(), ValidatedPathError> {
        if !path.is_absolute() {
            return Err(ValidatedPathError::Relative {
                path: path.to_owned(),
            });
        }
        if contains_parent_traversal(path) {
            return Err(ValidatedPathError::ParentTraversal {
                path: path.to_owned(),
            });
        }
        self.input.clear();
        self.input.extend(path.as_os_str().encode_wide());
        if self.input.contains(&0) {
            return Err(ValidatedPathError::Nul {
                path: path.to_owned(),
            });
        }
        self.input.push(0);
        Ok(())
    }

    fn query(
        &mut self,
        path: &Path,
        final_name: bool,
        read: impl FnMut(*const u16, *mut u16, u32) -> u32,
    ) -> Result<PathBuf, ValidatedPathError> {
        let len = self.read_units(path, final_name, read)?;
        Ok(PathBuf::from(OsString::from_wide(&self.output[..len])))
    }

    #[allow(unsafe_code)]
    fn read_units(
        &mut self,
        path: &Path,
        final_name: bool,
        mut read: impl FnMut(*const u16, *mut u16, u32) -> u32,
    ) -> Result<usize, ValidatedPathError> {
        let invalid_length = || {
            if final_name {
                ValidatedPathError::FinalPathLength {
                    path: path.to_owned(),
                }
            } else {
                ValidatedPathError::LongPathLength {
                    path: path.to_owned(),
                }
            }
        };
        // Both W APIs report required size including NUL on overflow and
        // actual length excluding NUL on success. Bound retries on rename.
        let mut capacity = self.output.len().max(self.input.len().saturating_add(8));
        for _ in 0..2 {
            let size = u32::try_from(capacity).map_err(|_| invalid_length())?;
            self.output.resize(capacity, 0);
            let length = read(self.input.as_ptr(), self.output.as_mut_ptr(), size);
            if length == 0 {
                let code = unsafe { GetLastError() };
                return Err(if final_name {
                    ValidatedPathError::FinalPathRead {
                        path: path.to_owned(),
                        code,
                    }
                } else {
                    ValidatedPathError::LongPathRead {
                        path: path.to_owned(),
                        code,
                    }
                });
            }
            if length < size {
                return Ok(length as usize);
            }
            capacity = length.checked_add(1).ok_or_else(invalid_length)? as usize;
        }
        Err(invalid_length())
    }
}

// Only exact verbatim spellings qualify. Component iteration would
// normalize repeated separators and dot components before comparison.
fn direct_leaf<'a>(path: &'a Path, directory: &Path) -> Option<&'a str> {
    let suffix = path
        .as_os_str()
        .as_encoded_bytes()
        .strip_prefix(directory.as_os_str().as_encoded_bytes())?
        .strip_prefix(b"\\")?;
    let name = std::str::from_utf8(suffix).ok()?;
    (!name.is_empty() && !name.contains(['~', ':', '/', '\\']) && !name.ends_with([' ', '.']))
        .then_some(name)
}

// The base includes one separator for child comparisons. A directory
// must match the complete name preceding it, never just a prefix.
fn exact_nt_directory(actual: &[u16], base: &[u16]) -> bool {
    base.strip_suffix(&[u16::from(b'\\')]) == Some(actual)
}

fn exact_nt_child(actual: &[u16], base: &[u16], name: &str) -> bool {
    actual
        .strip_prefix(base)
        .is_some_and(|suffix| suffix.iter().copied().eq(name.encode_utf16()))
}

#[allow(unsafe_code)]
fn validate_object_kind(
    path: &Path,
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<bool, ValidatedPathError> {
    let mut attributes = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&raw mut attributes).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return Err(ValidatedPathError::AttributeRead {
            path: path.to_path_buf(),
            code: unsafe { GetLastError() },
        });
    }
    if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Err(ValidatedPathError::ReparsePoint {
            path: path.to_path_buf(),
        })
    } else {
        Ok(attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0)
    }
}

#[allow(unsafe_code)]
fn object_identity(
    path: &Path,
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<FilesystemObjectIdentity, ValidatedPathError> {
    let mut identity = windows_sys::Win32::Storage::FileSystem::FILE_ID_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            windows_sys::Win32::Storage::FileSystem::FileIdInfo,
            (&raw mut identity).cast(),
            size_of::<windows_sys::Win32::Storage::FileSystem::FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(ValidatedPathError::ObjectIdentityRead {
            path: path.to_path_buf(),
            code: unsafe { GetLastError() },
        });
    }
    Ok(FilesystemObjectIdentity {
        volume_serial_number: identity.VolumeSerialNumber,
        file_id: identity.FileId.Identifier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_reuses_only_storage_and_rejects_invalid_names() {
        let mut buffers = PathBuffers::default();
        for path in ["a", r"C:\a\..\b", "C:\\a\0b"] {
            assert!(buffers.encode(Path::new(path)).is_err());
        }
        for path in [r"C:\test\café", r"C:\j"] {
            buffers.encode(Path::new(path)).unwrap();
            assert_eq!(
                buffers.input,
                path.encode_utf16().chain([0]).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn only_exact_unambiguous_children_use_the_nt_name() {
        let parent = Path::new(r"\\?\C:\dir");
        for raw in [
            r"\\?\C:\dir2\a",
            r"\\?\C:\DIR\a",
            r"\\?\C:\dir",
            r"\\?\C:\dir\",
            r"\\?\C:\dir\\a",
            r"\\?\C:\dir\a\b",
            r"\\?\C:\dir\file.",
            r"\\?\C:\dir\a ",
            r"\\?\C:\dir\a~1",
            r"\\?\C:\dir\a:b",
            r"\\?\C:\dir\a/b",
            r"\\?\C:\dir\.\a",
        ] {
            assert_eq!(direct_leaf(Path::new(raw), parent), None, "{raw}");
        }
        let raw = PathBuf::from(OsString::from_wide(&[0xd801]));
        assert!(direct_leaf(&parent.join(raw), parent).is_none());
        let path = parent.join("Файл-🦀");
        let leaf = direct_leaf(&path, parent).unwrap();
        let base = r"\Device\HarddiskVolume3\dir\"
            .encode_utf16()
            .collect::<Vec<_>>();
        let actual = r"\Device\HarddiskVolume3\dir\Файл-🦀"
            .encode_utf16()
            .collect::<Vec<_>>();
        assert!(exact_nt_child(&actual, &base, leaf));
        assert!(!exact_nt_child(&actual, &base, "файл-🦀"));
        assert!(!exact_nt_child(&actual[..actual.len() - 1], &base, leaf));
        assert!(!exact_nt_child(&actual[1..], &base, leaf));
    }

    #[test]
    fn ancestor_name_requires_the_exact_device_and_entire_directory() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        let base = wide(r"\Device\HarddiskVolume3\Café\Пример\");
        let name = wide(r"\Device\HarddiskVolume3\Café\Пример");
        assert!(exact_nt_directory(&name, &base));
        assert!(!exact_nt_directory(&name, &name));
        for other in [
            r"\Device\HarddiskVolume4\Café\Пример",
            r"\Device\HarddiskVolume3\Café\пример",
            r"\Device\HarddiskVolume3\Café",
            r"\Device\HarddiskVolume3\Café\Пример2",
            r"\Device\HarddiskVolume3\Café\Пример\child",
        ] {
            assert!(!exact_nt_directory(&wide(other), &base));
        }
    }

    #[test]
    fn buffered_queries_retry_required_length_and_ignore_stale_tail() {
        let mut buffers = PathBuffers::default();
        let path = Path::new(r"C:\leaf");
        for name in ["a".repeat(520), "z".to_owned()] {
            let units = name.encode_utf16().collect::<Vec<_>>();
            let mut calls = 0;
            let output = buffers
                .query(path, true, |_, out, size| {
                    calls += 1;
                    if size as usize <= units.len() {
                        return (units.len() + 1) as u32;
                    }
                    #[allow(unsafe_code)]
                    unsafe {
                        std::ptr::copy_nonoverlapping(units.as_ptr(), out, units.len());
                    }
                    units.len() as u32
                })
                .unwrap();
            assert_eq!(output, Path::new(&name));
            assert_eq!(calls, if units.len() > 1 { 2 } else { 1 });
        }
    }
}
