// SPDX-License-Identifier: Apache-2.0

//! A failed pathname lookup cannot distinguish deletion from a rename.
//! Use only for settled records under the uninstall lease.

use std::fs::File;
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};

use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, NTFS_EXTENDED_VOLUME_DATA,
    NTFS_FILE_RECORD_OUTPUT_BUFFER, NTFS_VOLUME_DATA_BUFFER,
};
use zeroize::Zeroizing;

use crate::capability::state::{ManagedAclObject, MaterializedObject, PersistedFileIdentity};

const SLOT_MASK: u64 = (1 << 48) - 1;
const RECORD_START: usize = offset_of!(NTFS_FILE_RECORD_OUTPUT_BUFFER, FileRecordBuffer);

pub(super) fn confirmed_deleted(object: &ManagedAclObject) -> bool {
    identity_absent(object.path(), object.identity())
}

pub(super) fn confirmed_materialization_deleted(object: &MaterializedObject) -> bool {
    identity_absent(object.path(), object.identity())
        && identity_absent(object.marker_path(), object.marker_identity())
}

fn identity_absent(path: &Path, identity: &PersistedFileIdentity) -> bool {
    let Ok(reference) = u64::try_from(u128::from_le_bytes(identity.file_id)) else {
        return false;
    };
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let Prefix::VerbatimDisk(drive) = prefix.kind() else {
        return false;
    };
    let Some(volume) = open_volume(drive) else {
        return false;
    };
    let Some(size) = record_size(&volume, identity.volume_serial_number) else {
        return false;
    };
    // Never log or retain record contents. Only the record header is used.
    let mut output = Zeroizing::new(vec![0; size + size_of::<NTFS_FILE_RECORD_OUTPUT_BUFFER>()]);
    let index = (reference & SLOT_MASK).to_le_bytes();
    query(&volume, FSCTL_GET_NTFS_FILE_RECORD, &index, &mut output)
        .is_some_and(|bytes| proves_absence(reference, size, bytes))
}

#[allow(unsafe_code)]
fn open_volume(drive: u8) -> Option<File> {
    let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
    let mut path = [0u16; 50];
    // SAFETY: root is NUL-terminated and path has the supplied capacity.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), path.as_mut_ptr(), path.len() as u32)
    } == 0
    {
        return None;
    }
    let end = path.iter().position(|&c| c == 0)?;
    let guid = String::from_utf16(&path[..end]).ok()?;
    File::open(guid.strip_suffix('\\')?).ok()
}

fn record_size(volume: &File, serial: u64) -> Option<usize> {
    const BASE: usize = size_of::<NTFS_VOLUME_DATA_BUFFER>();
    let mut data = [0; BASE + size_of::<NTFS_EXTENDED_VOLUME_DATA>()];
    let bytes = query(volume, FSCTL_GET_NTFS_VOLUME_DATA, &[], &mut data)?;
    let size = offset_of!(NTFS_VOLUME_DATA_BUFFER, BytesPerFileRecordSegment);
    // The file record header layout below is specific to NTFS 3.1.
    if u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?) != serial
        || bytes.get(BASE + 4..BASE + 8)? != [3, 0, 1, 0]
    {
        return None;
    }
    let n = u32::from_le_bytes(bytes.get(size..size + 4)?.try_into().ok()?);
    (n.is_power_of_two() && (512..=65536).contains(&n)).then_some(n as usize)
}

// FSCTL_GET_NTFS_FILE_RECORD returns the highest occupied slot at or below
// the query. The NTFS file ID also includes the sequence of the original
// slot. FILE_RECORD_SEGMENT_HEADER stores that sequence at byte 16.
fn proves_absence(reference: u64, size: usize, bytes: &[u8]) -> bool {
    let Some((header, record)) = bytes.split_at_checked(RECORD_START) else {
        return false;
    };
    if record.len() != size
        || size < 48
        || &record[..4] != b"FILE"
        || header[8..12] != (size as u32).to_le_bytes()
        || record[22] & 1 == 0
    {
        return false;
    }
    let Ok(id) = header[..8].try_into() else {
        return false;
    };
    let returned = u64::from_le_bytes(id);
    let sequence = u16::from_le_bytes([record[16], record[17]]);
    let slot = reference & SLOT_MASK;
    let expected = (reference >> 48) as u16;
    expected != 0 && sequence != 0 && returned <= slot && (returned < slot || sequence != expected)
}

#[allow(unsafe_code)]
pub(super) fn query<'a>(
    volume: &File,
    code: u32,
    input: &[u8],
    output: &'a mut [u8],
) -> Option<&'a [u8]> {
    let mut written = 0;
    let ptr = if input.is_empty() {
        std::ptr::null()
    } else {
        input.as_ptr().cast()
    };
    // SAFETY: both buffers and the owned volume handle outlive this synchronous call.
    let ok = unsafe {
        DeviceIoControl(
            volume.as_raw_handle().cast(),
            code,
            ptr,
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    output.get(..written as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Simulate reuse and partial replies without depending on the NTFS allocator.
    #[test]
    fn only_a_free_slot_or_a_new_sequence_confirms_deletion() {
        const SIZE: usize = 1024;
        let mut reply = [0u8; RECORD_START + SIZE];
        let reference = (3u64 << 48) | 101;
        reply[..8].copy_from_slice(&101u64.to_le_bytes());
        reply[8..12].copy_from_slice(&(SIZE as u32).to_le_bytes());
        reply[RECORD_START..RECORD_START + 4].copy_from_slice(b"FILE");
        reply[RECORD_START + 16] = 3;
        reply[RECORD_START + 22] = 1;
        assert!(!proves_absence(reference, SIZE, &reply));
        reply[RECORD_START + 16] = 4;
        assert!(proves_absence(reference, SIZE, &reply));
        reply[0] = 102;
        assert!(!proves_absence(reference, SIZE, &reply));
        reply[0] = 100;
        assert!(proves_absence(reference, SIZE, &reply));
        for length in 0..reply.len() {
            assert!(!proves_absence(reference, SIZE, &reply[..length]));
        }
        for index in [9, RECORD_START, RECORD_START + 16, RECORD_START + 22] {
            let mut bad = reply;
            bad[index] = 0;
            assert!(!proves_absence(reference, SIZE, &bad));
        }
    }
}
