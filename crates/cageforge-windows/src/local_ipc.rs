// SPDX-License-Identifier: Apache-2.0

//! Recover saved named-pipe DACLs from previously recorded transactions.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use thiserror::Error;
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, GetLastError, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SE_KERNEL_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAclInformation,
    GetSecurityDescriptorControl, PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};

use crate::capability::state::PersistedDacl;
use crate::capability::store::{CapabilityStateStore, CapabilityStateStoreError};
use crate::native_strings::wide;

const MAX_PIPE_ACL_BYTES: usize = u16::MAX as usize;

/// A native local-IPC setup failure. It is wrapped by the public backend error
/// without collapsing the native error category.
#[derive(Debug, Error)]
pub enum WindowsLocalIpcError {
    #[error("failed to coordinate Windows named-pipe ACLs: {0}")]
    Lock(#[from] CapabilityStateStoreError),
    #[error("failed to read the named-pipe DACL for {name:?}: Windows error {code}")]
    DescriptorRead { name: String, code: u32 },
    #[error("named-pipe DACL for {name:?} is absent or malformed")]
    DescriptorInvalid { name: String },
    #[error("failed to apply the named-pipe DACL for {name:?}: Windows error {code}")]
    DescriptorWrite { name: String, code: u32 },
    #[error("named-pipe DACL for {name:?} changed outside Cageforge while the child was active")]
    DescriptorDrift { name: String },
    #[error("failed to restore the named-pipe DACL for {name:?}: Windows error {code}")]
    DescriptorRestore { name: String, code: u32 },
}

#[derive(Clone, PartialEq, Eq)]
struct AclSnapshot {
    words: Vec<u32>,
    bytes: usize,
    protected: bool,
}

struct LocalSecurityDescriptor(*mut c_void);

#[allow(unsafe_code)]
impl AclSnapshot {
    fn as_acl(&self) -> *const ACL {
        self.words.as_ptr().cast()
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

pub(crate) fn recover_named_pipe_acls(
    state: &CapabilityStateStore,
) -> Result<(), WindowsLocalIpcError> {
    let Some(_lease) = state.try_acquire_local_ipc_lease()? else {
        // Another Cageforge child owns the launch-scoped ACL transaction.
        // Its durable journal is live, not stale; recovery will run after
        // that owner releases the system lock.
        return Ok(());
    };
    let mut session = state.begin()?;
    let records = session.named_pipe_acl_objects().to_vec();
    for record in records {
        let current = read_snapshot(&record.name)?;
        let original = snapshot_from_persisted(&record.name, &record.original)?;
        let expected = snapshot_from_persisted(&record.name, &record.current)?;
        if current == original {
            session.resolve_named_pipe_acl(&record.name, &record.original)?;
            continue;
        }
        if current != expected {
            return Err(WindowsLocalIpcError::DescriptorDrift { name: record.name });
        }
        restore_snapshot(&record.name, &original)?;
        let restored = read_snapshot(&record.name)?;
        if restored != original {
            return Err(WindowsLocalIpcError::DescriptorDrift { name: record.name });
        }
        session.resolve_named_pipe_acl(&record.name, &record.original)?;
    }
    session.finish()?;
    Ok(())
}

#[allow(unsafe_code)]
fn snapshot_from_persisted(
    name: &str,
    persisted: &PersistedDacl,
) -> Result<AclSnapshot, WindowsLocalIpcError> {
    if persisted.validate().is_err() {
        return Err(WindowsLocalIpcError::DescriptorInvalid {
            name: name.to_owned(),
        });
    }
    let mut words = vec![0u32; persisted.bytes.len().div_ceil(size_of::<u32>())];
    unsafe {
        ptr::copy_nonoverlapping(
            persisted.bytes.as_ptr(),
            words.as_mut_ptr().cast::<u8>(),
            persisted.bytes.len(),
        );
    }
    Ok(AclSnapshot {
        words,
        bytes: persisted.bytes.len(),
        protected: persisted.protected,
    })
}

fn read_snapshot(name: &str) -> Result<AclSnapshot, WindowsLocalIpcError> {
    let pipe = open_pipe(name)?;
    read_snapshot_from_handle(name, &pipe)
}

#[allow(unsafe_code)]
fn read_snapshot_from_handle(
    name: &str,
    pipe: &OwnedHandle,
) -> Result<AclSnapshot, WindowsLocalIpcError> {
    let mut dacl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle() as _,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = LocalSecurityDescriptor(descriptor);
    if status != ERROR_SUCCESS {
        return Err(WindowsLocalIpcError::DescriptorRead {
            name: name.to_owned(),
            code: status,
        });
    }
    if dacl.is_null() || descriptor.is_null() {
        return Err(WindowsLocalIpcError::DescriptorInvalid {
            name: name.to_owned(),
        });
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || size.AclBytesInUse < size_of::<ACL>() as u32
        || size.AclBytesInUse as usize > MAX_PIPE_ACL_BYTES
    {
        return Err(WindowsLocalIpcError::DescriptorInvalid {
            name: name.to_owned(),
        });
    }
    let bytes = size.AclBytesInUse as usize;
    let mut words = vec![0u32; bytes.div_ceil(size_of::<u32>())];
    unsafe {
        ptr::copy_nonoverlapping(dacl.cast::<u8>(), words.as_mut_ptr().cast::<u8>(), bytes);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(WindowsLocalIpcError::DescriptorInvalid {
            name: name.to_owned(),
        });
    }
    Ok(AclSnapshot {
        words,
        bytes,
        protected: control & SE_DACL_PROTECTED != 0,
    })
}

#[allow(unsafe_code)]
fn write_snapshot_on_handle(
    name: &str,
    pipe: &OwnedHandle,
    snapshot: &AclSnapshot,
    protected: bool,
) -> Result<(), WindowsLocalIpcError> {
    let security = DACL_SECURITY_INFORMATION
        | if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    let status = unsafe {
        SetSecurityInfo(
            pipe.as_raw_handle() as _,
            SE_KERNEL_OBJECT,
            security,
            ptr::null_mut(),
            ptr::null_mut(),
            snapshot.as_acl(),
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        Err(WindowsLocalIpcError::DescriptorWrite {
            name: name.to_owned(),
            code: status,
        })
    } else {
        Ok(())
    }
}

#[allow(unsafe_code)]
fn open_pipe(name: &str) -> Result<OwnedHandle, WindowsLocalIpcError> {
    let name_wide = wide(name);
    let handle = unsafe {
        CreateFileW(
            name_wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(WindowsLocalIpcError::DescriptorRead {
            name: name.to_owned(),
            code: unsafe { GetLastError() },
        });
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) })
}

fn restore_snapshot(name: &str, snapshot: &AclSnapshot) -> Result<(), WindowsLocalIpcError> {
    let pipe = open_pipe(name)?;
    restore_snapshot_on_handle(name, &pipe, snapshot)
}

fn restore_snapshot_on_handle(
    name: &str,
    pipe: &OwnedHandle,
    snapshot: &AclSnapshot,
) -> Result<(), WindowsLocalIpcError> {
    write_snapshot_on_handle(name, pipe, snapshot, snapshot.protected).map_err(
        |error| match error {
            WindowsLocalIpcError::DescriptorWrite { code, .. } => {
                WindowsLocalIpcError::DescriptorRestore {
                    name: name.to_owned(),
                    code,
                }
            }
            other => other,
        },
    )
}
