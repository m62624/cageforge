// SPDX-License-Identifier: Apache-2.0

//! Independent DACL readback for the system volume and filesystem grant tests.

use super::LocalSecurityDescriptor;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, GetAce, GetSidIdentifierAuthority,
    GetSidSubAuthority, GetSidSubAuthorityCount, IsValidAcl, SECURITY_APP_PACKAGE_AUTHORITY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, SECURITY_CAPABILITY_BASE_RID,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    revision: u8,
    protected: bool,
    entries: Vec<Entry>,
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    bytes: Vec<u8>,
    synchronize_capability: bool,
}

impl Snapshot {
    pub(super) fn into_protected(mut self) -> Self {
        self.protected = true;
        for entry in &mut self.entries {
            entry.bytes[1] &= !(windows_sys::Win32::Security::INHERITED_ACE as u8);
        }
        self
    }

    #[allow(unsafe_code)]
    pub(super) fn read(path: &Path) -> Self {
        let directory = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap_or_else(|e| panic!("open {path:?} for DACL readback: {e}"));
        let mut acl = null_mut();
        let mut descriptor = null_mut();
        let code = unsafe {
            GetSecurityInfo(
                directory.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(
            code,
            0,
            "GetSecurityInfo({path:?}): {}",
            io::Error::from_raw_os_error(code as i32)
        );
        let _descriptor = LocalSecurityDescriptor(descriptor);
        assert!(
            !acl.is_null() && unsafe { IsValidAcl(acl) } != 0,
            "Missing or invalid DACL on {path:?}"
        );
        let mut entries = Vec::new();
        for index in 0..unsafe { (*acl).AceCount } {
            let mut ptr = null_mut();
            assert_ne!(
                unsafe { GetAce(acl, u32::from(index), &mut ptr) },
                0,
                "GetAce({path:?}, {index}): {}",
                io::Error::last_os_error()
            );
            // GetAce points into the validated ACL owned by the live descriptor.
            let header = unsafe { &*ptr.cast::<ACE_HEADER>() };
            let bytes =
                unsafe { std::slice::from_raw_parts(ptr.cast(), usize::from(header.AceSize)) }
                    .to_vec();
            let synchronize_capability = if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                && header.AceFlags == 0
            {
                let ace = unsafe { &*ptr.cast::<ACCESS_ALLOWED_ACE>() };
                let sid = (&raw const ace.SidStart).cast_mut().cast();
                ace.Mask == SYNCHRONIZE
                    && unsafe {
                        (*GetSidIdentifierAuthority(sid)).Value
                            == SECURITY_APP_PACKAGE_AUTHORITY.Value
                            && *GetSidSubAuthorityCount(sid) > 0
                            && *GetSidSubAuthority(sid, 0) == SECURITY_CAPABILITY_BASE_RID as u32
                    }
            } else {
                false
            };
            entries.push(Entry {
                bytes,
                synchronize_capability,
            });
        }
        let mut control = 0;
        let mut revision = 0;
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::GetSecurityDescriptorControl(
                    descriptor,
                    &raw mut control,
                    &raw mut revision,
                )
            },
            0
        );
        Self {
            revision: unsafe { (*acl).AclRevision },
            protected: control & windows_sys::Win32::Security::SE_DACL_PROTECTED != 0,
            entries,
        }
    }

    pub(super) fn assert_install_delta(&self, original: &Self) {
        assert_eq!(self.revision, original.revision);
        assert_eq!(
            self.entries.len(),
            original.entries.len() + 1,
            "unexpected install delta: {original:?} -> {self:?}"
        );
        let index = self
            .entries
            .iter()
            .zip(&original.entries)
            .position(|(new, old)| new != old)
            .unwrap_or(original.entries.len());
        let added = &self.entries[index];
        assert!(
            added.synchronize_capability && !original.entries.contains(added),
            "unexpected new volume ACE: {added:?}"
        );
        assert_eq!(
            self.entries[index + 1..],
            original.entries[index..],
            "setup changed other volume ACEs"
        );
    }
}
