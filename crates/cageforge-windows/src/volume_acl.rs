// SPDX-License-Identifier: Apache-2.0

//! Inspect the DACL on the actual system volume, independently of caller drive mappings.
#![allow(unsafe_code)]

use crate::named_capability::{NamedCapability, volume_sync_name};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetLengthSid, IsValidAcl,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    GetFinalPathNameByHandleW, READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_NT, WRITE_DAC,
};

pub(crate) struct SystemVolume(pub(crate) File);

#[derive(PartialEq, Eq)]
pub(crate) struct RootRule {
    pub(crate) aces: Vec<Vec<u8>>,
    pub(crate) revision: u8,
    pub(crate) exact: Vec<u8>,
}

impl SystemVolume {
    pub(crate) fn open(write: bool) -> io::Result<Self> {
        let windows = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(r"\\?\GLOBALROOT\SystemRoot")?;
        let mut name = vec![0u16; 32768];
        let size = unsafe {
            GetFinalPathNameByHandleW(
                windows.as_raw_handle(),
                name.as_mut_ptr(),
                name.len() as u32,
                VOLUME_NAME_NT,
            )
        } as usize;
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = name
            .get(..size)
            .and_then(|units| String::from_utf16(units).ok())
            .ok_or_else(|| io::Error::other("invalid system directory name"))?;
        let volume = name
            .strip_prefix(r"\Device\")
            .and_then(|p| p.split_once('\\'))
            .map(|p| p.0)
            .filter(|v| {
                v.strip_prefix("HarddiskVolume")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
            .ok_or_else(|| io::Error::other("system directory is not on a local disk volume"))?;
        let access = if write {
            READ_CONTROL | WRITE_DAC
        } else {
            READ_CONTROL
        };
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(format!(r"\\?\GLOBALROOT\Device\{volume}\"))
            .map(Self)
    }

    pub(crate) fn inspect(&self, owner: &str) -> io::Result<RootRule> {
        let capability = NamedCapability::derive(&volume_sync_name(owner))
            .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        let sid = capability.entry().Sid;
        let sid =
            unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) };
        let mut exact = vec![0, 0];
        exact.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
        exact.extend_from_slice(&SYNCHRONIZE.to_le_bytes());
        exact.extend_from_slice(sid);
        let mut dacl = std::ptr::null_mut::<ACL>();
        let mut descriptor = std::ptr::null_mut::<c_void>();
        let status = unsafe {
            GetSecurityInfo(
                self.0.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let _descriptor = Descriptor(descriptor);
        if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
            return Err(io::Error::other("invalid system volume DACL"));
        }
        let mut aces = Vec::new();
        let mut found = false;
        for i in 0..unsafe { (*dacl).AceCount } {
            let mut ace = std::ptr::null_mut::<c_void>();
            if unsafe { GetAce(dacl, u32::from(i), &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let size = unsafe { (*ace.cast::<ACE_HEADER>()).AceSize };
            let bytes = unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size as usize) };
            if bytes.windows(sid.len()).any(|w| w == sid) {
                if found || bytes != exact {
                    return Err(io::Error::other(
                        "unexpected or duplicate system volume capability ACE",
                    ));
                }
                found = true;
            }
            aces.push(bytes.to_vec());
        }
        Ok(RootRule {
            aces,
            revision: unsafe { (*dacl).AclRevision },
            exact,
        })
    }
}

impl RootRule {
    pub(crate) fn present(&self) -> bool {
        self.aces.contains(&self.exact)
    }
}
