// SPDX-License-Identifier: Apache-2.0

//! Windows capability identity shared by filesystem ACL preparation and child token creation.

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{DeriveCapabilitySidsFromName, PSID, SID_AND_ATTRIBUTES};
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;

use crate::native_strings::{local_sid_string, wide};

pub(crate) struct NamedCapability(SidArray);

#[derive(Default)]
struct SidArray {
    sids: *mut PSID,
    count: u32,
}

pub(crate) fn volume_sync_name(owner_sid: &str) -> String {
    format!(
        "Cageforge-VolumeSync-{}",
        crate::owner_identity::owner_key(owner_sid)
    )
}

impl NamedCapability {
    pub(crate) fn for_files(tag: &str) -> Result<Self, u32> {
        if tag.len() != 32 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ERROR_INVALID_DATA);
        }
        Self::derive(&format!("Cageforge-Files-{tag}"))
    }

    #[allow(unsafe_code)]
    pub(crate) fn derive(name: &str) -> Result<Self, u32> {
        let name = wide(name);
        let mut groups = SidArray::default();
        let mut capabilities = SidArray::default();
        if unsafe {
            DeriveCapabilitySidsFromName(
                name.as_ptr(),
                &mut groups.sids,
                &mut groups.count,
                &mut capabilities.sids,
                &mut capabilities.count,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        if capabilities.count != 1
            || capabilities.sids.is_null()
            || unsafe { (*capabilities.sids).is_null() }
        {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(Self(capabilities))
    }

    #[allow(unsafe_code)]
    pub(crate) fn entry(&self) -> SID_AND_ATTRIBUTES {
        SID_AND_ATTRIBUTES {
            Sid: unsafe { *self.0.sids },
            Attributes: SE_GROUP_ENABLED as u32,
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn sid_string(&self) -> Result<String, u32> {
        let mut value = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(self.entry().Sid, &mut value) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        local_sid_string(value).ok_or(ERROR_INVALID_DATA)
    }
}

#[allow(unsafe_code)]
impl Drop for SidArray {
    fn drop(&mut self) {
        if !self.sids.is_null() {
            for index in 0..self.count as usize {
                unsafe {
                    LocalFree(*self.sids.add(index));
                }
            }
            unsafe {
                LocalFree(self.sids.cast());
            }
        }
    }
}
