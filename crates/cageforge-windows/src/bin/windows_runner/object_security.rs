// SPDX-License-Identifier: Apache-2.0
//! Build a non-inheritable security descriptor and verify the owner and DACL of a native object.

use crate::native_strings::wide;
use std::mem::size_of;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::System::Memory::LocalSize;

pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

struct LocalWideString(*mut u16);

impl Descriptor {
    #[allow(unsafe_code)]
    pub(super) fn parse(sddl: &str) -> Result<Self, u32> {
        let value = wide(sddl);
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                value.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        Ok(Self(descriptor))
    }

    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn verify(&self, handle: HANDLE, kind: SE_OBJECT_TYPE) -> Result<bool, u32> {
        let mut actual = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                kind,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut actual,
            )
        };
        if status != 0 {
            return Err(status);
        }
        let actual = Self(actual);
        Ok(self.sddl()? == actual.sddl()?)
    }

    #[allow(unsafe_code)]
    fn sddl(&self) -> Result<String, u32> {
        let mut value = null_mut();
        let mut length = 0;
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.0,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut value,
                &mut length,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        let value = LocalWideString(value);
        wide_string(value.0, length).ok_or(ERROR_INVALID_DATA)
    }
}

#[allow(unsafe_code)]
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

#[allow(unsafe_code)]
impl Drop for LocalWideString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

#[allow(unsafe_code)]
fn wide_string(value: *const u16, length: u32) -> Option<String> {
    if value.is_null() || length == 0 {
        return None;
    }
    let allocation_bytes = unsafe { LocalSize(value as HLOCAL) };
    if allocation_bytes == 0
        || !allocation_bytes.is_multiple_of(size_of::<u16>())
        || usize::try_from(length).ok()? > allocation_bytes / size_of::<u16>()
    {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(value, length as usize) };
    let units = units.strip_suffix(&[0]).unwrap_or(units);
    Some(String::from_utf16_lossy(units))
}
