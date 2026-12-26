// SPDX-License-Identifier: Apache-2.0

//! Read back the same Windows Filtering Platform conditions during setup and verification.

use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTRL_MATCH_FILTER, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16,
    FWP_UINT32, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, EqualSid,
    GetAce, GetAclInformation, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    IsValidSecurityDescriptor, IsValidSid, PSID,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

use crate::firewall_contract::{wfp_guid_equal as guid_eq, wfp_wide as wide};

pub(crate) enum ConditionSpec {
    User,
    Protocol(u8),
    RemoteAddressV4(u32),
    RemotePort(u16),
}

pub(crate) struct LocalSid(PSID);

#[derive(Clone, Copy)]
struct AclBounds {
    start: usize,
    end: usize,
}

impl LocalSid {
    #[allow(unsafe_code)]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let value = wide(value);
        let mut sid = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(value.as_ptr(), &mut sid) } == 0 {
            None
        } else {
            Some(Self(sid))
        }
    }

    pub(crate) fn as_ptr(&self) -> PSID {
        self.0
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// # Safety
/// Keep the WFP filter allocation and its condition data alive for this call.
#[allow(unsafe_code)]
pub(crate) unsafe fn condition_matches(
    actual: &FWPM_FILTER_CONDITION0,
    expected: &ConditionSpec,
    offline_sid: &str,
) -> bool {
    if actual.matchType != FWP_MATCH_EQUAL {
        return false;
    }
    match expected {
        ConditionSpec::User => user_condition_matches(actual, offline_sid),
        ConditionSpec::Protocol(protocol) => {
            guid_eq(actual.fieldKey, FWPM_CONDITION_IP_PROTOCOL)
                && actual.conditionValue.r#type == FWP_UINT8
                && unsafe { actual.conditionValue.Anonymous.uint8 } == *protocol
        }
        ConditionSpec::RemoteAddressV4(address) => {
            guid_eq(actual.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS)
                && actual.conditionValue.r#type == FWP_UINT32
                && unsafe { actual.conditionValue.Anonymous.uint32 } == *address
        }
        ConditionSpec::RemotePort(port) => {
            guid_eq(actual.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT)
                && actual.conditionValue.r#type == FWP_UINT16
                && unsafe { actual.conditionValue.Anonymous.uint16 } == *port
        }
    }
}

#[allow(unsafe_code)]
fn user_condition_matches(actual: &FWPM_FILTER_CONDITION0, offline_sid: &str) -> bool {
    if !guid_eq(actual.fieldKey, FWPM_CONDITION_ALE_USER_ID)
        || actual.conditionValue.r#type != FWP_SECURITY_DESCRIPTOR_TYPE
    {
        return false;
    }
    let Some(blob) = (unsafe { actual.conditionValue.Anonymous.sd.as_ref() }) else {
        return false;
    };
    if blob.size == 0 || blob.data.is_null() {
        return false;
    }
    let descriptor = blob.data.cast::<c_void>();
    if unsafe { IsValidSecurityDescriptor(descriptor) } == 0 {
        return false;
    }
    let descriptor_length = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    if descriptor_length == 0 || descriptor_length > blob.size as usize {
        return false;
    }
    let Some(expected_sid) = LocalSid::parse(offline_sid) else {
        return false;
    };
    let mut dacl_present = 0;
    let mut dacl = std::ptr::null_mut();
    let mut dacl_defaulted = 0;
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    } == 0
        || dacl_present == 0
        || dacl.is_null()
    {
        return false;
    }
    let Some(bounds) = acl_bounds(dacl) else {
        return false;
    };
    if unsafe { (*dacl).AceCount } != 1 {
        return false;
    }
    let mut raw_ace = std::ptr::null_mut();
    if unsafe { GetAce(dacl, 0, &mut raw_ace) } == 0 || raw_ace.is_null() {
        return false;
    }
    let Some(ace_size) = ace_size(raw_ace, bounds) else {
        return false;
    };
    if ace_size < size_of::<ACCESS_ALLOWED_ACE>()
        || !crate::acl_contract::sid_fits_ace(
            raw_ace.cast(),
            ace_size,
            offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        )
    {
        return false;
    }
    let ace = raw_ace.cast::<ACCESS_ALLOWED_ACE>();
    if unsafe { (*ace).Header.AceType } != ACCESS_ALLOWED_ACE_TYPE as u8
        || unsafe { (*ace).Header.AceFlags } != 0
        || unsafe { (*ace).Mask } != FWP_ACTRL_MATCH_FILTER
    {
        return false;
    }
    let actual_sid = unsafe { (&raw mut (*ace).SidStart).cast::<c_void>() };
    unsafe { IsValidSid(actual_sid) != 0 && EqualSid(actual_sid, expected_sid.as_ptr()) != 0 }
}

#[allow(unsafe_code)]
fn acl_bounds(dacl: *mut ACL) -> Option<AclBounds> {
    let mut information = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut information).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || information.AclBytesInUse < size_of::<ACL>() as u32
    {
        return None;
    }
    let start = dacl as usize;
    let end = start.checked_add(information.AclBytesInUse as usize)?;
    Some(AclBounds { start, end })
}

#[allow(unsafe_code)]
fn ace_size(raw: *mut c_void, bounds: AclBounds) -> Option<usize> {
    let start = raw as usize;
    let header_end = start.checked_add(size_of::<ACE_HEADER>())?;
    if !start.is_multiple_of(align_of::<ACE_HEADER>())
        || start < bounds.start
        || header_end > bounds.end
    {
        return None;
    }
    let header = unsafe { &*raw.cast::<ACE_HEADER>() };
    let size = usize::from(header.AceSize);
    let end = start.checked_add(size)?;
    if !start.is_multiple_of(align_of::<ACCESS_ALLOWED_ACE>()) || end > bounds.end {
        return None;
    }
    Some(size)
}
