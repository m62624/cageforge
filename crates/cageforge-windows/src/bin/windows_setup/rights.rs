// SPDX-License-Identifier: Apache-2.0

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
    LsaEnumerateAccountRights, LsaFreeMemory, LsaNtStatusToWinError, LsaOpenPolicy,
    LsaRemoveAccountRights, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

use crate::setup_protocol::{SetupFailureCode, SetupStage};

use super::{NativeSetupFailure, NativeSetupResult};

const REQUIRED_RIGHTS: [&str; 1] = ["SeDenyRemoteInteractiveLogonRight"];
const REMOVED_RIGHTS: [&str; 2] = ["SeBatchLogonRight", "SeDenyInteractiveLogonRight"];

struct PolicyHandle(LSA_HANDLE);

struct LocalSid(*mut c_void);

struct LsaMemory(*mut LSA_UNICODE_STRING);

// These LSA account-object methods operate on an account security descriptor;
// the public policy functions for adding logon rights do not expose its DACL.
#[allow(unsafe_code)]
#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LsaOpenAccount(
        policy: LSA_HANDLE,
        sid: *mut c_void,
        access: u32,
        account: *mut LSA_HANDLE,
    ) -> i32;
    fn LsaQuerySecurityObject(account: LSA_HANDLE, info: u32, descriptor: *mut *mut c_void) -> i32;
    fn LsaSetSecurityObject(account: LSA_HANDLE, info: u32, descriptor: *const c_void) -> i32;
}

#[allow(unsafe_code)]
impl Drop for PolicyHandle {
    fn drop(&mut self) {
        unsafe {
            LsaClose(self.0);
        }
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSid {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(self.0 as HLOCAL);
        }
    }
}

#[allow(unsafe_code)]
impl Drop for LsaMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LsaFreeMemory(self.0.cast());
            }
        }
    }
}

#[allow(unsafe_code)]
pub(super) fn apply_and_verify(account_sid: &str) -> NativeSetupResult<()> {
    let policy = open_policy()?;
    let sid = parse_sid(account_sid)?;
    let mut right_buffers = REQUIRED_RIGHTS.map(wide_without_nul);
    let rights = right_buffers
        .iter_mut()
        .map(|buffer| lsa_string(buffer))
        .collect::<NativeSetupResult<Vec<_>>>()?;
    let status =
        unsafe { LsaAddAccountRights(policy.0, sid.0, rights.as_ptr(), rights.len() as u32) };
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            format!("failed to grant sandbox logon rights to {account_sid}"),
        ));
    }
    let mut removed_right_buffers = REMOVED_RIGHTS.map(wide_without_nul);
    let removed_rights = removed_right_buffers
        .iter_mut()
        .map(|buffer| lsa_string(buffer))
        .collect::<NativeSetupResult<Vec<_>>>()?;
    let status = unsafe {
        LsaRemoveAccountRights(
            policy.0,
            sid.0,
            false,
            removed_rights.as_ptr(),
            removed_rights.len() as u32,
        )
    };
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            format!("failed to remove obsolete sandbox logon rights from {account_sid}"),
        ));
    }
    verify_rights(&policy, &sid, account_sid)
}

#[allow(unsafe_code)]
fn open_policy() -> NativeSetupResult<PolicyHandle> {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: std::ptr::null_mut(),
        ObjectName: std::ptr::null_mut(),
        Attributes: 0,
        SecurityDescriptor: std::ptr::null_mut(),
        SecurityQualityOfService: std::ptr::null_mut(),
    };
    let mut handle: LSA_HANDLE = 0;
    let status = unsafe {
        LsaOpenPolicy(
            std::ptr::null(),
            &attributes,
            (POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT) as u32,
            &mut handle,
        )
    };
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            "failed to open local security policy",
        ));
    }
    Ok(PolicyHandle(handle))
}

#[allow(unsafe_code)]
fn parse_sid(value: &str) -> NativeSetupResult<LocalSid> {
    let value_wide = wide_with_nul(value);
    let mut sid = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(value_wide.as_ptr(), &mut sid) } == 0 {
        return Err(NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::InvalidOwnerSid,
            Some(unsafe { windows_sys::Win32::Foundation::GetLastError() }),
            format!("failed to parse sandbox account SID {value:?}"),
        ));
    }
    Ok(LocalSid(sid))
}

pub(super) fn verify_existing(account_sid: &str) -> NativeSetupResult<()> {
    verify_rights(&open_policy()?, &parse_sid(account_sid)?, account_sid)
}

#[allow(unsafe_code)]
fn verify_rights(
    policy: &PolicyHandle,
    sid: &LocalSid,
    account_sid: &str,
) -> NativeSetupResult<()> {
    let mut values = std::ptr::null_mut();
    let mut count = 0u32;
    let status = unsafe { LsaEnumerateAccountRights(policy.0, sid.0, &mut values, &mut count) };
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            format!("failed to read back sandbox logon rights for {account_sid}"),
        ));
    }
    let values = LsaMemory(values);
    let actual = if count == 0 {
        Vec::new()
    } else if values.0.is_null() {
        return Err(NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::BatchLogonRight,
            None,
            "Windows returned no account-right array for a nonzero count",
        ));
    } else {
        unsafe { std::slice::from_raw_parts(values.0, count as usize) }
            .iter()
            .map(lsa_string_to_owned)
            .collect::<NativeSetupResult<Vec<_>>>()?
    };
    for required in REQUIRED_RIGHTS {
        if !actual
            .iter()
            .any(|value| value.eq_ignore_ascii_case(required))
        {
            return Err(NativeSetupFailure::new(
                SetupStage::AccountRights,
                SetupFailureCode::BatchLogonRight,
                None,
                format!("sandbox account {account_sid} is missing required right {required}"),
            ));
        }
    }
    for removed in REMOVED_RIGHTS {
        if actual
            .iter()
            .any(|value| value.eq_ignore_ascii_case(removed))
        {
            return Err(NativeSetupFailure::new(
                SetupStage::AccountRights,
                SetupFailureCode::BatchLogonRight,
                None,
                format!("sandbox account {account_sid} retains obsolete right {removed}"),
            ));
        }
    }
    Ok(())
}

fn lsa_string(value: &mut [u16]) -> NativeSetupResult<LSA_UNICODE_STRING> {
    let byte_length = value.len().checked_mul(size_of::<u16>()).ok_or_else(|| {
        NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::BatchLogonRight,
            None,
            "Windows account-right name length overflow",
        )
    })?;
    let length = u16::try_from(byte_length).map_err(|_| {
        NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::BatchLogonRight,
            None,
            "Windows account-right name exceeds LSA limits",
        )
    })?;
    Ok(LSA_UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: value.as_mut_ptr(),
    })
}

#[allow(unsafe_code)]
fn lsa_string_to_owned(value: &LSA_UNICODE_STRING) -> NativeSetupResult<String> {
    if !value.Length.is_multiple_of(2)
        || value.Length > value.MaximumLength
        || (value.Length != 0 && value.Buffer.is_null())
    {
        return Err(NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::BatchLogonRight,
            None,
            "Windows returned a malformed account-right name",
        ));
    }
    let units = usize::from(value.Length / 2);
    let slice = if units == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(value.Buffer, units) }
    };
    String::from_utf16(slice).map_err(|error| {
        NativeSetupFailure::new(
            SetupStage::AccountRights,
            SetupFailureCode::BatchLogonRight,
            None,
            format!("Windows returned a non-UTF-16 account-right name: {error}"),
        )
    })
}

#[allow(unsafe_code)]
fn lsa_failure(
    code: SetupFailureCode,
    status: i32,
    detail: impl Into<String>,
) -> NativeSetupFailure {
    NativeSetupFailure::new(
        SetupStage::AccountRights,
        code,
        Some(unsafe { LsaNtStatusToWinError(status) }),
        detail,
    )
}

fn wide_without_nul(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

fn wide_with_nul(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[allow(unsafe_code)]
fn account_dacl(account: &PolicyHandle) -> NativeSetupResult<super::read_access::Dacl> {
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl};
    let mut sd = std::ptr::null_mut();
    let status = unsafe { LsaQuerySecurityObject(account.0, DACL_SECURITY_INFORMATION, &mut sd) };
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            "query managed LSA account DACL",
        ));
    }
    let _sd = LsaMemory(sd.cast());
    let (mut present, mut defaulted, mut acl) = (0, 0, std::ptr::null_mut());
    if sd.is_null()
        || unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) } == 0
        || present == 0
    {
        return Err(super::read_access::failure(
            SetupStage::AccountRights,
            std::io::Error::other("missing managed LSA account DACL"),
        ));
    }
    unsafe { super::read_access::Dacl::copy(acl) }
        .map_err(|e| super::read_access::failure(SetupStage::AccountRights, e))
}

#[allow(unsafe_code)]
pub(super) fn owner_view(
    lease: &super::registry::OwnerSetupLease,
    record: &str,
    owner: &str,
    account_sid: Option<&str>,
) -> NativeSetupResult<()> {
    use super::read_access::{failure, owner_ace, read_back};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, STATUS_OBJECT_NAME_NOT_FOUND};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, InitializeSecurityDescriptor, MakeSelfRelativeSD,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

    let saved = lease.read_grant(record)?;
    if let (Some(new), Some(previous)) = (account_sid, saved.as_deref())
        && new != previous
    {
        owner_view(lease, record, owner, None)?;
    }
    let Some(identity) = account_sid.or(saved.as_deref()) else {
        return Ok(());
    };
    let policy = open_policy()?;
    let account_sid_native = parse_sid(identity)?;
    let mut account = 0;
    let status = unsafe {
        LsaOpenAccount(
            policy.0,
            account_sid_native.0,
            READ_CONTROL | WRITE_DAC,
            &mut account,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND && account_sid.is_none() {
        return lease.forget_grant(record);
    }
    if status != 0 {
        return Err(lsa_failure(
            SetupFailureCode::BatchLogonRight,
            status,
            "open managed LSA account DACL",
        ));
    }
    let account = PolicyHandle(account);
    let trustee = parse_sid(owner)?;
    let ace = unsafe { owner_ace(trustee.0, 1) }; // ACCOUNT_VIEW
    let mut rule = account_dacl(&account)?;
    let map = |e| failure(SetupStage::AccountRights, e);
    if rule.reconcile(&ace, account_sid.is_some()).map_err(map)? {
        if account_sid.is_some() {
            lease.record_grant(record, identity)?;
        }
        let mut acl = rule.encoded().map_err(map)?;
        let mut absolute = SECURITY_DESCRIPTOR::default();
        let sd = (&raw mut absolute).cast();
        if unsafe { InitializeSecurityDescriptor(sd, 1) } == 0
            || unsafe { SetSecurityDescriptorDacl(sd, 1, acl.as_mut_ptr().cast(), 0) } == 0
        {
            return Err(map(std::io::Error::last_os_error()));
        }
        let mut size = 0;
        let measured = unsafe { MakeSelfRelativeSD(sd, std::ptr::null_mut(), &mut size) };
        if measured != 0
            || size == 0
            || unsafe { windows_sys::Win32::Foundation::GetLastError() }
                != ERROR_INSUFFICIENT_BUFFER
        {
            return Err(map(std::io::Error::last_os_error()));
        }
        let mut relative = vec![0u32; (size as usize).div_ceil(4)];
        if unsafe { MakeSelfRelativeSD(sd, relative.as_mut_ptr().cast(), &mut size) } == 0 {
            return Err(map(std::io::Error::last_os_error()));
        }
        let status = unsafe {
            LsaSetSecurityObject(
                account.0,
                DACL_SECURITY_INFORMATION,
                relative.as_ptr().cast(),
            )
        };
        if status != 0 {
            return Err(lsa_failure(
                SetupFailureCode::BatchLogonRight,
                status,
                "update managed LSA account DACL",
            ));
        }
        read_back(&rule, &account_dacl(&account)?, SetupStage::AccountRights)?;
    }
    if account_sid.is_none() {
        lease.forget_grant(record)?;
    }
    Ok(())
}
