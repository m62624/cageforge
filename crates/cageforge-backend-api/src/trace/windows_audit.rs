// SPDX-License-Identifier: Apache-2.0

//! Read-only probe of the Windows system File System audit subcategory.

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError};
use windows_sys::Win32::Security::Authentication::Identity::{
    Audit_ObjectAccess_FileSystem, AuditFree, AuditQuerySystemPolicy, POLICY_AUDIT_EVENT_FAILURE,
    POLICY_AUDIT_EVENT_SUCCESS,
};

use super::WindowsFileAuditPolicy;

#[allow(unsafe_code)]
pub(super) fn file_system_policy() -> WindowsFileAuditPolicy {
    let mut policies = std::ptr::null_mut();
    // One input GUID requests exactly one policy entry. A successful call
    // transfers ownership of its output array to the caller.
    if !unsafe { AuditQuerySystemPolicy(&Audit_ObjectAccess_FileSystem, 1, &mut policies) } {
        return WindowsFileAuditPolicy::Unavailable {
            win32_code: unsafe { GetLastError() },
        };
    }
    let Some(policy) = std::ptr::NonNull::new(policies) else {
        return WindowsFileAuditPolicy::Unavailable {
            win32_code: ERROR_INVALID_DATA,
        };
    };
    let flags = unsafe { policy.as_ref().AuditingInformation };
    unsafe { AuditFree(policy.as_ptr().cast()) };
    WindowsFileAuditPolicy::Known {
        success: flags & (POLICY_AUDIT_EVENT_SUCCESS as u32) != 0,
        failure: flags & (POLICY_AUDIT_EVENT_FAILURE as u32) != 0,
    }
}
