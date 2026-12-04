// SPDX-License-Identifier: Apache-2.0

//! Read-only token and DACL diagnostics shared by the native IPC test binaries.
//!
//! A descriptor comes from the retained server handle as self-relative bytes.
//! It is never reconstructed from SDDL aliases or used to grant access. The
//! observations explain fixture failures; the real CreateFileW assertions
//! remain the authorization evidence.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, AccessCheck, DuplicateToken,
    GENERIC_MAPPING, GetAce, GetSecurityDescriptorDacl, GetTokenInformation, IsTokenRestricted,
    IsValidSecurityDescriptor, IsValidSid, PRIVILEGE_SET, SecurityImpersonation, TOKEN_DUPLICATE,
    TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_MANDATORY_POLICY,
    TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenIntegrityLevel, TokenIsAppContainer,
    TokenMandatoryPolicy, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

pub(crate) const DESCRIPTOR_ENV: &str = "CAGEFORGE_IPC_CONTROL_DESCRIPTOR_HEX";

struct LocalText(*mut u16);

#[allow(unsafe_code)]
impl Drop for LocalText {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0.cast());
        }
    }
}

/// Describes the actual effective token and optionally checks the retained
/// server descriptor using an impersonation duplicate of that same token.
#[allow(unsafe_code)]
pub(crate) fn observe(descriptor_hex: Option<&str>) -> Result<String, String> {
    let (token, source) = effective_token()?;
    let user = information(token.as_raw_handle() as _, TokenUser)?;
    let user = unsafe { &*user.as_ptr().cast::<TOKEN_USER>() };
    let sid = sid_text(user.User.Sid)?;
    let app = information(token.as_raw_handle() as _, TokenIsAppContainer)?;
    let app = unsafe { *app.as_ptr().cast::<u32>() };
    let integrity = integrity_sid(token.as_raw_handle() as _)?;
    let policy = information(token.as_raw_handle() as _, TokenMandatoryPolicy)?;
    let policy = unsafe { (*policy.as_ptr().cast::<TOKEN_MANDATORY_POLICY>()).Policy };
    let groups = information(token.as_raw_handle() as _, TokenGroups)?;
    let header = unsafe { &*groups.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = header.GroupCount as usize;
    let available = groups.len() * size_of::<usize>();
    let required = offset_of!(TOKEN_GROUPS, Groups)
        .checked_add(
            count
                .checked_mul(size_of::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>())
                .ok_or("token group length overflow")?,
        )
        .ok_or("token group length overflow")?;
    if required > available {
        return Err("token groups exceed the returned buffer".to_owned());
    }
    let mut selected_groups = Vec::new();
    for group in unsafe { std::slice::from_raw_parts(header.Groups.as_ptr(), count) } {
        let name = sid_text(group.Sid)?;
        if name == "S-1-1-0" || name == "S-1-5-32-544" || name == sid {
            selected_groups.push(format!("{name}:attrs={:#x}", group.Attributes));
        }
    }
    let mut result = format!(
        "token_source={source}, user_sid={sid}, user_attrs={:#x}, integrity_sid={integrity}, mandatory_policy={policy:#x}, app_container={app}, restricted={}, groups={selected_groups:?}",
        user.User.Attributes,
        unsafe { IsTokenRestricted(token.as_raw_handle() as _) }
    );
    if let Some(hex) = descriptor_hex {
        let descriptor = decode_descriptor(hex)?;
        let pointer = descriptor.as_ptr() as *mut c_void;
        if unsafe { IsValidSecurityDescriptor(pointer) } == 0 {
            return Err("server descriptor is not valid".to_owned());
        }
        let mut raw = ptr::null_mut();
        if unsafe { DuplicateToken(token.as_raw_handle() as _, SecurityImpersonation, &mut raw) }
            == 0
        {
            return Err(native_error("DuplicateToken"));
        }
        let duplicate = unsafe { OwnedHandle::from_raw_handle(raw as _) };
        let aces = descriptor_aces(pointer)?;
        let mut checks = Vec::new();
        for (name, access) in [
            ("read", FILE_GENERIC_READ),
            ("write", FILE_GENERIC_WRITE),
            ("read/write", FILE_GENERIC_READ | FILE_GENERIC_WRITE),
        ] {
            checks.push(format!(
                "{name}:{}",
                check(pointer, duplicate.as_raw_handle() as _, access)?
            ));
        }
        result.push_str(&format!("; raw_aces={aces:?}; AccessCheck={checks:?}"));
    }
    Ok(result)
}

/// An outside-sandbox positive control must not inherit Low integrity from
/// an executable copied into the package workspace.
pub(crate) fn require_host_integrity() -> Result<(), String> {
    let (token, _) = effective_token()?;
    let sid = integrity_sid(token.as_raw_handle() as _)?;
    let rid = sid
        .strip_prefix("S-1-16-")
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| format!("unexpected integrity SID: {sid}"))?;
    // SECURITY_MANDATORY_MEDIUM_RID, the minimum ordinary host level.
    if rid < 0x2000 {
        return Err(format!(
            "host control requires Medium or higher integrity: {sid}"
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn integrity_sid(token: HANDLE) -> Result<String, String> {
    let information = information(token, TokenIntegrityLevel)?;
    if information.len() * size_of::<usize>() < size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err("token integrity label exceeds the returned buffer".to_owned());
    }
    let label = unsafe { &*information.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    sid_text(label.Label.Sid)
}

#[allow(unsafe_code)]
fn effective_token() -> Result<(OwnedHandle, &'static str), String> {
    let mut raw = ptr::null_mut();
    if unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            1,
            &mut raw,
        )
    } != 0
    {
        return Ok((unsafe { OwnedHandle::from_raw_handle(raw as _) }, "thread"));
    }
    let code = unsafe { GetLastError() };
    if code != ERROR_NO_TOKEN {
        return Err(format!("OpenThreadToken: Windows error {code}"));
    }
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) }
        == 0
    {
        return Err(native_error("OpenProcessToken"));
    }
    Ok((unsafe { OwnedHandle::from_raw_handle(raw as _) }, "process"))
}

#[allow(unsafe_code)]
fn information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>, String> {
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(token, class, ptr::null_mut(), 0, &mut bytes);
    }
    if bytes == 0 {
        return Err(native_error("GetTokenInformation size"));
    }
    let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    if unsafe { GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), bytes, &mut bytes) }
        == 0
    {
        return Err(native_error("GetTokenInformation"));
    }
    Ok(buffer)
}

#[allow(unsafe_code)]
fn sid_text(sid: *mut c_void) -> Result<String, String> {
    if unsafe { IsValidSid(sid) } == 0 {
        return Err("invalid SID in native observation".to_owned());
    }
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(native_error("ConvertSidToStringSidW"));
    }
    let owner = LocalText(text);
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    let result = String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) })
        .map_err(|error| format!("SID encoding: {error}"));
    drop(owner);
    result
}

#[allow(unsafe_code)]
fn descriptor_aces(descriptor: *mut c_void) -> Result<Vec<String>, String> {
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl = ptr::null_mut();
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(native_error("GetSecurityDescriptorDacl"));
    }
    if present == 0 || dacl.is_null() {
        return Ok(vec!["no restricting DACL".to_owned()]);
    }
    let count = unsafe { (*dacl).AceCount };
    let mut result = Vec::new();
    for index in 0..count {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(dacl, index as u32, &mut ace) } == 0 {
            return Err(native_error("GetAce"));
        }
        let kind = unsafe { (*ace.cast::<ACE_HEADER>()).AceType };
        let (mask, sid) = match kind {
            0 => {
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                unsafe { ((*ace).Mask, ptr::addr_of_mut!((*ace).SidStart).cast()) }
            }
            1 => {
                let ace = ace.cast::<ACCESS_DENIED_ACE>();
                unsafe { ((*ace).Mask, ptr::addr_of_mut!((*ace).SidStart).cast()) }
            }
            _ => {
                result.push(format!("type={kind}"));
                continue;
            }
        };
        result.push(format!("type={kind}:{}:mask={mask:#x}", sid_text(sid)?));
    }
    Ok(result)
}

#[allow(unsafe_code)]
fn check(descriptor: *mut c_void, token: HANDLE, access: u32) -> Result<String, String> {
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut bytes = size_of::<PRIVILEGE_SET>() as u32;
    for _ in 0..2 {
        let mut privileges = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        let mut granted = 0;
        let mut allowed = 0;
        if unsafe {
            AccessCheck(
                descriptor,
                token,
                access,
                &mapping,
                privileges.as_mut_ptr().cast(),
                &mut bytes,
                &mut granted,
                &mut allowed,
            )
        } != 0
        {
            return Ok(format!(
                "allowed={},requested={access:#x},granted={granted:#x}",
                allowed != 0
            ));
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("AccessCheck API error {code}"));
        }
    }
    Err("AccessCheck privilege buffer changed twice".to_owned())
}

#[allow(unsafe_code)]
fn decode_descriptor(hex: &str) -> Result<Vec<usize>, String> {
    if !hex.len().is_multiple_of(2) || hex.len() < 40 {
        return Err("invalid descriptor byte frame".to_owned());
    }
    let bytes = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |value: u8| match value {
                b'0'..=b'9' => Ok(value - b'0'),
                b'a'..=b'f' => Ok(value - b'a' + 10),
                _ => Err("invalid descriptor hex digit".to_owned()),
            };
            Ok((digit(pair[0])? << 4) | digit(pair[1])?)
        })
        .collect::<Result<Vec<u8>, String>>()?;
    // These bytes originate in GetSecurityInfo; require its self-relative
    // form before the descriptor is handed back to native security APIs.
    if u16::from_le_bytes([bytes[2], bytes[3]]) & 0x8000 == 0 {
        return Err("expected self-relative server descriptor".to_owned());
    }
    let mut aligned = vec![0usize; bytes.len().div_ceil(size_of::<usize>())];
    unsafe { std::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), bytes.len()) }
        .copy_from_slice(&bytes);
    Ok(aligned)
}

#[allow(unsafe_code)]
fn native_error(operation: &str) -> String {
    format!("{operation}: Windows error {}", unsafe { GetLastError() })
}
