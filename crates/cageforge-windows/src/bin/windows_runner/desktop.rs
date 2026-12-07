// SPDX-License-Identifier: Apache-2.0

use std::ptr::null_mut;
use thiserror::Error;
use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, SE_WINDOW_OBJECT};
use windows_sys::Win32::Security::{DeriveCapabilitySidsFromName, PSID, SID_AND_ATTRIBUTES};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEMENU, DESKTOP_CREATEWINDOW, DESKTOP_DELETE,
    DESKTOP_ENUMERATE, DESKTOP_HOOKCONTROL, DESKTOP_JOURNALPLAYBACK, DESKTOP_JOURNALRECORD,
    DESKTOP_READ_CONTROL, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, DESKTOP_WRITE_DAC,
    DESKTOP_WRITE_OWNER, DESKTOP_WRITEOBJECTS, HDESK,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;

use crate::native_strings::{local_sid_string, wide as to_wide};

use super::{object_security::Descriptor, token::RestrictedPrimaryToken};

const PRIVATE_DESKTOP_ACCESS: u32 = DESKTOP_READOBJECTS
    | DESKTOP_CREATEWINDOW
    | DESKTOP_CREATEMENU
    | DESKTOP_HOOKCONTROL
    | DESKTOP_JOURNALRECORD
    | DESKTOP_JOURNALPLAYBACK
    | DESKTOP_ENUMERATE
    | DESKTOP_WRITEOBJECTS
    | DESKTOP_SWITCHDESKTOP
    | DESKTOP_DELETE
    | DESKTOP_READ_CONTROL
    | DESKTOP_WRITE_DAC
    | DESKTOP_WRITE_OWNER;

const CHILD_DESKTOP_ACCESS: u32 = DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_WRITEOBJECTS;

pub(super) struct PrivateDesktop {
    capabilities: CapabilitySids,
    handle: HDESK,
    startup_name: Vec<u16>,
}

#[derive(Default)]
struct CapabilitySids {
    sids: *mut PSID,
    count: u32,
}

#[derive(Debug, Error)]
pub(super) enum PrivateDesktopError {
    #[error("failed to generate a private desktop identity: {source}")]
    Random {
        #[source]
        source: getrandom::Error,
    },
    #[error("failed to derive the launch-specific desktop capability: Windows error {code}")]
    Capability { code: u32 },
    #[error("failed to parse the private desktop descriptor: Windows error {code}")]
    DescriptorParse { code: u32 },
    #[error(
        "failed to create the private desktop in the sandbox runner session: Windows error {code}"
    )]
    Create { code: u32 },
    #[error("failed to read back the private desktop descriptor: Windows error {code}")]
    DescriptorReadBack { code: u32 },
    #[error("private desktop descriptor differs after Windows read-back")]
    DescriptorMismatch,
}

#[allow(unsafe_code)]
impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseDesktop(self.handle) };
        }
    }
}

impl PrivateDesktop {
    #[allow(unsafe_code)]
    pub(super) fn create(token: &RestrictedPrimaryToken) -> Result<Self, PrivateDesktopError> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|source| PrivateDesktopError::Random { source })?;
        let nonce = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let name = format!("Cageforge-{nonce}");
        let name_wide = to_wide(&name);
        let (capabilities, capability_sid) = CapabilitySids::desktop(&name_wide)
            .map_err(|code| PrivateDesktopError::Capability { code })?;
        let capability_aces = token
            .capability_sids()
            .iter()
            .map(|sid| format!("(A;;0x{PRIVATE_DESKTOP_ACCESS:08x};;;{sid})"))
            .collect::<String>();
        let sddl = format!(
            "O:{}D:P(A;;0x{PRIVATE_DESKTOP_ACCESS:08x};;;SY)(A;;0x{PRIVATE_DESKTOP_ACCESS:08x};;;BA)(A;;0x{PRIVATE_DESKTOP_ACCESS:08x};;;{})(A;;0x{PRIVATE_DESKTOP_ACCESS:08x};;;{}){}(A;;0x{CHILD_DESKTOP_ACCESS:08x};;;{capability_sid})",
            token.user_sid(),
            token.user_sid(),
            token.logon_sid(),
            capability_aces,
        );
        let descriptor = Descriptor::parse(&sddl)
            .map_err(|code| PrivateDesktopError::DescriptorParse { code })?;
        let security = descriptor.attributes();
        let handle = unsafe {
            CreateDesktopW(
                name_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                PRIVATE_DESKTOP_ACCESS,
                &security,
            )
        };
        if handle.is_null() {
            return Err(PrivateDesktopError::Create {
                code: unsafe { GetLastError() },
            });
        }
        let desktop = Self {
            capabilities,
            handle,
            startup_name: startup_desktop_name(&name),
        };
        if !descriptor
            .verify(desktop.handle, SE_WINDOW_OBJECT)
            .map_err(|code| PrivateDesktopError::DescriptorReadBack { code })?
        {
            return Err(PrivateDesktopError::DescriptorMismatch);
        }
        Ok(desktop)
    }

    pub(super) fn capability(&self) -> SID_AND_ATTRIBUTES {
        // desktop() validates and retains exactly one launch-specific SID.
        #[allow(unsafe_code)]
        SID_AND_ATTRIBUTES {
            Sid: unsafe { *self.capabilities.sids },
            Attributes: SE_GROUP_ENABLED as u32,
        }
    }

    pub(super) fn startup_name(&self) -> &[u16] {
        &self.startup_name
    }
}

impl PrivateDesktopError {
    pub(super) const fn native_code(&self) -> Option<u32> {
        match self {
            Self::Capability { code }
            | Self::DescriptorParse { code }
            | Self::Create { code }
            | Self::DescriptorReadBack { code } => Some(*code),
            Self::Random { .. } | Self::DescriptorMismatch => None,
        }
    }
}

#[allow(unsafe_code)]
impl CapabilitySids {
    fn desktop(name: &[u16]) -> Result<(Self, String), u32> {
        let mut groups = Self::default();
        let mut capabilities = Self::default();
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
        if capabilities.count != 1 || capabilities.sids.is_null() {
            return Err(ERROR_INVALID_DATA);
        }
        let mut value = null_mut();
        if unsafe { ConvertSidToStringSidW(*capabilities.sids, &mut value) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        let text = local_sid_string(value).ok_or(ERROR_INVALID_DATA)?;
        Ok((capabilities, text))
    }
}

#[allow(unsafe_code)]
impl Drop for CapabilitySids {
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

fn startup_desktop_name(name: &str) -> Vec<u16> {
    to_wide(&format!("Winsta0\\{name}"))
}

#[cfg(test)]
mod tests {
    use super::startup_desktop_name;

    #[test]
    fn startup_desktop_name_is_a_nul_terminated_windows_string() {
        let name = startup_desktop_name("Cageforge-test");

        assert_eq!(
            name,
            "Winsta0\\Cageforge-test"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>()
        );
    }
}
