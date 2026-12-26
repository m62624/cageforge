// SPDX-License-Identifier: Apache-2.0

//! Own the system policy handle and its System32 DLL through child creation.
use super::peer_policy::{named_peer_policy, unrestricted_policy};
use super::process::ProcessStartError;
use crate::psec::{Close, SystemModule};
use std::num::NonZeroU16;
use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError, HANDLE};
use windows_sys::Win32::System::Threading::{
    LPPROC_THREAD_ATTRIBUTE_LIST, UpdateProcThreadAttribute,
};

const PROCESS_SECURITY_ENVIRONMENT_ATTRIBUTE: usize = 0x00020023;

pub(super) struct Environment {
    handle: HANDLE,
    close: Close,
    _module: SystemModule,
}

impl Environment {
    #[allow(unsafe_code)]
    pub(super) fn new(
        peer: &str,
        port: u16,
        desktop: &str,
        file_tags: &[String],
        volume_sync: &str,
    ) -> Result<Self, ProcessStartError> {
        let error = |step, code| ProcessStartError::SecurityEnvironment { step, code };
        let policy = NonZeroU16::new(port)
            .and_then(|port| named_peer_policy(peer, port, desktop, file_tags, volume_sync))
            .ok_or_else(|| error("invalid named-peer policy", ERROR_INVALID_DATA))?;
        Self::from_policy(&policy, false)
    }

    pub(super) fn direct(
        desktop: &str,
        file_tags: &[String],
        volume_sync: &str,
    ) -> Result<Self, ProcessStartError> {
        let policy = unrestricted_policy(desktop, file_tags, volume_sync).ok_or(
            ProcessStartError::SecurityEnvironment {
                step: "invalid Direct policy",
                code: ERROR_INVALID_DATA,
            },
        )?;
        Self::from_policy(&policy, true)
    }

    #[allow(unsafe_code)]
    fn from_policy(policy: &[u8], requires_ingress: bool) -> Result<Self, ProcessStartError> {
        let error = |step, code| ProcessStartError::SecurityEnvironment { step, code };
        let native_error = |(step, code)| error(step, code);
        let module = SystemModule::load(requires_ingress).map_err(native_error)?;
        let (create, close) = module.entry_points().map_err(native_error)?;
        let mut handle = std::ptr::null_mut();
        let size =
            u32::try_from(policy.len()).map_err(|_| error("policy size", ERROR_INVALID_DATA))?;
        let hr = unsafe { create(policy.as_ptr().cast(), size, 0, &mut handle) };
        if hr < 0 {
            return Err(error("CreateProcessSecurityEnvironment", hr as u32));
        }
        if handle.is_null() {
            return Err(error("empty security environment", ERROR_INVALID_DATA));
        }
        Ok(Self {
            handle,
            close,
            _module: module,
        })
    }

    #[allow(unsafe_code)]
    pub(super) fn attach(
        &self,
        list: LPPROC_THREAD_ATTRIBUTE_LIST,
    ) -> Result<(), ProcessStartError> {
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROCESS_SECURITY_ENVIRONMENT_ATTRIBUTE,
                (&raw const self.handle).cast(),
                size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(ProcessStartError::SecurityEnvironment {
                step: "attach security environment",
                code: unsafe { GetLastError() },
            });
        }
        Ok(())
    }
}

impl Drop for Environment {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe { (self.close)(self.handle) }
    }
}
