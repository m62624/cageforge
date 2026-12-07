// SPDX-License-Identifier: Apache-2.0

//! Own the system policy handle and its System32 DLL through child creation.
use super::peer_policy::named_peer_policy;
use super::process::ProcessStartError;
use std::ffi::c_void;
use std::num::NonZeroU16;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, FreeLibrary, GetLastError, HANDLE, HMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{
    LPPROC_THREAD_ATTRIBUTE_LIST, UpdateProcThreadAttribute,
};

type Create = unsafe extern "system" fn(*const c_void, u32, u32, *mut HANDLE) -> i32;
type Close = unsafe extern "system" fn(HANDLE);
const PROCESS_SECURITY_ENVIRONMENT_ATTRIBUTE: usize = 0x00020023;

pub(super) struct Environment {
    handle: HANDLE,
    close: Close,
    _module: Module,
}
struct Module(HMODULE);

impl Environment {
    #[allow(unsafe_code)]
    pub(super) fn new(
        peer: &str,
        port: u16,
        desktop: &str,
        file_tag: &str,
    ) -> Result<Self, ProcessStartError> {
        let error = |step, code| ProcessStartError::SecurityEnvironment { step, code };
        let policy = NonZeroU16::new(port)
            .and_then(|port| named_peer_policy(peer, port, desktop, file_tag))
            .ok_or_else(|| error("invalid named-peer policy", ERROR_INVALID_DATA))?;
        let raw = unsafe {
            LoadLibraryExW(
                windows_sys::w!("processmodel.dll"),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if raw.is_null() {
            return Err(error("load processmodel.dll", unsafe { GetLastError() }));
        }
        let module = Module(raw);
        let create =
            unsafe { GetProcAddress(raw, c"CreateProcessSecurityEnvironment".as_ptr().cast()) }
                .ok_or_else(|| {
                    error("resolve CreateProcessSecurityEnvironment", unsafe {
                        GetLastError()
                    })
                })?;
        let close =
            unsafe { GetProcAddress(raw, c"CloseProcessSecurityEnvironment".as_ptr().cast()) }
                .ok_or_else(|| {
                    error("resolve CloseProcessSecurityEnvironment", unsafe {
                        GetLastError()
                    })
                })?;
        let create: Create = unsafe { std::mem::transmute(create) };
        let close: Close = unsafe { std::mem::transmute(close) };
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
impl Drop for Module {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}
