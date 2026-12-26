// SPDX-License-Identifier: Apache-2.0

//! Native PSEC availability shared by request preparation and the command runner.

use std::ffi::{CStr, c_void};
use windows_sys::Win32::Foundation::{FARPROC, FreeLibrary, GetLastError, HANDLE, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

pub(crate) struct SystemModule(HMODULE);

pub(crate) type Create = unsafe extern "system" fn(*const c_void, u32, u32, *mut HANDLE) -> i32;

pub(crate) type Close = unsafe extern "system" fn(HANDLE);

impl SystemModule {
    #[allow(unsafe_code)]
    pub(crate) fn load(requires_ingress: bool) -> Result<Self, (&'static str, u32)> {
        let raw = unsafe {
            LoadLibraryExW(
                windows_sys::w!("processmodel.dll"),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if raw.is_null() {
            return Err(("load processmodel.dll", unsafe { GetLastError() }));
        }
        let module = Self(raw);
        module.check_support(requires_ingress)?;
        Ok(module)
    }

    #[allow(unsafe_code)]
    fn check_support(&self, requires_ingress: bool) -> Result<(), (&'static str, u32)> {
        if requires_ingress {
            type Version = unsafe extern "system" fn(u32, *mut u8, *mut u32) -> i32;
            type Support = unsafe extern "system" fn(*mut u64) -> i32;
            let unavailable = || {
                (
                    "PSEC 1.1 host loopback unavailable",
                    windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED,
                )
            };
            let version = unsafe {
                GetProcAddress(
                    self.0,
                    c"IsProcessSecurityEnvironmentVersionSupported"
                        .as_ptr()
                        .cast(),
                )
            }
            .ok_or_else(unavailable)?;
            let query = unsafe {
                GetProcAddress(
                    self.0,
                    c"QueryProcessSecurityEnvironmentSupport".as_ptr().cast(),
                )
            }
            .ok_or_else(unavailable)?;
            let version: Version = unsafe { std::mem::transmute(version) };
            let query: Support = unsafe { std::mem::transmute(query) };
            let (mut available, mut minor, mut flags) = (0, 0, 0);
            if unsafe { version(1, &mut available, &mut minor) } < 0
                || available == 0
                || minor < 1
                || unsafe { query(&mut flags) } < 0
                || flags & 8 == 0
            {
                return Err(unavailable());
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn entry_points(&self) -> Result<(Create, Close), (&'static str, u32)> {
        let create = self.export(
            c"CreateProcessSecurityEnvironment",
            "resolve CreateProcessSecurityEnvironment",
        )?;
        let close = self.export(
            c"CloseProcessSecurityEnvironment",
            "resolve CloseProcessSecurityEnvironment",
        )?;
        // These System32 exports have the processmodel.h ABI. Their caller retains the module.
        Ok(unsafe {
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Create>(create),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Close>(close),
            )
        })
    }

    #[allow(unsafe_code)]
    fn export(
        &self,
        name: &CStr,
        step: &'static str,
    ) -> Result<unsafe extern "system" fn() -> isize, (&'static str, u32)> {
        let proc: FARPROC = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) };
        proc.ok_or_else(|| (step, unsafe { GetLastError() }))
    }
}

impl Drop for SystemModule {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}
