// SPDX-License-Identifier: Apache-2.0

//! A diagnostic-only rerun of an owned fixture under the Windows debugger.
//! Loader snaps are enabled only for a fresh, unique image basename. This does
//! not change token or endpoint rights, and cannot satisfy the untraced gate.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_SEM_TIMEOUT, GetLastError, HANDLE,
    STATUS_BREAKPOINT,
};
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Diagnostics::Debug::{
    CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcessStop,
    EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    OUTPUT_DEBUG_STRING_EVENT, ReadProcessMemory, WaitForDebugEventEx,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_WRITE, REG_CREATED_NEW_KEY, REG_DWORD, REG_OPTION_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};

pub(super) struct LoaderTrace {
    key: ImageFlag,
    pid: Option<u32>,
}

struct ImageFlag {
    path: Vec<u16>,
    present: bool,
}

impl LoaderTrace {
    pub(super) fn new(basename: &OsStr) -> Result<Self, String> {
        let key = ImageFlag::create(basename)?;
        Ok(Self { key, pid: None })
    }

    pub(super) fn bind(&mut self, pid: u32) {
        self.pid = Some(pid);
    }

    #[allow(unsafe_code)]
    pub(super) fn drain(&mut self, process: HANDLE) -> Result<(), String> {
        let pid = self.pid.ok_or("missing diagnostic PID")?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut printed = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Err("loader diagnostic deadline".to_owned());
            }
            let mut event = DEBUG_EVENT::default();
            if unsafe { WaitForDebugEventEx(&mut event, 200) } == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_SEM_TIMEOUT {
                    continue;
                }
                return Err(format!("WaitForDebugEventEx: {code}"));
            }
            if event.dwProcessId != pid {
                return Err("unexpected diagnostic process".to_owned());
            }
            let mut disposition = DBG_CONTINUE;
            let mut exited = false;
            match event.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    describe_image(unsafe { event.u.CreateProcessInfo.hFile }, "image");
                    // Debug-event process/thread handles belong to Windows;
                    // ContinueDebugEvent on exit releases them automatically.
                }
                LOAD_DLL_DEBUG_EVENT => {
                    describe_image(unsafe { event.u.LoadDll.hFile }, "DLL");
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    let info = unsafe { event.u.DebugString };
                    // This is a trusted fixture diagnostic, still bound memory
                    // and output. The complete untraced logs remain retained.
                    let length = usize::from(info.nDebugStringLength)
                        * if info.fUnicode != 0 { 2 } else { 1 };
                    if printed.saturating_add(length) <= 512 * 1024 {
                        let mut data = vec![0u8; length];
                        let mut read = 0;
                        if length != 0
                            && unsafe {
                                ReadProcessMemory(
                                    process,
                                    info.lpDebugStringData.cast(),
                                    data.as_mut_ptr().cast(),
                                    length,
                                    &mut read,
                                )
                            } != 0
                        {
                            data.truncate(read);
                            let text = if info.fUnicode != 0 {
                                let wide = data
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                                    .collect::<Vec<_>>();
                                String::from_utf16_lossy(&wide)
                            } else {
                                String::from_utf8_lossy(&data).into_owned()
                            };
                            println!("loader snap: {}", text.trim_end_matches('\0'));
                        } else {
                            println!("loader snap read failed: {}", unsafe { GetLastError() });
                        }
                        printed += length;
                    } else if printed <= 512 * 1024 {
                        println!("loader snap diagnostic output bound reached");
                        printed = 512 * 1024 + 1;
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    let info = unsafe { event.u.Exception };
                    println!(
                        "loader exception: code={:#010x}; address={:?}; first_chance={}",
                        info.ExceptionRecord.ExceptionCode as u32,
                        info.ExceptionRecord.ExceptionAddress,
                        info.dwFirstChance
                    );
                    if info.ExceptionRecord.ExceptionCode != STATUS_BREAKPOINT {
                        disposition = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    println!("loader diagnostic exit: {:#010x}", unsafe {
                        event.u.ExitProcess.dwExitCode
                    });
                    exited = true;
                }
                _ => {}
            }
            if unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, disposition) } == 0
            {
                return Err(format!("ContinueDebugEvent: {}", unsafe { GetLastError() }));
            }
            if exited {
                self.pid = None;
                return Ok(());
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn close(&mut self) -> Result<(), String> {
        if let Some(pid) = self.pid.take()
            && unsafe { DebugActiveProcessStop(pid) } == 0
        {
            return Err(format!("detach diagnostic process: {}", unsafe {
                GetLastError()
            }));
        }
        self.key.close()
    }
}

impl Drop for LoaderTrace {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("loader trace cleanup: {error}");
        }
    }
}

impl ImageFlag {
    #[allow(unsafe_code)]
    fn create(basename: &OsStr) -> Result<Self, String> {
        let text = basename.to_str().ok_or("non-Unicode diagnostic image")?;
        if !text.starts_with("cageforge-loader-") || text.contains(['\\', '/']) {
            return Err("invalid diagnostic image basename".to_owned());
        }
        let path = wide(format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{text}"
        ));
        let mut handle = ptr::null_mut();
        let mut disposition = 0;
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_WRITE,
                ptr::null(),
                &mut handle,
                &mut disposition,
            )
        };
        if code != 0 {
            return Err(format!("create owned image flag: {code}"));
        }
        if disposition != REG_CREATED_NEW_KEY {
            unsafe { RegCloseKey(handle) };
            return Err("diagnostic image key already exists; left unchanged".to_owned());
        }
        let owner = Self {
            path,
            present: true,
        };
        let flag = 2u32.to_le_bytes(); // FLG_SHOW_LDR_SNAPS
        let code = unsafe {
            RegSetValueExW(
                handle,
                wide("GlobalFlag").as_ptr(),
                0,
                REG_DWORD,
                flag.as_ptr(),
                flag.len() as u32,
            )
        };
        let closed = unsafe { RegCloseKey(handle) };
        if code != 0 || closed != 0 {
            return Err(format!(
                "configure owned image flag: set={code}, close={closed}"
            ));
        }
        println!("loader diagnostic image flag: image={text}; GlobalFlag=0x2; owned=true");
        Ok(owner)
    }

    #[allow(unsafe_code)]
    fn close(&mut self) -> Result<(), String> {
        if self.present {
            let code = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, self.path.as_ptr()) };
            if code != 0 {
                return Err(format!("remove owned image flag: {code}"));
            }
            self.present = false;
            println!("loader diagnostic image flag removed");
        }
        Ok(())
    }
}

impl Drop for ImageFlag {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("loader image flag cleanup: {error}");
        }
    }
}

#[allow(unsafe_code)]
fn describe_image(raw: HANDLE, kind: &str) {
    if raw.is_null() {
        println!("loader {kind}: no image handle");
        return;
    }
    let _owner = unsafe { OwnedHandle::from_raw_handle(raw as _) };
    let mut path = vec![0u16; 32_768];
    let length = unsafe { GetFinalPathNameByHandleW(raw, path.as_mut_ptr(), path.len() as u32, 0) };
    if length != 0 && (length as usize) < path.len() {
        println!(
            "loader {kind}: {}",
            String::from_utf16_lossy(&path[..length as usize])
        );
    } else {
        println!("loader {kind} path failed: {}", unsafe { GetLastError() });
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}
