// SPDX-License-Identifier: Apache-2.0

//! On-demand local service for job-scoped Windows Kernel-File observation.
#![allow(unsafe_code)]
mod authority;
mod etw;
mod pipe;

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    BuildTrusteeWithSidW, ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo,
    SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetLengthSid};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::native_strings::wide;

static STOP: AtomicBool = AtomicBool::new(false);
const IDLE: Duration = Duration::from_secs(4);
const PREFIX: &str = "Cageforge.KernelFile.";

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn dispatch() -> io::Result<()> {
    let mut name = wide("Cageforge.KernelFile");
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(entry),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Release);
    }
    0
}

unsafe extern "system" fn entry(argc: u32, argv: *mut *mut u16) {
    if argc == 0 || argv.is_null() {
        return;
    }
    let status = unsafe { RegisterServiceCtrlHandlerExW(*argv, Some(control), ptr::null()) };
    if status.is_null() {
        return;
    }
    let state = |mode, accept, error| {
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: mode,
            dwControlsAccepted: accept,
            dwWin32ExitCode: error,
            ..Default::default()
        };
        unsafe {
            SetServiceStatus(status, &s);
        }
    };
    state(SERVICE_START_PENDING, 0, 0);
    let result = serve(|| {
        state(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        )
    });
    state(
        SERVICE_STOPPED,
        0,
        result.err().map_or(0, |e| {
            e.raw_os_error()
                .unwrap_or(windows_sys::Win32::Foundation::ERROR_GEN_FAILURE as i32)
                as u32
        }),
    );
}

fn wait_access(owner: &str) -> io::Result<Vec<u8>> {
    let mut sid = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide(owner).as_ptr(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid = Local(sid);
    let process = unsafe { GetCurrentProcess() };
    let mut sd = ptr::null_mut();
    let mut old = ptr::null_mut();
    let check = |n: u32| {
        if n == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(n as i32))
        }
    };
    check(unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old,
            ptr::null_mut(),
            &mut sd,
        )
    })?;
    let _sd = Local(sd);
    if old.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut rule = EXPLICIT_ACCESS_W {
        grfAccessMode: GRANT_ACCESS,
        grfAccessPermissions: 0x00100000,
        ..Default::default()
    };
    unsafe {
        BuildTrusteeWithSidW(&mut rule.Trustee, sid.0);
    }
    let mut acl = ptr::null_mut();
    check(unsafe { SetEntriesInAclW(1, &rule, old, &mut acl) })?;
    let _acl = Local(acl.cast());
    check(unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null(),
        )
    })?;
    Ok(unsafe { std::slice::from_raw_parts(sid.0.cast(), GetLengthSid(sid.0) as usize) }.to_vec())
}

fn serve(ready: impl FnOnce()) -> io::Result<()> {
    let path = std::env::current_exe()?;
    let owner = path
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix(PREFIX))
        .filter(|s| {
            s.starts_with("S-1-5-") && s[6..].bytes().all(|b| b == b'-' || b.is_ascii_digit())
        })
        .ok_or(io::ErrorKind::InvalidData)?;
    let owner_sid = wait_access(owner)?;
    let names = crate::account_identity::ManagedAccountNames::for_owner(owner);
    let accounts = [
        authority::account_sid(&names.offline)?,
        authority::account_sid(&names.online)?,
    ];
    let service = format!("{PREFIX}{}", crate::owner_identity::owner_key(owner));
    let scopes = Arc::new(Mutex::new(Vec::new()));
    let endpoint = pipe::Endpoint::new(&service, owner)?;
    let mut listener = endpoint.listen(true)?;
    let mut connections = Vec::new();
    let mut session = None;
    let mut active = Instant::now();
    ready();
    while !STOP.load(Ordering::Acquire) {
        if connections.len() < 32 && pipe::connected(&listener)? {
            let next = endpoint.listen(false)?;
            connections.push(pipe::Client::new(std::mem::replace(&mut listener, next)));
        }
        connections.retain_mut(|client| {
            client
                .poll(&owner_sid, &accounts, &service, &scopes, &mut session)
                .unwrap_or(false)
        });
        if let Ok(mut list) = scopes.lock() {
            list.retain(|s| s.strong_count() != 0);
        }
        if connections.is_empty() {
            session.take();
            if active.elapsed() >= IDLE {
                break;
            }
        } else {
            active = Instant::now();
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
