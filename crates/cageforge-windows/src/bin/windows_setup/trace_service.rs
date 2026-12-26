// SPDX-License-Identifier: Apache-2.0

//! Registration of the owner's demand-start collector with the Service Control Manager.
#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_STATUS,
    SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity,
};

use super::registry::OwnerSetupLease;
use super::{NativeSetupFailure, NativeSetupResult};
use crate::setup_protocol::{SetupFailureCode, SetupStage};

const RECORD: &str = "KernelFileService";
const LOCAL_SERVICE: &str = r"NT AUTHORITY\LocalService";

const IMAGE_RECORD: &str = "KernelFileImage";

struct Handle(SC_HANDLE);

impl Handle {
    fn checked(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn name(owner: &str) -> String {
    format!(
        "Cageforge.KernelFile.{}",
        crate::owner_identity::owner_key(owner)
    )
}

fn fail(e: io::Error) -> NativeSetupFailure {
    NativeSetupFailure::new(
        SetupStage::StateDirectory,
        SetupFailureCode::CommandRunnerInstall,
        e.raw_os_error().map(|s| s as u32),
        format!("Kernel-File service: {e}"),
    )
}

fn manager(access: u32) -> io::Result<Handle> {
    Handle::checked(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) })
}

fn quoted(path: &Path) -> io::Result<Vec<u16>> {
    let units: Vec<_> = path.as_os_str().encode_wide().collect();
    if !path.is_absolute() || units.contains(&0) || units.contains(&34) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(std::iter::once(34)
        .chain(units)
        .chain([34])
        .chain(" --kernel-file-service".encode_utf16())
        .chain([0])
        .collect())
}

// An earlier installation can be repaired only when its registered binary and account match.
fn verify(service: &Handle, expected: &[u16]) -> io::Result<()> {
    let mut bytes = 0;
    unsafe {
        QueryServiceConfigW(service.0, ptr::null_mut(), 0, &mut bytes);
    }
    if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || !(size_of::<QUERY_SERVICE_CONFIGW>()..=8192).contains(&(bytes as usize))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    let config = storage.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if unsafe { QueryServiceConfigW(service.0, config, bytes, &mut bytes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let c = unsafe { &*config };
    let matches = |p: *const u16, value: &[u16]| {
        let start = p as usize;
        let end = storage.as_ptr() as usize + storage.len() * size_of::<usize>();
        start >= storage.as_ptr() as usize
            && start.is_multiple_of(2)
            && start
                .checked_add(value.len() * 2)
                .is_some_and(|last| last <= end)
            && unsafe { std::slice::from_raw_parts(p, value.len()) } == value
    };
    if c.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || c.dwStartType != SERVICE_DEMAND_START
        || !matches(c.lpBinaryPathName, expected)
        || !matches(c.lpServiceStartName, &wide(LOCAL_SERVICE))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn grant_start(service: &Handle, owner: &str) -> io::Result<()> {
    if !owner.starts_with("S-1-5-") || !owner[6..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let acl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRP;;;{owner})"));
    let mut sd = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ok = unsafe { SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, sd) };
    let result = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe {
        LocalFree(sd);
    }
    result
}

fn register(owner: &str, lease: &OwnerSetupLease, path: &Path) -> NativeSetupResult<()> {
    let service_name = name(owner);
    let n = wide(&service_name);
    let cmd = quoted(path).map_err(fail)?;
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE).map_err(fail)?;
    let claimed = lease.read_grant(RECORD)?;
    if claimed.as_ref().is_some_and(|s| s != &service_name) {
        return Err(fail(io::ErrorKind::InvalidData.into()));
    }
    let created = Handle::checked(unsafe {
        CreateServiceW(
            scm.0,
            n.as_ptr(),
            n.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            wide(LOCAL_SERVICE).as_ptr(),
            ptr::null(),
        )
    });
    let (service, new) = match created {
        Ok(s) => (s, true),
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) && claimed.is_some() => (
            Handle::checked(unsafe { OpenServiceW(scm.0, n.as_ptr(), SERVICE_ALL_ACCESS) })
                .map_err(fail)?,
            false,
        ),
        Err(e) => return Err(fail(e)),
    };
    let result = verify(&service, &cmd)
        .and_then(|()| grant_start(&service, owner))
        .map_err(fail)
        .and_then(|()| lease.record_grant(RECORD, &service_name));
    if result.is_err() && new && unsafe { DeleteService(service.0) } == 0 {
        return Err(fail(io::Error::last_os_error()));
    }
    result
}

fn unregister(owner: &str, lease: &OwnerSetupLease, path: &Path) -> NativeSetupResult<()> {
    let expected = name(owner);
    let Some(recorded) = lease.read_grant(RECORD)? else {
        return Ok(());
    };
    if recorded != expected {
        return Err(fail(io::ErrorKind::InvalidData.into()));
    }
    let scm = manager(SC_MANAGER_CONNECT).map_err(fail)?;
    let n = wide(&expected);
    let service = Handle::checked(unsafe { OpenServiceW(scm.0, n.as_ptr(), SERVICE_ALL_ACCESS) });
    match service {
        Ok(s) => {
            verify(&s, &quoted(path).map_err(fail)?).map_err(fail)?;
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut state = SERVICE_STATUS::default();
            let mut stopping = false;
            loop {
                if unsafe { QueryServiceStatus(s.0, &mut state) } == 0 {
                    return Err(fail(io::Error::last_os_error()));
                }
                if state.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                if !stopping && state.dwControlsAccepted & SERVICE_ACCEPT_STOP != 0 {
                    if unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut state) } == 0 {
                        return Err(fail(io::Error::last_os_error()));
                    }
                    stopping = true;
                }
                if Instant::now() >= deadline {
                    return Err(fail(io::ErrorKind::TimedOut.into()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if unsafe { DeleteService(s.0) } == 0 {
                return Err(fail(io::Error::last_os_error()));
            }
        }
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {}
        Err(e) => return Err(fail(e)),
    }
    lease.forget_grant(RECORD)
}

pub(super) fn install(owner: &str, lease: &OwnerSetupLease, bytes: &[u8]) -> NativeSetupResult<()> {
    let path = super::security::collector_path(owner)?;
    let actual = super::security::collector_digest(&path, owner)?;
    let record = lease.read_grant(IMAGE_RECORD)?;
    if let Some(digest) = &actual
        && !record
            .as_deref()
            .is_some_and(|r| r.split(' ').any(|d| d == digest))
    {
        return Err(fail(io::Error::other(
            "collector executable does not match the installation record",
        )));
    }
    let next = super::resources::hex_digest(bytes);
    if actual.as_ref() != Some(&next) {
        unregister(owner, lease, &path)?;
        let intent = actual.map_or_else(|| next.clone(), |old| format!("{old} {next}"));
        lease.record_grant(IMAGE_RECORD, &intent)?;
        super::security::stage_collector(&path, owner, bytes)?;
        if super::security::collector_digest(&path, owner)?.as_ref() != Some(&next) {
            return Err(fail(io::ErrorKind::InvalidData.into()));
        }
    }
    lease.record_grant(IMAGE_RECORD, &next)?;
    register(owner, lease, &path)
}

pub(super) fn remove(owner: &str, lease: &OwnerSetupLease) -> NativeSetupResult<()> {
    let Some(record) = lease.read_grant(IMAGE_RECORD)? else {
        return Ok(());
    };
    let path = super::security::collector_path(owner)?;
    let current = super::security::collector_digest(&path, owner)?;
    if current
        .as_ref()
        .is_some_and(|s| !record.split(' ').any(|d| d == s))
    {
        return Err(fail(io::Error::other("collector executable changed")));
    }
    unregister(owner, lease, &path)?;
    if current.is_some() {
        std::fs::remove_file(path).map_err(fail)?;
    }
    lease.forget_grant(IMAGE_RECORD)
}
