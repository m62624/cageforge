// SPDX-License-Identifier: Apache-2.0

//! Verify ownership, job membership and process lifetime before accepting a file observation.
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;

use cageforge_backend_api::WindowsFileOpen;
use windows_sys::Win32::Foundation::{DuplicateHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountNameW, RevertToSelf, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken,
    OpenThreadToken, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub(super) struct Scope {
    job: OwnedHandle,
    root: OwnedHandle,
    root_pid: u32,
    user: Vec<u8>,
    since: u64,
    pub events: SyncSender<WindowsFileOpen>,
    pub lost: AtomicU64,
}

impl Scope {
    pub(super) fn register(
        pipe: &File,
        request: &[u8; 24],
        owner: &[u8],
        accounts: &[Vec<u8>; 2],
        events: SyncSender<WindowsFileOpen>,
    ) -> io::Result<Self> {
        use windows_sys::Win32::System::SystemServices::JOB_OBJECT_UILIMIT_ALL;
        let invalid = |_| io::Error::from(io::ErrorKind::InvalidData);
        if &request[..4] != b"CFK2" {
            return Err(denied());
        }
        let root_pid = u32::from_le_bytes(request[4..8].try_into().map_err(invalid)?);
        let birth = u64::from_le_bytes(request[8..16].try_into().map_err(invalid)?);
        let value = u64::from_le_bytes(request[16..].try_into().map_err(invalid)?);
        if value == 0 || value > isize::MAX as u64 {
            return Err(denied());
        }
        let peer = caller_process(pipe, owner)?;
        let mut copy = ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                peer.as_raw_handle(),
                value as usize as HANDLE,
                GetCurrentProcess(),
                &mut copy,
                windows_sys::Win32::System::SystemServices::JOB_OBJECT_QUERY,
                0,
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let job = handle(copy)?;
        let counts: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION =
            job_info(&job, JobObjectBasicAccountingInformation)?;
        let limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            job_info(&job, JobObjectExtendedLimitInformation)?;
        let ui: JOBOBJECT_BASIC_UI_RESTRICTIONS = job_info(&job, JobObjectBasicUIRestrictions)?;
        if counts.TotalProcesses != 1
            || counts.ActiveProcesses != 1
            || limits.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            || ui.UIRestrictionsClass != JOB_OBJECT_UILIMIT_ALL
        {
            return Err(denied());
        }
        let root = handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, root_pid) })?;
        let user = process_user(&root)?;
        if !accounts.contains(&user) || !member(&root, &job) || times(&root) != Some((birth, 0)) {
            return Err(denied());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let since = 116444736000000000 + (now.as_nanos() / 100) as u64;
        Ok(Self {
            root,
            job,
            root_pid,
            user,
            since,
            events,
            lost: AtomicU64::new(0),
        })
    }

    pub(super) fn includes(&self, pid: u32, at: u64) -> bool {
        if at < self.since {
            return false;
        }
        let child;
        let process = if pid == self.root_pid {
            &self.root
        } else {
            let Ok(p) = handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
            else {
                return false;
            };
            if !member(&p, &self.job) || process_user(&p).ok().as_ref() != Some(&self.user) {
                return false;
            }
            child = p;
            &child
        };
        times(process).is_some_and(|(b, e)| b <= at && (e == 0 || at <= e))
    }

    pub(super) fn drop_event(&self) {
        self.lost.fetch_add(1, Ordering::Relaxed);
    }
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub(super) fn handle(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn token_user(token: &OwnedHandle) -> io::Result<Vec<u8>> {
    // The maximum SID length is fixed by Windows.
    let mut storage = [0usize; 32];
    let mut len = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size_of_val(&storage) as u32,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sid = unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let size = unsafe { GetLengthSid(sid) } as usize;
    Ok(unsafe { std::slice::from_raw_parts(sid.cast(), size) }.to_vec())
}

fn process_user(process: &OwnedHandle) -> io::Result<Vec<u8>> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_user(&handle(token)?)
}

pub(super) fn account_sid(name: &str) -> io::Result<Vec<u8>> {
    let name = super::wide(name);
    let mut sid = [0u32; 20];
    let mut domain = [0u16; 256];
    let mut bytes = size_of_val(&sid) as u32;
    let mut units = domain.len() as u32;
    let mut kind = 0;
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut bytes,
            domain.as_mut_ptr(),
            &mut units,
            &mut kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    account_sid_bytes(&sid)
}

fn account_sid_bytes(storage: &[u32; 20]) -> io::Result<Vec<u8>> {
    let sid = storage.as_ptr().cast_mut().cast();
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // LookupAccountNameW can leave the supplied capacity unchanged on success.
    let length = unsafe { GetLengthSid(sid) } as usize;
    if length > size_of_val(storage) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(unsafe { std::slice::from_raw_parts(sid.cast(), length) }.to_vec())
}

fn caller_process(pipe: &File, owner: &[u8]) -> io::Result<OwnedHandle> {
    let mut sender = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut sender) } == 0 || sender == 0
    {
        return Err(denied());
    }
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort()
            }
        }
    }
    let _revert = Revert;
    let mut token = ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if token_user(&handle(token)?)? != owner {
        return Err(denied());
    }
    let client = handle(unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            sender,
        )
    })?;
    if process_user(&client)? != owner {
        return Err(denied());
    }
    Ok(client)
}

fn times(p: &OwnedHandle) -> Option<(u64, u64)> {
    let [mut b, mut e, mut k, mut u] = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(p.as_raw_handle(), &mut b, &mut e, &mut k, &mut u) } == 0 {
        return None;
    }
    let ticks = |t: FILETIME| u64::from(t.dwLowDateTime) | (u64::from(t.dwHighDateTime) << 32);
    Some((ticks(b), ticks(e)))
}

fn job_info<T: Default>(job: &OwnedHandle, kind: i32) -> io::Result<T> {
    let mut out = T::default();
    let mut n = 0;
    if unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            kind,
            (&raw mut out).cast(),
            size_of::<T>() as u32,
            &mut n,
        )
    } == 0
        || n as usize != size_of::<T>()
    {
        return Err(denied());
    }
    Ok(out)
}

fn member(process: &OwnedHandle, job: &OwnedHandle) -> bool {
    let mut yes = 0;
    unsafe {
        IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut yes) != 0 && yes != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{CreateWellKnownSid, WinLocalSystemSid};

    #[test]
    fn account_lookup_ignores_unused_sid_buffer_capacity() {
        let mut storage = [u32::MAX; 20];
        let mut size = size_of_val(&storage) as u32;
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinLocalSystemSid,
                    ptr::null_mut(),
                    storage.as_mut_ptr().cast(),
                    &mut size,
                )
            },
            0
        );
        let sid = account_sid_bytes(&storage).unwrap();
        assert_eq!(sid.len(), size as usize);
        assert_eq!(sid, [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    }
}
