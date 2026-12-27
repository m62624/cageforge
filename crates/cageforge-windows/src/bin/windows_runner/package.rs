// SPDX-License-Identifier: Apache-2.0
//! AppContainer registration is per account. A kernel handle held by each live
//! runner keeps the registration in use; the last runner removes it. A mutex
//! serializes acquisition and release across sessions, never child execution.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows::core::HRESULT;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BAD_ENVIRONMENT, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, GetLastError, HANDLE, SetLastError,
    WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, GetLengthSid, GetTokenInformation, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TokenAppContainerSid,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenProcessToken, ReleaseMutex, WaitForSingleObject,
};

use super::{object_security::Descriptor, process::ProcessStartError, sid_fits_buffer};
use crate::native_strings::wide;
use crate::runner_protocol::WindowsRunnerFailureCode;

pub(super) struct Profile {
    name: Vec<u16>,
    sid: PackageSid,
    mutex: OwnedHandle,
    lease_name: Vec<u16>,
    lease: Option<OwnedHandle>,
}

struct PackageSid(*mut c_void);

struct RegistrationLock<'a>(&'a OwnedHandle);

impl Profile {
    pub(super) fn acquire(tag: &str, user_sid: &str) -> Result<Self, ProcessStartError> {
        if tag.len() != 32
            || !tag
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageProfile,
                code: ERROR_INVALID_DATA,
            });
        }
        Self::acquire_named(&format!("Cageforge.{tag}"), user_sid)
    }

    pub(super) fn acquire_peer(
        port: u16,
        user_sid: &str,
    ) -> Result<(Self, String), ProcessStartError> {
        let name = crate::account_identity::proxy_peer_profile(user_sid, port);
        Ok((Self::acquire_named(&name, user_sid)?, name))
    }

    fn acquire_named(name: &str, user_sid: &str) -> Result<Self, ProcessStartError> {
        Self::register(name, user_sid).map_err(|code| ProcessStartError::Package {
            operation: WindowsRunnerFailureCode::PackageProfile,
            code,
        })
    }

    #[allow(unsafe_code)]
    fn register(profile_name: &str, user_sid: &str) -> Result<Self, u32> {
        // Preserve the lease namespace used by existing command profiles.
        let suffix = profile_name
            .strip_prefix("Cageforge.")
            .ok_or(ERROR_INVALID_DATA)?;
        let name = wide(profile_name);
        let prefix = format!(r"Global\Cageforge.{user_sid}.{suffix}");
        let mutex_name = wide(&format!("{prefix}.lock"));
        let lease_name = wide(&format!("{prefix}.leases"));
        // Use explicit object-specific masks so the verified ACL matches the
        // kernel's mapped rights on both newly-created and existing objects.
        let security = Descriptor::parse(&format!("O:{user_sid}D:P(A;;0x1f0001;;;{user_sid})"))?;
        let mutex = owned(unsafe { CreateMutexW(&security.attributes(), 0, mutex_name.as_ptr()) })?;
        if !security.verify(mutex.as_raw_handle(), SE_KERNEL_OBJECT)? {
            return Err(ERROR_ACCESS_DENIED);
        }
        let lock = RegistrationLock::acquire(&mutex)?;
        let event_security =
            Descriptor::parse(&format!("O:{user_sid}D:P(A;;0x1f0003;;;{user_sid})"))?;
        unsafe {
            SetLastError(0);
        }
        let handle =
            unsafe { CreateEventW(&event_security.attributes(), 1, 0, lease_name.as_ptr()) };
        let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let lease = owned(handle)?;
        if !event_security.verify(lease.as_raw_handle(), SE_KERNEL_OBJECT)? {
            return Err(ERROR_ACCESS_DENIED);
        }
        let sid = if existing {
            PackageSid::derive(&name)?
        } else {
            match PackageSid::create(&name) {
                // The last runner may have been killed before it could release
                // its profile. No live lease exists for this account and policy.
                Err(hr) if hr == HRESULT::from_win32(ERROR_ALREADY_EXISTS).0 as u32 => {
                    delete_profile(&name)?;
                    PackageSid::create(&name)?
                }
                result => result?,
            }
        };
        drop(lock);
        Ok(Self {
            name,
            sid,
            mutex,
            lease_name,
            lease: Some(lease),
        })
    }

    pub(super) fn capabilities(&self, entries: &mut [SID_AND_ATTRIBUTES]) -> SECURITY_CAPABILITIES {
        SECURITY_CAPABILITIES {
            AppContainerSid: self.sid.0,
            Capabilities: entries.as_mut_ptr(),
            CapabilityCount: entries.len() as u32,
            Reserved: 0,
        }
    }

    pub(super) fn verify(&self, process: HANDLE) -> Result<(), ProcessStartError> {
        self.sid
            .verify_process(process)
            .map_err(|code| ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageIdentity,
                code,
            })
    }

    pub(super) fn release(&mut self) -> Result<(), ProcessStartError> {
        self.release_registration()
            .map_err(|code| ProcessStartError::Package {
                operation: WindowsRunnerFailureCode::PackageRelease,
                code,
            })
    }

    #[allow(unsafe_code)]
    fn release_registration(&mut self) -> Result<(), u32> {
        if self.lease.is_none() {
            return Ok(());
        }
        let _lock = RegistrationLock::acquire(&self.mutex)?;
        drop(self.lease.take());
        // Any surviving handle keeps the named object alive, including when
        // its owner acquired the registration before the original runner exited.
        const SYNCHRONIZE: u32 = 0x00100000;
        match owned(unsafe { OpenEventW(SYNCHRONIZE, 0, self.lease_name.as_ptr()) }) {
            Ok(_other_runner) => Ok(()),
            Err(ERROR_FILE_NOT_FOUND) => delete_profile(&self.name),
            Err(code) => Err(code),
        }
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = self.release_registration();
    }
}

// Concurrent logons can report a bad environment during profile creation.
// Keep the verified profile lock and lease. Never replay a command or retry
// access checks, SID derivation or stale-profile removal.
fn create_with_backoff<T>(
    mut create: impl FnMut() -> Result<T, u32>,
    mut wait: impl FnMut(Duration),
) -> Result<T, u32> {
    let bad_environment = HRESULT::from_win32(ERROR_BAD_ENVIRONMENT).0 as u32;
    for millis in [25, 50, 100, 200, 400] {
        match create() {
            Err(code) if code == bad_environment => wait(Duration::from_millis(millis)),
            result => return result,
        }
    }
    create()
}

#[allow(unsafe_code)]
impl PackageSid {
    fn create(name: &[u16]) -> Result<Self, u32> {
        create_with_backoff(|| Self::create_once(name), std::thread::sleep)
    }

    fn create_once(name: &[u16]) -> Result<Self, u32> {
        let mut sid = null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        Self::from_result(hr, sid)
    }

    fn derive(name: &[u16]) -> Result<Self, u32> {
        let mut sid = null_mut();
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        Self::from_result(hr, sid)
    }

    fn from_result(hr: i32, sid: *mut c_void) -> Result<Self, u32> {
        if hr < 0 {
            return Err(hr as u32);
        }
        if sid.is_null() {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(Self(sid))
    }

    fn verify_process(&self, process: HANDLE) -> Result<(), u32> {
        let sid = process_identity(process)?;
        let expected = unsafe {
            std::slice::from_raw_parts(self.0.cast::<u8>(), GetLengthSid(self.0) as usize)
        };
        if sid != expected {
            return Err(ERROR_INVALID_DATA);
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
impl Drop for PackageSid {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
        }
    }
}

#[allow(unsafe_code)]
impl<'a> RegistrationLock<'a> {
    fn acquire(mutex: &'a OwnedHandle) -> Result<Self, u32> {
        match unsafe { WaitForSingleObject(mutex.as_raw_handle(), 15000) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(mutex)),
            WAIT_FAILED => Err(unsafe { GetLastError() }),
            other => Err(other),
        }
    }
}

#[allow(unsafe_code)]
impl Drop for RegistrationLock<'_> {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0.as_raw_handle());
        }
    }
}

#[allow(unsafe_code)]
pub(super) fn process_identity(process: HANDLE) -> Result<Vec<u8>, u32> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    let token = owned(token)?;
    let mut required = 0;
    let result = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenAppContainerSid,
            null_mut(),
            0,
            &mut required,
        )
    };
    if result != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || (required as usize) < size_of::<TOKEN_APPCONTAINER_INFORMATION>()
    {
        return Err(ERROR_INVALID_DATA);
    }
    let mut buffer = vec![0u8; required as usize];
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenAppContainerSid,
            buffer.as_mut_ptr().cast(),
            required,
            &mut returned,
        )
    } == 0
    {
        return Err(unsafe { GetLastError() });
    }
    if returned > required || (returned as usize) < size_of::<TOKEN_APPCONTAINER_INFORMATION>() {
        return Err(ERROR_INVALID_DATA);
    }
    let actual = unsafe {
        std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>())
    }
    .TokenAppContainer;
    if !sid_fits_buffer(&buffer[..returned as usize], actual)
        || unsafe { windows_sys::Win32::Security::IsValidSid(actual) } == 0
    {
        return Err(ERROR_INVALID_DATA);
    }
    let len = unsafe { windows_sys::Win32::Security::GetLengthSid(actual) } as usize;
    let offset = actual as usize - buffer.as_ptr() as usize;
    buffer[..returned as usize]
        .get(offset..offset + len)
        .map(<[u8]>::to_vec)
        .ok_or(ERROR_INVALID_DATA)
}

#[allow(unsafe_code)]
fn owned(handle: HANDLE) -> Result<OwnedHandle, u32> {
    if handle.is_null() {
        Err(unsafe { GetLastError() })
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

#[allow(unsafe_code)]
fn delete_profile(name: &[u16]) -> Result<(), u32> {
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if hr < 0 { Err(hr as u32) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAD_ENVIRONMENT: u32 = 0x8007_000a;

    #[test]
    fn profile_creation_recovers_before_launch() {
        let mut results = [Err(BAD_ENVIRONMENT), Err(BAD_ENVIRONMENT), Ok(42)].into_iter();
        let mut waits = Vec::new();
        let result = create_with_backoff(|| results.next().unwrap(), |delay| waits.push(delay));
        assert_eq!(result, Ok(42));
        assert_eq!(
            waits,
            [Duration::from_millis(25), Duration::from_millis(50)]
        );
    }

    #[test]
    fn persistent_profile_error_is_bounded_and_preserved() {
        let mut attempts = 0;
        let mut delay = Duration::ZERO;
        let result = create_with_backoff(
            || {
                attempts += 1;
                Err::<(), _>(BAD_ENVIRONMENT)
            },
            |wait| delay += wait,
        );
        assert_eq!(result, Err(BAD_ENVIRONMENT));
        assert_eq!(attempts, 6);
        assert!(delay < Duration::from_secs(1));
    }

    #[test]
    fn other_profile_results_return_immediately() {
        for result in [
            Ok(()),
            Err(ERROR_BAD_ENVIRONMENT),
            Err(HRESULT::from_win32(ERROR_ACCESS_DENIED).0 as u32),
            Err(HRESULT::from_win32(ERROR_ALREADY_EXISTS).0 as u32),
        ] {
            assert_eq!(
                create_with_backoff(|| result, |_| panic!("unexpected retry")),
                result
            );
        }
    }
}
