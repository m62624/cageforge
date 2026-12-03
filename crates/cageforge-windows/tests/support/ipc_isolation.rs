// SPDX-License-Identifier: Apache-2.0

//! Native qualification of an additional IPC boundary before backend wiring.
//!
//! These probes deliberately use Win32 process creation directly: they test an
//! OS primitive, not the Cageforge backend. Passing them cannot establish the
//! backend's filesystem, network, descendant or cleanup contract.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, FreeSid, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    SECURITY_CAPABILITIES, SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

struct ProcessOwner {
    process: OwnedHandle,
    job: OwnedHandle,
}

struct Attributes {
    storage: Vec<usize>,
    initialized: bool,
}

struct PackageSid(*mut c_void);

struct LocalAllocation(*mut c_void);

#[allow(unsafe_code)]
impl Drop for ProcessOwner {
    fn drop(&mut self) {
        // Test failure must not leave a native child alive. The Job is also
        // kill-on-close if a bounded observation below cannot confirm exit.
        unsafe {
            TerminateJobObject(self.job.as_raw_handle() as _, 125);
            WaitForSingleObject(self.process.as_raw_handle() as _, 5_000);
        }
    }
}

#[allow(unsafe_code)]
impl Drop for Attributes {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.pointer());
            }
        }
    }
}

impl Attributes {
    fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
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
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.as_ref().encode_wide().chain([0]).collect()
}

#[allow(unsafe_code)]
fn current_user_sid() -> String {
    let mut raw = ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw_handle(raw as _) };
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle() as _,
            TokenUser,
            ptr::null_mut(),
            0,
            &mut bytes,
        );
    }
    assert!(bytes as usize >= size_of::<TOKEN_USER>());
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle() as _,
                TokenUser,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        },
        0
    );
    let sid = unsafe { (*(storage.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    sid_string(sid)
}

#[allow(unsafe_code)]
fn sid_string(sid: *mut c_void) -> String {
    let mut text = ptr::null_mut();
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
    let allocated = LocalAllocation(text.cast());
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) }).unwrap();
    drop(allocated);
    text
}

#[allow(unsafe_code)]
fn allow_test_package(path: &Path, sid: &str) {
    // Only a disposable test tree is changed. The unique package gets its
    // fixture image and result file; no host/system ACL is changed here.
    let text = wide(format!(
        "D:P(A;OICI;GA;;;WD)(A;OICI;GA;;;{sid})S:(ML;OICI;NW;;;LW)"
    ));
    let mut raw = ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        },
        0,
        "fixture descriptor: {}",
        unsafe { GetLastError() }
    );
    let descriptor = LocalAllocation(raw);
    assert_ne!(
        unsafe {
            SetFileSecurityW(
                wide(path).as_ptr(),
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                descriptor.0,
            )
        },
        0,
        "fixture package ACL: {}",
        unsafe { GetLastError() }
    );
}

#[allow(unsafe_code)]
fn run_probe(
    fixture: &Path,
    directory: &Path,
    package: &PackageSid,
    denied: &str,
    allowed: Option<&str>,
    log: &Path,
) {
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: package.0,
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    // Documented PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT (1).
    let mut package_policy = 1u32;
    let mut bytes = 0;
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut bytes);
    }
    assert!(bytes > 0, "attribute sizing failed");
    let mut attributes = Attributes {
        storage: vec![0; bytes.div_ceil(size_of::<usize>())],
        initialized: false,
    };
    assert_ne!(
        unsafe { InitializeProcThreadAttributeList(attributes.pointer(), 2, 0, &mut bytes) },
        0
    );
    attributes.initialized = true;
    for (kind, pointer, bytes) in [
        (
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&mut capabilities as *mut SECURITY_CAPABILITIES).cast::<c_void>(),
            size_of::<SECURITY_CAPABILITIES>(),
        ),
        (
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            (&mut package_policy as *mut u32).cast::<c_void>(),
            size_of::<u32>(),
        ),
    ] {
        assert_ne!(
            unsafe {
                UpdateProcThreadAttribute(
                    attributes.pointer(),
                    0,
                    kind as usize,
                    pointer,
                    bytes,
                    ptr::null_mut(),
                    ptr::null(),
                )
            },
            0,
            "AppContainer attribute {kind}: {}",
            unsafe { GetLastError() }
        );
    }
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    assert!(!job.is_null());
    let job = unsafe { OwnedHandle::from_raw_handle(job as _) };
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    assert_ne!(
        unsafe {
            SetInformationJobObject(
                job.as_raw_handle() as _,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            )
        },
        0
    );
    let mut environment = std::collections::BTreeMap::from([
        (
            super::SANDBOX_FIXTURE_MODE.to_owned(),
            "app-container-ipc".to_owned(),
        ),
        (
            super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED.to_owned(),
            denied.to_owned(),
        ),
        (
            "CAGEFORGE_IPC_QUALIFICATION_LOG".to_owned(),
            log.display().to_string(),
        ),
        (
            "SystemRoot".to_owned(),
            std::env::var("SystemRoot").expect("Windows runtime root"),
        ),
    ]);
    if let Some(allowed) = allowed {
        environment.insert(
            super::SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED.to_owned(),
            allowed.to_owned(),
        );
    }
    let mut environment = environment
        .into_iter()
        .flat_map(|(k, v)| wide(format!("{k}={v}")))
        .collect::<Vec<_>>();
    environment.push(0);
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.pointer();
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut command = wide(format!("\"{}\"", fixture.display()));
    assert_ne!(
        unsafe {
            CreateProcessW(
                wide(fixture).as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_SUSPENDED
                    | CREATE_NO_WINDOW,
                environment.as_ptr().cast(),
                wide(directory).as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        },
        0,
        "LPAC process creation: {}",
        unsafe { GetLastError() }
    );
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
    // No untrusted instruction runs before its Job is assigned.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle() as _, process.as_raw_handle() as _) }
        == 0
    {
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(
                process.as_raw_handle() as _,
                125,
            );
            WaitForSingleObject(process.as_raw_handle() as _, 5_000);
        }
        panic!("assign LPAC qualification Job: {}", unsafe {
            GetLastError()
        });
    }
    let owner = ProcessOwner { process, job };
    assert_ne!(
        unsafe { ResumeThread(thread.as_raw_handle() as _) },
        u32::MAX
    );
    assert_eq!(
        unsafe { WaitForSingleObject(owner.process.as_raw_handle() as _, 20_000) },
        WAIT_OBJECT_0,
        "LPAC fixture did not complete startup and IPC probe"
    );
    let mut code = 0;
    assert_ne!(
        unsafe { GetExitCodeProcess(owner.process.as_raw_handle() as _, &mut code) },
        0
    );
    let result = std::fs::read_to_string(log);
    assert_eq!(code, 0, "LPAC result: {result:?}");
    assert_eq!(result.expect("fixture result"), "app-container-ipc-ok");
}

#[test]
#[allow(unsafe_code)]
fn lpac_can_qualify_exact_named_pipe_access_without_a_profile() {
    super::pipe_security::require_host_integrity().expect("host control integrity");
    let temp = tempfile::tempdir().expect("test workspace");
    let name = wide(format!(
        "cageforge-ipc-{}-{}",
        std::process::id(),
        temp.path().file_name().unwrap().display()
    ));
    let mut package = ptr::null_mut();
    let status = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut package) };
    assert_eq!(status, 0, "derive package SID HRESULT");
    let package = PackageSid(package);
    let sid = sid_string(package.0);
    let creator = current_user_sid();
    allow_test_package(temp.path(), &sid);
    let fixture = temp.path().join("ipc-fixture.exe");
    std::fs::copy(
        env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
        &fixture,
    )
    .expect("copy image");
    let suffix = temp.path().file_name().unwrap().display().to_string();
    // AppContainer pipe probes use the documented LOCAL namespace. Keep
    // every control and the LPAC client on the same exact native names.
    // This OS-primitive probe does not change Cageforge's endpoint grammar.
    let ordinary = format!(r"\\.\pipe\LOCAL\cageforge-lpac-{suffix}-ordinary");
    let ambient = format!(r"\\.\pipe\LOCAL\cageforge-lpac-{suffix}-ambient");
    let allowed = format!(r"\\.\pipe\LOCAL\cageforge-lpac-{suffix}-allowed");
    let ordinary_server = super::start_test_named_pipe(&ordinary).expect("ordinary pipe");
    // Shared package groups must not silently turn into an endpoint grant.
    let ambient_server = super::start_test_named_pipe_with_descriptor(
        &ambient,
        "D:P(A;;GA;;;WD)(A;;GA;;;AC)(A;;GA;;;S-1-15-2-2)S:(ML;;NW;;;LW)",
    )
    .expect("ambient pipe");
    let approved_server = super::start_test_named_pipe_with_descriptor(
        &allowed,
        &format!("D:P(A;;FA;;;{creator})(A;;0x12019f;;;{sid})S:(ML;;NW;;;LW)"),
    )
    .expect("approved pipe");
    for (pipe, server) in [
        (&ordinary, &ordinary_server),
        (&ambient, &ambient_server),
        (&allowed, &approved_server),
    ] {
        let parent_security = super::pipe_security::observe(Some(&server.descriptor_hex))
            .unwrap_or_else(|error| format!("parent diagnostic failed: {error}"));
        // Only the LPAC image belongs in the Low-labelled package workspace.
        // NEW_PROCESS_MIN would also lower an ordinary child launched from
        // that image, invalidating the outside-sandbox positive control.
        let control =
            std::process::Command::new(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"))
                .env(super::SANDBOX_FIXTURE_MODE, "named-pipe-accessible")
                .env(super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED, pipe)
                .env(super::pipe_security::DESCRIPTOR_ENV, &server.descriptor_hex)
                .output()
                .expect("host access control");
        assert!(
            control.status.success(),
            "control failed: {control:?}; ordinary={}; ambient={}; allowed={}; package={sid}; creator={creator}; parent_security={parent_security}",
            ordinary_server.descriptor,
            ambient_server.descriptor,
            approved_server.descriptor
        );
        println!("{}", String::from_utf8_lossy(&control.stdout));
    }
    run_probe(
        &fixture,
        temp.path(),
        &package,
        &ordinary,
        None,
        &temp.path().join("empty.log"),
    );
    run_probe(
        &fixture,
        temp.path(),
        &package,
        &ordinary,
        Some(&allowed),
        &temp.path().join("allowed.log"),
    );
    run_probe(
        &fixture,
        temp.path(),
        &package,
        &ambient,
        None,
        &temp.path().join("ambient.log"),
    );
    drop((ordinary_server, ambient_server, approved_server));
}
