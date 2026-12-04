// SPDX-License-Identifier: Apache-2.0

//! Native qualification of an additional IPC boundary before backend wiring.
//!
//! These probes deliberately use Win32 process creation directly: they test an
//! OS primitive, not the Cageforge backend. Passing them cannot establish the
//! backend's filesystem, network, descendant or cleanup contract.
//! The probe owns a unique per-user AppContainer profile and deletes it after
//! its children exit. Deriving a SID alone does not provision that profile.
//! Resource owners, launch ordering and endpoint setup stay together so the
//! Job, profile and pipe cleanup boundary remains visible in one harness.

use std::ffi::{OsString, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, FreeSid, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    SECURITY_CAPABILITIES, SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenSessionId, TokenUser,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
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

struct TestProfile {
    name: Vec<u16>,
    sid: PackageSid,
    owned: bool,
}

struct PackageSid(*mut c_void);

struct LocalAllocation(*mut c_void);

struct TaskAllocation(*mut c_void);

struct PipeEndpoint {
    host: String,
    child: String,
}

enum ProbeKind {
    Lpac,
    AppContainerControl,
}

#[derive(Debug)]
enum SharedPipeGrant {
    Combined,
    Applications,
    RestrictedApplications,
}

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

impl TestProfile {
    #[allow(unsafe_code)]
    fn create(name: Vec<u16>) -> Self {
        let mut sid = ptr::null_mut();
        let status = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        // A collision is an error, never permission to adopt or delete a
        // pre-existing profile that this test does not own.
        assert_eq!(status, 0, "create fresh test profile HRESULT {status:#x}");
        assert!(!sid.is_null(), "profile creation returned no SID");
        Self {
            name,
            sid: PackageSid(sid),
            owned: true,
        }
    }

    #[allow(unsafe_code)]
    fn delete(&mut self) -> Result<(), String> {
        let status = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
        if status != 0 {
            return Err(format!("delete test profile HRESULT {status:#x}"));
        }
        self.owned = false;
        Ok(())
    }
}

impl Drop for TestProfile {
    fn drop(&mut self) {
        if self.owned
            && let Err(error) = self.delete()
        {
            // Keep a primary assertion failure intact while still
            // reporting a cleanup failure on the panic path.
            eprintln!("LPAC qualification cleanup failed: {error}");
        }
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

#[allow(unsafe_code)]
impl Drop for TaskAllocation {
    fn drop(&mut self) {
        unsafe { CoTaskMemFree(self.0) };
    }
}

impl PipeEndpoint {
    fn new(session: u32, sid: &str, suffix: &str, role: &str) -> Self {
        let leaf = format!("cageforge-lpac-{suffix}-{role}");
        Self {
            host: format!(r"\\.\pipe\Sessions\{session}\AppContainerNamedObjects\{sid}\{leaf}"),
            child: format!(r"\\.\pipe\LOCAL\{leaf}"),
        }
    }
}

impl SharedPipeGrant {
    fn descriptor(&self) -> &'static str {
        match self {
            Self::Combined => "D:P(A;;GA;;;WD)(A;;GA;;;AC)(A;;GA;;;S-1-15-2-2)S:(ML;;NW;;;LW)",
            Self::Applications => "D:P(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)",
            Self::RestrictedApplications => "D:P(A;;GA;;;WD)(A;;GA;;;S-1-15-2-2)S:(ML;;NW;;;LW)",
        }
    }
}

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.as_ref().encode_wide().chain([0]).collect()
}

#[allow(unsafe_code)]
fn current_identity() -> (String, u32) {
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
    let sid = sid_string(sid);
    let mut session = 0u32;
    let mut returned = 0;
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle() as _,
                TokenSessionId,
                (&mut session as *mut u32).cast(),
                size_of::<u32>() as u32,
                &mut returned,
            )
        },
        0,
        "query host token session"
    );
    assert_eq!(returned as usize, size_of::<u32>());
    (sid, session)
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
fn profile_folder(package: &PackageSid) -> PathBuf {
    let sid = wide(sid_string(package.0));
    let mut raw = ptr::null_mut();
    let status = unsafe { GetAppContainerFolderPath(sid.as_ptr(), &mut raw) };
    assert_eq!(status, 0, "profile folder HRESULT {status:#x}");
    assert!(!raw.is_null(), "profile folder returned no path");
    let owner = TaskAllocation(raw.cast());
    let mut length = 0;
    while unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    let path = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(raw, length)
    }));
    drop(owner);
    assert!(
        path.is_absolute() && path.is_dir(),
        "profile folder: {path:?}"
    );
    path
}

#[allow(unsafe_code)]
fn run_probe(
    fixture: &Path,
    directory: &Path,
    package: &PackageSid,
    denied: &str,
    allowed: Option<&str>,
    log: &Path,
    kind: ProbeKind,
) {
    let image = std::fs::metadata(fixture).expect("LPAC fixture metadata");
    assert!(
        fixture.is_absolute() && image.is_file() && image.len() > 0,
        "LPAC image must be a nonempty file at an absolute path: {fixture:?}"
    );
    assert!(
        directory.is_absolute() && directory.is_dir(),
        "LPAC working directory must exist at an absolute path: {directory:?}"
    );
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: package.0,
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    // Policy 0 is only an ordinary AppContainer positive test control. Every
    // candidate uses documented ALL_APPLICATION_PACKAGES_OPT_OUT (1).
    let (mut package_policy, probe_kind) = match kind {
        ProbeKind::Lpac => (1u32, "lpac-candidate"),
        ProbeKind::AppContainerControl => (0u32, "ordinary-app-container-control"),
    };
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
    let profile = profile_folder(package);
    let temp = profile.join("Temp");
    std::fs::create_dir_all(&temp).expect("owned profile temp directory");
    // Match the documented profile environment without inheriting the host's
    // unrelated variables. Preserve Windows path encoding in the UTF-16 block.
    let mut environment = std::collections::BTreeMap::<OsString, OsString>::from([
        (
            super::SANDBOX_FIXTURE_MODE.into(),
            "app-container-ipc".into(),
        ),
        (
            super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED.into(),
            denied.into(),
        ),
        (
            "CAGEFORGE_IPC_QUALIFICATION_LOG".into(),
            log.as_os_str().to_owned(),
        ),
        (
            "SystemRoot".into(),
            std::env::var_os("SystemRoot").expect("Windows runtime root"),
        ),
        ("LOCALAPPDATA".into(), profile.as_os_str().to_owned()),
        ("TEMP".into(), temp.as_os_str().to_owned()),
        ("TMP".into(), temp.as_os_str().to_owned()),
        (
            "CAGEFORGE_IPC_EXPECTED_SERVER_PID".into(),
            std::process::id().to_string().into(),
        ),
    ]);
    if let Some(allowed) = allowed {
        environment.insert(
            super::SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED.into(),
            allowed.into(),
        );
    }
    let environment_keys = environment.keys().cloned().collect::<Vec<_>>();
    println!(
        "LPAC launch: image={fixture:?}; bytes={}; directory={directory:?}; profile=created; profile_folder={profile:?}; capabilities=0; environment_keys={environment_keys:?}; all_application_packages_policy={package_policy}; probe_kind={probe_kind}",
        image.len()
    );
    let mut environment = environment
        .into_iter()
        .flat_map(|(mut key, value)| {
            key.push("=");
            key.push(value);
            wide(key)
        })
        .collect::<Vec<_>>();
    environment.push(0);
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.pointer();
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut command = wide(format!("\"{}\"", fixture.display()));
    let application = wide(fixture);
    let current_directory = wide(directory);
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            current_directory.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if created == 0 {
        let error = unsafe { GetLastError() };
        panic!(
            "LPAC process creation: {error}; image={fixture:?}; bytes={}; directory={directory:?}; profile=created; capabilities=0; profile_folder={profile:?}; environment_keys={environment_keys:?}; all_application_packages_policy={package_policy}; probe_kind={probe_kind}",
            image.len()
        );
    }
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
    println!("LPAC result: {result:?}; exit_status={code:#010x}");
    assert_eq!(code, 0, "LPAC result: {result:?}; exit_status={code:#010x}");
    assert_eq!(result.expect("fixture result"), "app-container-ipc-ok");
}

#[test]
fn lpac_can_qualify_exact_named_pipe_access_with_a_profile() {
    qualify_fixture(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-ipc-fixture")),
        SharedPipeGrant::Combined,
    );
}

#[test]
fn lpac_general_fixture_satisfies_the_same_ipc_contract() {
    qualify_fixture(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture")),
        SharedPipeGrant::Combined,
    );
}

#[test]
fn lpac_denies_all_application_packages_pipe_after_control_connects() {
    qualify_fixture(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-ipc-fixture")),
        SharedPipeGrant::Applications,
    );
}

#[test]
fn lpac_denies_all_restricted_application_packages_pipe() {
    qualify_fixture(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-ipc-fixture")),
        SharedPipeGrant::RestrictedApplications,
    );
}

fn qualify_fixture(source: &Path, shared: SharedPipeGrant) {
    super::pipe_security::require_host_integrity().expect("host control integrity");
    let temp = tempfile::tempdir().expect("test workspace");
    let name = wide(format!(
        "cageforge-ipc-{}-{}",
        std::process::id(),
        temp.path().file_name().unwrap().display()
    ));
    let mut profile = TestProfile::create(name);
    let package = &profile.sid;
    let sid = sid_string(package.0);
    let (creator, session) = current_identity();
    allow_test_package(temp.path(), &sid);
    let fixture = temp.path().join("ipc-fixture.exe");
    std::fs::copy(source, &fixture).expect("copy image");
    let suffix = temp.path().file_name().unwrap().display().to_string();
    // LOCAL is expanded for an AppContainer client, but not for the host.
    // Both views must address the same package/session-scoped pipe object.
    // This test mapping does not change Cageforge's public endpoint grammar.
    let ordinary = PipeEndpoint::new(session, &sid, &suffix, "ordinary");
    let ambient = PipeEndpoint::new(session, &sid, &suffix, "ambient");
    let allowed = PipeEndpoint::new(session, &sid, &suffix, "allowed");
    let ordinary_server = super::start_test_named_pipe(&ordinary.host).expect("ordinary pipe");
    // Shared package groups must not silently turn into an endpoint grant.
    let ambient_server =
        super::start_test_named_pipe_with_descriptor(&ambient.host, shared.descriptor())
            .expect("ambient pipe");
    println!(
        "LPAC shared-package case: {shared:?}; DACL={}",
        ambient_server.descriptor
    );
    let approved_server = super::start_test_named_pipe_with_descriptor(
        &allowed.host,
        &format!("D:P(A;;FA;;;{creator})(A;;0x12019f;;;{sid})S:(ML;;NW;;;LW)"),
    )
    .expect("approved pipe");
    for (pipe, server) in [
        (&ordinary, &ordinary_server),
        (&ambient, &ambient_server),
        (&allowed, &approved_server),
    ] {
        println!(
            "LPAC pipe mapping: host={:?}; child={:?}; session={session}; package={sid}",
            pipe.host, pipe.child
        );
        let parent_security = super::pipe_security::observe(Some(&server.descriptor_hex))
            .unwrap_or_else(|error| format!("parent diagnostic failed: {error}"));
        // Only the LPAC image belongs in the Low-labelled package workspace.
        // NEW_PROCESS_MIN would also lower an ordinary child launched from
        // that image, invalidating the outside-sandbox positive control.
        let control = std::process::Command::new(source)
            .env(super::SANDBOX_FIXTURE_MODE, "named-pipe-accessible")
            .env(super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED, &pipe.host)
            .env(
                "CAGEFORGE_IPC_EXPECTED_SERVER_PID",
                std::process::id().to_string(),
            )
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
    if matches!(shared, SharedPipeGrant::Applications) {
        // Establish that this exact shared-group descriptor allows a normal
        // AppContainer before requiring the LPAC opt-out to exclude it.
        run_probe(
            &fixture,
            temp.path(),
            package,
            &ordinary.child,
            Some(&ambient.child),
            &temp.path().join("ordinary-app-container-control.log"),
            ProbeKind::AppContainerControl,
        );
    }
    run_probe(
        &fixture,
        temp.path(),
        package,
        &ordinary.child,
        Some(&allowed.child),
        &temp.path().join("allowed.log"),
        ProbeKind::Lpac,
    );
    run_probe(
        &fixture,
        temp.path(),
        package,
        &ordinary.child,
        None,
        &temp.path().join("empty.log"),
        ProbeKind::Lpac,
    );
    run_probe(
        &fixture,
        temp.path(),
        package,
        &ambient.child,
        None,
        &temp.path().join("ambient.log"),
        ProbeKind::Lpac,
    );
    drop((ordinary_server, ambient_server, approved_server));
    profile.delete().expect("delete owned test profile");
}
