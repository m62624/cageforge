// SPDX-License-Identifier: Apache-2.0

//! Native qualification of a trusted image with a startup impersonation token
//! and a fully restricted primary token. This deliberately bypasses the backend
//! to test the OS primitive and a controlled CreateProcessW descendant. It does
//! not qualify arbitrary executables or backend filesystem/network isolation.
//! Token, desktop and Job owners stay beside the launch sequence so failure
//! cleanup and the startup-to-workload boundary can be reviewed together.

use std::ffi::{OsStr, OsString, c_void};
use std::io::Read;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_ALL, GetLastError, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx,
    GetSecurityDescriptorDacl, GetTokenInformation, IsTokenRestricted, LUA_TOKEN,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SecurityImpersonation, SetFileSecurityW,
    SetKernelObjectSecurity, SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_DEFAULT_DACL,
    TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenGroups, TokenImpersonation,
    TokenImpersonationLevel, TokenUser,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, CreateDesktopW, HDESK};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_INTEGRITY};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DEBUG_ONLY_THIS_PROCESS,
    DETACHED_PROCESS, GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcessToken,
    OpenThreadToken, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, SetThreadToken,
    TerminateProcess, WaitForSingleObject,
};

use super::bootstrap_protocol::{
    AC_ENV, AR_ENV, BootstrapReport, COMBINED_ENV, MAX_REPORT_BYTES, Phase, PipeCheck, REPORT_ENV,
    SID_ENV, Startup, VERSION,
};

struct ChildOwner {
    process: OwnedHandle,
    job: OwnedHandle,
    desktop: DesktopOwner,
    assigned: bool,
}

struct DesktopOwner {
    handle: HDESK,
    name: Vec<u16>,
    closed: bool,
}

struct StartupTokens {
    lockdown: OwnedHandle,
    initial: OwnedHandle,
    unrestricted_control: OwnedHandle,
}

struct LocalAllocation(*mut c_void);

#[allow(unsafe_code)]
impl Drop for ChildOwner {
    fn drop(&mut self) {
        unsafe {
            if self.assigned {
                TerminateJobObject(self.job.as_raw_handle() as _, 125);
            } else {
                TerminateProcess(self.process.as_raw_handle() as _, 125);
            }
            WaitForSingleObject(self.process.as_raw_handle() as _, 5_000);
        }
    }
}

impl DesktopOwner {
    #[allow(unsafe_code)]
    fn create(name: String, descriptor: &LocalAllocation) -> Self {
        let name = wide(name);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateDesktopW(
                name.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                GENERIC_ALL,
                &attributes,
            )
        };
        assert!(!handle.is_null(), "create private desktop: {}", unsafe {
            GetLastError()
        });
        Self {
            handle,
            name,
            closed: false,
        }
    }

    #[allow(unsafe_code)]
    fn close(&mut self) -> Result<(), String> {
        if !self.closed {
            if unsafe { CloseDesktop(self.handle) } == 0 {
                return Err(format!("close bootstrap desktop: {}", unsafe {
                    GetLastError()
                }));
            }
            self.closed = true;
        }
        Ok(())
    }
}

impl Drop for DesktopOwner {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("bootstrap cleanup: {error}");
        }
    }
}

#[allow(unsafe_code)]
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

#[allow(unsafe_code)]
fn descriptor(value: &str) -> LocalAllocation {
    let mut raw = ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(value).as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        },
        0,
        "decode owned descriptor: {}",
        unsafe { GetLastError() }
    );
    LocalAllocation(raw)
}

#[allow(unsafe_code)]
fn user_sid(token: &OwnedHandle) -> String {
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle() as _,
            TokenUser,
            ptr::null_mut(),
            0,
            &mut bytes,
        )
    };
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
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut text = ptr::null_mut();
    assert_ne!(
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) },
        0
    );
    let owner = LocalAllocation(text.cast());
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    let value =
        String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) }).expect("SID text");
    drop(owner);
    value
}

#[allow(unsafe_code)]
fn configure_token(token: &OwnedHandle, creator: &str, sid: &str) {
    // The worker can inspect its token, but receives no handle to the startup
    // token. The temporary diagnostic handles are closed before RevertToSelf.
    let metadata = descriptor(&format!("D:P(A;;GA;;;{creator})(A;;0xa;;;{sid})"));
    assert_ne!(
        unsafe {
            SetKernelObjectSecurity(
                token.as_raw_handle() as _,
                DACL_SECURITY_INFORMATION,
                metadata.0,
            )
        },
        0,
        "token observation DACL: {}",
        unsafe { GetLastError() }
    );
    let defaults = descriptor(&format!("D:P(A;;GA;;;{creator})(A;;GA;;;{sid})"));
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl = ptr::null_mut();
    assert_ne!(
        unsafe { GetSecurityDescriptorDacl(defaults.0, &mut present, &mut dacl, &mut defaulted) },
        0
    );
    assert_ne!(present, 0);
    let value = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    assert_ne!(
        unsafe {
            SetTokenInformation(
                token.as_raw_handle() as _,
                TokenDefaultDacl,
                (&value as *const TOKEN_DEFAULT_DACL).cast(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )
        },
        0,
        "private default DACL: {}",
        unsafe { GetLastError() }
    );
}

#[allow(unsafe_code)]
fn tokens(base: &OwnedHandle, creator: &str, sid_text: &str) -> StartupTokens {
    let mut sid = ptr::null_mut();
    assert_ne!(
        unsafe { ConvertStringSidToSidW(wide(sid_text).as_ptr(), &mut sid) },
        0
    );
    let sid = LocalAllocation(sid);
    let restricting = SID_AND_ATTRIBUTES {
        Sid: sid.0,
        Attributes: 0,
    };
    let flags = DISABLE_MAX_PRIVILEGE | LUA_TOKEN;
    let mut primary = ptr::null_mut();
    // Deliberately no WRITE_RESTRICTED: the unique SID must constrain reads
    // as well as writes. No user, logon, Everyone or shared package SID is
    // included in this restricting list.
    assert_ne!(
        unsafe {
            CreateRestrictedToken(
                base.as_raw_handle() as _,
                flags,
                0,
                ptr::null(),
                0,
                ptr::null(),
                1,
                &restricting,
                &mut primary,
            )
        },
        0,
        "full primary restriction: {}",
        unsafe { GetLastError() }
    );
    let lockdown = unsafe { OwnedHandle::from_raw_handle(primary as _) };
    configure_token(&lockdown, creator, sid_text);

    // Retain the previous configuration for a suspended-thread observation.
    // The child never executes with this control token attached.
    let unrestricted_control = startup_token(base, creator, sid_text, &[]);
    let mut bytes = 0;
    unsafe {
        GetTokenInformation(
            base.as_raw_handle() as _,
            TokenGroups,
            ptr::null_mut(),
            0,
            &mut bytes,
        )
    };
    assert!(bytes as usize >= size_of::<TOKEN_GROUPS>());
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                base.as_raw_handle() as _,
                TokenGroups,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        },
        0
    );
    let groups = unsafe { &*storage.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = groups.GroupCount as usize;
    assert!(
        offset_of!(TOKEN_GROUPS, Groups)
            .checked_add(count.checked_mul(size_of::<SID_AND_ATTRIBUTES>()).unwrap())
            .unwrap()
            <= bytes as usize
    );
    let mut user = ptr::null_mut();
    assert_ne!(
        unsafe { ConvertStringSidToSidW(wide(creator).as_ptr(), &mut user) },
        0
    );
    let user = LocalAllocation(user);
    let mut startup_sids = vec![SID_AND_ATTRIBUTES {
        Sid: user.0,
        Attributes: 0,
    }];
    for group in unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) } {
        if group.Attributes & SE_GROUP_ENABLED as u32 != 0
            && group.Attributes & SE_GROUP_INTEGRITY as u32 == 0
        {
            startup_sids.push(SID_AND_ATTRIBUTES {
                Sid: group.Sid,
                Attributes: 0,
            });
        }
    }
    // Startup remains restricted while retaining ordinary user/group access.
    // Only this temporary token contains broad/logon identities. The primary
    // restricting set above remains exactly the unique launch SID.
    let initial = startup_token(base, creator, sid_text, &startup_sids);
    StartupTokens {
        lockdown,
        initial,
        unrestricted_control,
    }
}

#[allow(unsafe_code)]
fn startup_token(
    base: &OwnedHandle,
    creator: &str,
    sid_text: &str,
    restricting: &[SID_AND_ATTRIBUTES],
) -> OwnedHandle {
    let mut startup_primary = ptr::null_mut();
    assert_ne!(
        unsafe {
            CreateRestrictedToken(
                base.as_raw_handle() as _,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                0,
                ptr::null(),
                0,
                ptr::null(),
                restricting.len().try_into().unwrap(),
                restricting.as_ptr(),
                &mut startup_primary,
            )
        },
        0
    );
    let startup_primary = unsafe { OwnedHandle::from_raw_handle(startup_primary as _) };
    let mut initial = ptr::null_mut();
    assert_ne!(
        unsafe {
            DuplicateTokenEx(
                startup_primary.as_raw_handle() as _,
                TOKEN_ALL_ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut initial,
            )
        },
        0
    );
    let initial = unsafe { OwnedHandle::from_raw_handle(initial as _) };
    configure_token(&initial, creator, sid_text);
    initial
}

#[allow(unsafe_code)]
fn observe_attached_token(
    thread: windows_sys::Win32::Foundation::HANDLE,
    label: &str,
) -> (i32, bool) {
    let mut raw = ptr::null_mut();
    assert_ne!(
        unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut raw) },
        0,
        "open suspended thread token: {}",
        unsafe { GetLastError() }
    );
    let owner = unsafe { OwnedHandle::from_raw_handle(raw as _) };
    let mut level = 0i32;
    let mut bytes = 0;
    assert_ne!(
        unsafe {
            GetTokenInformation(
                owner.as_raw_handle() as _,
                TokenImpersonationLevel,
                (&mut level as *mut i32).cast(),
                size_of::<i32>() as u32,
                &mut bytes,
            )
        },
        0
    );
    let restricted = unsafe { IsTokenRestricted(owner.as_raw_handle() as _) } != 0;
    println!(
        "suspended startup token: kind={label}; impersonation_level={level}; restricted={restricted}"
    );
    (level, restricted)
}

fn read_report(path: &Path) -> Result<BootstrapReport, String> {
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take((MAX_REPORT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("oversized bootstrap report".to_owned());
    }
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

#[allow(unsafe_code)]
fn run_child(
    source: &Path,
    directory: &Path,
    tokens: &StartupTokens,
    owned_descriptor: &LocalAllocation,
    environment: &[(OsString, OsString)],
    diagnostic: bool,
    startup_mode: Startup,
) -> (u32, Result<BootstrapReport, String>) {
    let basename = if diagnostic {
        format!(
            "cageforge-loader-{}.exe",
            directory.file_name().unwrap().to_string_lossy()
        )
    } else {
        "trusted-worker.exe".to_owned()
    };
    let image = directory.join(&basename);
    std::fs::copy(source, &image).expect("copy trusted image");
    let mut trace = diagnostic.then(|| {
        super::bootstrap_loader::LoaderTrace::new(OsStr::new(&basename))
            .expect("owned loader diagnostic")
    });
    let desktop = DesktopOwner::create(
        format!(
            "cageforge-bootstrap-{}-{diagnostic}",
            directory.file_name().unwrap().to_string_lossy()
        ),
        owned_descriptor,
    );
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
    let mut block = Vec::new();
    for (key, value) in environment {
        let mut entry = key.clone();
        entry.push("=");
        if diagnostic && key == REPORT_ENV {
            entry.push(directory.join("trace-report.json"));
        } else {
            entry.push(value);
        }
        block.extend(wide(entry));
    }
    block.push(0);
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    startup.lpDesktop = desktop.name.as_ptr() as _;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut command = wide(format!("\"{}\"", image.display()));
    // This worker uses a report file and no inherited standard handles.
    // Match detached startup rather than creating a hidden console.
    println!("trusted bootstrap launch: console=detached; diagnostic={diagnostic}");
    let created = unsafe {
        CreateProcessAsUserW(
            tokens.lockdown.as_raw_handle() as _,
            wide(&image).as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT
                | if diagnostic {
                    DEBUG_ONLY_THIS_PROCESS
                } else {
                    0
                },
            block.as_ptr().cast(),
            wide(directory).as_ptr(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        let error = unsafe { GetLastError() };
        panic!(
            "bootstrap creation: {error}; image={image:?}; inherited_handles=false; primary=fully-restricted"
        );
    }
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
    if let Some(trace) = &mut trace {
        trace.bind(unsafe { GetProcessId(process.as_raw_handle() as _) });
    }
    let mut child = ChildOwner {
        process,
        job,
        desktop,
        assigned: false,
    };
    assert_ne!(
        unsafe {
            AssignProcessToJobObject(
                child.job.as_raw_handle() as _,
                child.process.as_raw_handle() as _,
            )
        },
        0
    );
    child.assigned = true;
    let thread_handle = thread.as_raw_handle() as _;
    if startup_mode != Startup::PrimaryOnly {
        assert_ne!(
            unsafe {
                SetThreadToken(
                    &thread_handle,
                    tokens.unrestricted_control.as_raw_handle() as _,
                )
            },
            0,
            "attach suspended control token: {}",
            unsafe { GetLastError() }
        );
        observe_attached_token(thread_handle, "previous-unrestricted-control");
        assert_ne!(
            unsafe { SetThreadToken(&thread_handle, tokens.initial.as_raw_handle() as _) },
            0,
            "attach startup thread token: {}",
            unsafe { GetLastError() }
        );
        assert_eq!(
            observe_attached_token(thread_handle, "restricted-startup"),
            (SecurityImpersonation, true)
        );
    }
    println!("trusted bootstrap startup mode: {startup_mode:?}");
    assert_ne!(unsafe { ResumeThread(thread_handle) }, u32::MAX);
    if let Some(trace) = &mut trace {
        let result = trace.drain(child.process.as_raw_handle() as _);
        trace.close().expect("loader diagnostic cleanup");
        result.expect("loader diagnostic events");
    }
    assert_eq!(
        unsafe { WaitForSingleObject(child.process.as_raw_handle() as _, 20_000) },
        WAIT_OBJECT_0,
        "trusted bootstrap timeout"
    );
    let mut code = 0;
    assert_ne!(
        unsafe { GetExitCodeProcess(child.process.as_raw_handle() as _, &mut code) },
        0
    );
    let report = read_report(&directory.join(if diagnostic {
        "trace-report.json"
    } else {
        "report.json"
    }));
    println!(
        "trusted bootstrap result: image={source:?}; diagnostic={diagnostic}; exit_status={code:#010x}; report={}",
        report
            .as_ref()
            .map(|r| serde_json::to_string_pretty(r).unwrap())
            .unwrap_or_else(|e| e.clone())
    );
    child.desktop.close().expect("confirmed desktop cleanup");
    (code, report)
}

fn launch(
    source: &Path,
    directory: &Path,
    tokens: &StartupTokens,
    owned_descriptor: &LocalAllocation,
    environment: &[(OsString, OsString)],
    startup: Startup,
) {
    let (code, report) = run_child(
        source,
        directory,
        tokens,
        owned_descriptor,
        environment,
        false,
        startup,
    );
    if code != 0 {
        // Diagnostics never replace the first, untraced outcome or its report.
        let trace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_child(
                source,
                directory,
                tokens,
                owned_descriptor,
                environment,
                true,
                startup,
            )
        }));
        println!(
            "bootstrap loader rerun completed={}; authoritative_exit={code:#010x}",
            trace.is_ok()
        );
    }
    assert_eq!(code, 0, "trusted worker did not complete");
    let report = report.expect("bounded bootstrap report");
    assert_completed_report(&report, startup);
}

fn assert_completed_report(report: &BootstrapReport, startup: Startup) {
    assert_eq!(report.version, VERSION);
    assert_eq!(report.startup, startup);
    assert_eq!(report.phase, Phase::Complete);
    assert!(report.failure.is_none());
    assert!(report.thread_token_absent && report.restricting_sid_matches);
    let mut checks = Vec::new();
    if startup != Startup::PrimaryOnly {
        assert!(report.bootstrap_pipe_closed);
        checks.push(PipeCheck::BootstrapAccessible);
    } else {
        assert!(!report.bootstrap_pipe_closed);
        assert!(
            report
                .before
                .as_ref()
                .unwrap()
                .contains("token_source=process")
        );
    }
    checks.extend([
        PipeCheck::ApprovedAccessible,
        PipeCheck::OrdinaryDenied,
        PipeCheck::AllApplicationsDenied,
        PipeCheck::RestrictedApplicationsDenied,
        PipeCheck::CombinedDenied,
    ]);
    if startup == Startup::TemporaryTokenThenChild {
        assert_eq!(report.descendant_exit, Some(0));
        let descendant = report
            .descendant
            .as_ref()
            .expect("descendant native report");
        assert_ne!(descendant.process_id, report.process_id);
        assert_completed_report(descendant, Startup::PrimaryOnly);
        checks.push(PipeCheck::DescendantComplete);
    } else {
        assert!(report.descendant.is_none() && report.descendant_exit.is_none());
    }
    assert_eq!(report.checks, checks);
}

#[allow(unsafe_code)]
fn qualify(source: &Path, startup: Startup) {
    super::pipe_security::require_host_integrity().expect("host control integrity");
    let temp = tempfile::tempdir().expect("owned test workspace");
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).expect("unique test identity");
    let parts = random
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect::<Vec<_>>();
    let sid = format!(
        "S-1-5-21-{}-{}-{}-{}",
        parts[0], parts[1], parts[2], parts[3]
    );
    let mut base = ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut base) },
        0
    );
    let base = unsafe { OwnedHandle::from_raw_handle(base as _) };
    let creator = user_sid(&base);
    let owned = descriptor(&format!("D:P(A;OICI;GA;;;{creator})(A;OICI;GA;;;{sid})"));
    assert_ne!(
        unsafe {
            SetFileSecurityW(
                wide(temp.path()).as_ptr(),
                DACL_SECURITY_INFORMATION,
                owned.0,
            )
        },
        0
    );
    let tokens = tokens(&base, &creator, &sid);
    let suffix = temp.path().file_name().unwrap().to_string_lossy();
    let name = |role: &str| format!(r"\\.\pipe\cageforge-bootstrap-{suffix}-{role}");
    let ordinary = name("ordinary");
    let approved = name("approved");
    let ac = name("ac");
    let ar = name("ar");
    let combined = name("combined");
    let servers = [
        (
            &ordinary,
            super::start_test_named_pipe(&ordinary).expect("ordinary pipe"),
        ),
        (
            &approved,
            super::start_test_named_pipe_with_descriptor(
                &approved,
                &format!("D:P(A;;FA;;;{creator})(A;;0x12019f;;;{sid})S:(ML;;NW;;;LW)"),
            )
            .expect("approved pipe"),
        ),
        (
            &ac,
            super::start_test_named_pipe_with_descriptor(
                &ac,
                "D:P(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)",
            )
            .expect("AC pipe"),
        ),
        (
            &ar,
            super::start_test_named_pipe_with_descriptor(
                &ar,
                "D:P(A;;GA;;;WD)(A;;GA;;;S-1-15-2-2)S:(ML;;NW;;;LW)",
            )
            .expect("AR pipe"),
        ),
        (
            &combined,
            super::start_test_named_pipe_with_descriptor(
                &combined,
                "D:P(A;;GA;;;WD)(A;;GA;;;AC)(A;;GA;;;S-1-15-2-2)S:(ML;;NW;;;LW)",
            )
            .expect("combined pipe"),
        ),
    ];
    println!(
        "bootstrap restriction: sid={sid}; WRITE_RESTRICTED=false; AppContainer=false; source={source:?}"
    );
    for (pipe, server) in &servers {
        let control = std::process::Command::new(source)
            .env(super::SANDBOX_FIXTURE_MODE, "named-pipe-accessible")
            .env(super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED, pipe)
            .env(
                "CAGEFORGE_IPC_EXPECTED_SERVER_PID",
                std::process::id().to_string(),
            )
            .env(super::pipe_security::DESCRIPTOR_ENV, &server.descriptor_hex)
            .output()
            .expect("host positive control");
        println!(
            "bootstrap pipe control: name={pipe}; DACL={}; output={control:?}",
            server.descriptor
        );
        assert!(control.status.success(), "host pipe control failed");
    }
    let environment = std::collections::BTreeMap::<OsString, OsString>::from([
        (
            super::SANDBOX_FIXTURE_MODE.into(),
            match startup {
                Startup::TemporaryToken => "trusted-bootstrap".into(),
                Startup::PrimaryOnly => "direct-restricted-worker".into(),
                Startup::TemporaryTokenThenChild => "trusted-bootstrap-descendant".into(),
            },
        ),
        (
            REPORT_ENV.into(),
            temp.path().join("report.json").into_os_string(),
        ),
        (SID_ENV.into(), sid.into()),
        (
            super::SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED.into(),
            approved.as_str().into(),
        ),
        (
            super::SANDBOX_FIXTURE_NAMED_PIPE_DENIED.into(),
            ordinary.as_str().into(),
        ),
        (AC_ENV.into(), ac.as_str().into()),
        (AR_ENV.into(), ar.as_str().into()),
        (COMBINED_ENV.into(), combined.as_str().into()),
        (
            "CAGEFORGE_IPC_EXPECTED_SERVER_PID".into(),
            std::process::id().to_string().into(),
        ),
        (
            "SystemRoot".into(),
            std::env::var_os("SystemRoot").expect("Windows root"),
        ),
    ]);
    // Only explicit test inputs enter the child; no token handle is inherited.
    let entries = environment.into_iter().collect::<Vec<_>>();
    launch(source, temp.path(), &tokens, &owned, &entries, startup);
    drop(servers);
}

#[test]
fn trusted_minimal_worker_seals_before_pipe_workload() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-bootstrap-fixture")),
        Startup::TemporaryToken,
    );
}

#[test]
fn trusted_general_worker_seals_before_pipe_workload() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture")),
        Startup::TemporaryToken,
    );
}

#[test]
fn direct_minimal_worker_enforces_pipe_boundary_without_startup_token() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-bootstrap-fixture")),
        Startup::PrimaryOnly,
    );
}

#[test]
fn direct_general_worker_enforces_pipe_boundary_without_startup_token() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture")),
        Startup::PrimaryOnly,
    );
}

#[test]
fn trusted_minimal_worker_spawns_a_restricted_descendant() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-bootstrap-fixture")),
        Startup::TemporaryTokenThenChild,
    );
}

#[test]
fn trusted_general_worker_spawns_a_restricted_descendant() {
    qualify(
        Path::new(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture")),
        Startup::TemporaryTokenThenChild,
    );
}
