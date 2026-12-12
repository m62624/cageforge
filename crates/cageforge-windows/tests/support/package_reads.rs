// SPDX-License-Identifier: Apache-2.0

use super::{
    END_TO_END_PROBE_TIMEOUT, WindowsBackend, WindowsChild, request_with_filesystem_environment,
    with_test_backend,
};
use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandSpec, EnvironmentSpec, StdioMode, StdioSpec};
use cageforge_policy::{
    AccessMode, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathSelector, WindowsNamedPipeMode,
};
use std::{
    fs,
    mem::size_of_val,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SecurityIdentification,
    TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[test]
fn concurrent_commands_read_only_their_approved_resources() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        check_reader_lifetimes(backend, directory, NetworkPolicy::disabled());
    });
}

#[test]
fn concurrent_unrestricted_network_commands_read_only_their_approved_resources() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        check_reader_lifetimes(backend, directory, NetworkPolicy::unrestricted());
    });
}

#[test]
fn concurrent_proxy_commands_read_only_their_approved_resources() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        check_reader_lifetimes(backend, directory, super::allowed_loopback_policy());
    });
}

#[test]
fn native_applications_initialize_on_launch_unique_desktops() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        let work = directory.join("desktop-work");
        fs::create_dir(&work).unwrap();
        let exe = work.join("desktop-name.exe");
        fs::copy(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"), &exe).unwrap();
        let filesystem = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::minimal(), AccessMode::Read),
            FilesystemRule::new(PathSelector::workspace_root(), AccessMode::Write),
        ]);
        let command = CommandSpec::new(exe)
            .unwrap()
            .with_args(["--desktop-name"])
            .unwrap();
        let network = NetworkPolicy::disabled()
            .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
            .unwrap();
        let (request, effective, context) = request_with_filesystem_environment(
            &work,
            filesystem,
            network,
            command,
            EnvironmentSpec::inherit_core(),
        );
        let request = request.with_stdio(StdioSpec::captured());
        let launch = || {
            let prepared = backend
                .prepare(BackendRequest::new(&request, &effective), &context)
                .unwrap();
            let mut child = backend.spawn(prepared).unwrap();
            let status = child.wait().expect("native desktop probe timed out");
            assert!(
                status.success(),
                "native desktop probe exited with {status}"
            );
            let mut name = String::new();
            child.stdout().unwrap().read_to_string(&mut name).unwrap();
            assert!(
                name.starts_with("Cageforge-"),
                "unexpected desktop {name:?}"
            );
            name
        };
        assert_ne!(launch(), launch(), "two launches reused a private desktop");
    });
}

fn check_reader_lifetimes(backend: &WindowsBackend, directory: &Path, network: NetworkPolicy) {
    let network = network
        .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
        .unwrap();
    let files = ["alpha", "beta"].map(|marker| {
        let dir = directory.join(marker);
        fs::create_dir(&dir).unwrap();
        let file = dir.join("marker.txt");
        fs::write(&file, format!("{marker}\r\n")).unwrap();
        file
    });
    for original_exits_first in [true, false] {
        let work = directory.join(if original_exits_first {
            "owner-first"
        } else {
            "peer-first"
        });
        fs::create_dir(&work).unwrap();
        let beta = waiting_reader(backend, &work, &files[1], &network);
        assert!(work.join(".git/.cageforge-materialized-path").is_file());
        let peer = waiting_reader(backend, &work, &files[1], &network);
        let alpha = waiting_reader(backend, &work, &files[0], &network);
        for (child, own) in [(&alpha, 0), (&beta, 1), (&peer, 1)] {
            for (index, file) in files.iter().enumerate() {
                assert_eq!(
                    permits_read(child.id(), file),
                    index == own,
                    "child {}: {file:?}",
                    child.id()
                );
            }
        }
        let (first, remaining) = if original_exits_first {
            (beta, peer)
        } else {
            (peer, beta)
        };
        finish_reader(first, "beta");
        assert!(permits_read(remaining.id(), &files[1]));
        assert!(!permits_read(remaining.id(), &files[0]));
        finish_reader(remaining, "beta");
        assert!(!permits_read(alpha.id(), &files[1]));
        finish_reader(alpha, "alpha");
    }
}

fn waiting_reader(
    backend: &WindowsBackend,
    work: &Path,
    file: &Path,
    network: &NetworkPolicy,
) -> WindowsChild {
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
    let command = CommandSpec::new(system.join("System32/cmd.exe"))
        .unwrap()
        .with_args([
            "/d",
            "/q",
            "/c",
            "set",
            "/p",
            "release=",
            "&",
            "type",
            file.to_str().unwrap(),
        ])
        .unwrap();
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::minimal(), AccessMode::Read),
        FilesystemRule::new(PathSelector::workspace_root(), AccessMode::Write),
        FilesystemRule::new(
            PathSelector::absolute(file.parent().unwrap()).unwrap(),
            AccessMode::Read,
        ),
    ]);
    let (request, effective, context) = request_with_filesystem_environment(
        work,
        filesystem,
        network.clone(),
        command,
        EnvironmentSpec::inherit_core(),
    );
    let request = request.with_stdio(StdioSpec::captured().with_stdin(StdioMode::Pipe));
    let prepared = backend
        .prepare(BackendRequest::new(&request, &effective), &context)
        .unwrap();
    backend.spawn(prepared).unwrap()
}
fn finish_reader(mut child: WindowsChild, marker: &str) {
    child.stdin().unwrap().write_all(b"release\r\n").unwrap();
    child.close_stdin().unwrap();
    assert!(child.wait().unwrap().success());
    let mut output = String::new();
    child.stdout().unwrap().read_to_string(&mut output).unwrap();
    assert_eq!(output.trim_end(), marker);
}

#[allow(unsafe_code)]
fn permits_read(pid: u32, file: &Path) -> bool {
    let token = identification_token(pid);
    let wide = file
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut sd = null_mut();
    assert_eq!(
        unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        },
        0
    );
    let descriptor = super::LocalSecurityDescriptor(sd);
    descriptor_permits(&descriptor, &token, FILE_GENERIC_READ)
}

#[allow(unsafe_code)]
fn identification_token(pid: u32) -> OwnedHandle {
    fn own(handle: HANDLE) -> OwnedHandle {
        assert!(!handle.is_null(), "open handle: {}", unsafe {
            GetLastError()
        });
        unsafe { OwnedHandle::from_raw_handle(handle) }
    }
    let process = own(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    let mut primary = null_mut();
    assert_ne!(
        unsafe {
            OpenProcessToken(
                process.as_raw_handle(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut primary,
            )
        },
        0
    );
    let primary = own(primary);
    let mut token = null_mut();
    assert_ne!(
        unsafe { DuplicateToken(primary.as_raw_handle(), SecurityIdentification, &mut token) },
        0
    );
    own(token)
}

#[allow(unsafe_code)]
pub(super) fn pipe_permissions(pid: u32, handle: &OwnedHandle) -> (bool, bool) {
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    let mut sd = null_mut();
    assert_eq!(
        unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        },
        0,
        "read test pipe DACL"
    );
    let descriptor = super::LocalSecurityDescriptor(sd);
    let token = identification_token(pid);
    (
        descriptor_permits(&descriptor, &token, FILE_GENERIC_READ),
        descriptor_permits(&descriptor, &token, FILE_GENERIC_WRITE),
    )
}

#[allow(unsafe_code)]
fn descriptor_permits(
    descriptor: &super::LocalSecurityDescriptor,
    token: &OwnedHandle,
    access: u32,
) -> bool {
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut privileges = [0usize; 256];
    let mut size = size_of_val(&privileges) as u32;
    let mut granted = 0;
    let mut allowed = 0;
    assert_ne!(
        unsafe {
            AccessCheck(
                descriptor.0,
                token.as_raw_handle(),
                access,
                &mapping,
                privileges.as_mut_ptr().cast(),
                &mut size,
                &mut granted,
                &mut allowed,
            )
        },
        0
    );
    allowed != 0
}
