// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "windows")]

#[path = "support/checkpoint.rs"]
mod checkpoint;
#[path = "support/maintenance.rs"]
mod maintenance;
#[path = "support/package_reads.rs"]
mod package_reads;
#[path = "support/psec.rs"]
mod psec;
#[path = "support/volume_dacl.rs"]
mod volume_dacl;

use std::ffi::c_void;
use std::fs;
use std::io::{self, Read, Write};
use std::mem::offset_of;
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
use cageforge_config::Config;
use cageforge_permissions::PlatformId;
use cageforge_policy::{
    Access, DomainAccess, DomainMode, FilesystemPolicy, FilesystemRule, NetworkPolicy,
    PathResolutionContext, PathSelector, SandboxPolicy, UnixSocketMode,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use cageforge_windows::{
    WindowsBackend, WindowsBackendConfig, WindowsBackendConfigError, WindowsBackendError,
    WindowsChild, WindowsRunnerFailureCode, WindowsRunnerFailureStage, WindowsSetup,
    WindowsSetupConfig, WindowsSetupDetails, WindowsSetupError, WindowsSetupStaleReason,
    WindowsSetupStatus, WindowsSetupVerificationError,
};
use pretty_assertions::assert_eq;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_LISTENING, GetLastError, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenRestrictedSids,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CloseThreadWaitChainSession, GetThreadWaitChain, OpenThreadWaitChainSession,
    WAITCHAIN_NODE_INFO, WCT_MAX_NODE_COUNT, WCT_OUT_OF_PROC_COM_FLAG, WCT_OUT_OF_PROC_CS_FLAG,
    WCT_OUT_OF_PROC_FLAG, WctThreadType,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_NOWAIT, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};

const SANDBOX_FIXTURE_MODE: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE";
const SANDBOX_FIXTURE_READY: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_READY";
const SANDBOX_FIXTURE_MARKER: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MARKER";
const SANDBOX_FIXTURE_DENIED_READ: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ";
const SANDBOX_FIXTURE_DENIED_READ_ADS: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ_ADS";
const SANDBOX_FIXTURE_DENIED_READ_DEVICE: &str =
    "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ_DEVICE";
const SANDBOX_FIXTURE_DENIED_WRITE: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_WRITE";
const SANDBOX_FIXTURE_PROGRESS: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_PROGRESS";
const SANDBOX_FIXTURE_NETWORK_TARGET: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NETWORK_TARGET";
const SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED: &str =
    "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED";
const SANDBOX_FIXTURE_NAMED_PIPE_DENIED: &str =
    "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_DENIED";
const SANDBOX_FIXTURE_UNRELATED_NAMED_OBJECT: &str =
    "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_UNRELATED_NAMED_OBJECT";
const PARENT_DEATH_MODE: &str = "CAGEFORGE_WINDOWS_PARENT_DEATH_MODE";
const PARENT_DEATH_STATE: &str = "CAGEFORGE_WINDOWS_PARENT_DEATH_STATE";
const PARENT_DEATH_CHILD: &str = "CAGEFORGE_WINDOWS_PARENT_DEATH_CHILD";
const POWERSHELL_COMMAND: &str = "powershell";
const END_TO_END_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
// Native Windows network clients can spend longer than the ordinary process
// smoke budget starting under WFP, even though each fixture operation has its
// own short I/O timeout. Keep this test bounded without changing the backend's
// production default timeout.
const NATIVE_NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const FIXTURE_START_DEADLINE: Duration = Duration::from_secs(5);
const NAMED_PIPE_FIXTURE_INSTANCE_RESERVE: usize = 16;
const NAMED_PIPE_FIXTURE_DEFAULT_TIMEOUT_MS: u32 = 60_000;
// Keep the host-side target alive longer than the backend's 15-second probe
// timeout; the backend must own timeout classification for a stalled launch.
const FIXTURE_IO_TIMEOUT: Duration = Duration::from_secs(30);

static SETUP_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct SetupCleanup<'a> {
    setup: &'a WindowsSetup,
    armed: bool,
}

struct WaitChainSession(*mut c_void);

struct LocalSecurityDescriptor(*mut c_void);

struct TestNamedPipeServer {
    stop_sender: mpsc::Sender<()>,
    connected: Option<thread::JoinHandle<Result<bool, String>>>,
}

impl Drop for SetupCleanup<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = self.setup.uninstall()
        {
            eprintln!("Windows fixture cleanup failed: {error:?}");
        }
    }
}

#[allow(unsafe_code)]
impl Drop for WaitChainSession {
    fn drop(&mut self) {
        unsafe { CloseThreadWaitChainSession(self.0) };
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

impl TestNamedPipeServer {
    fn finish(mut self) -> Result<bool, String> {
        let _ = self.stop_sender.send(());
        self.connected
            .take()
            .ok_or_else(|| "named-pipe server thread was already joined".to_string())?
            .join()
            .map_err(|_| "named-pipe server thread panicked".to_string())?
    }
}

impl Drop for TestNamedPipeServer {
    fn drop(&mut self) {
        let _ = self.stop_sender.send(());
        if let Some(thread) = self.connected.take() {
            let _ = thread.join();
        }
    }
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn backend_can_be_shared_through_arc_between_threads() {
    assert_send_sync::<Arc<WindowsBackend>>();
}

fn restricted_request_with_environment(
    workspace: &Path,
    command: CommandSpec,
    environment: EnvironmentSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    request_with_environment(workspace, NetworkPolicy::disabled(), command, environment)
}

fn request_with_environment(
    workspace: &Path,
    network: NetworkPolicy,
    command: CommandSpec,
    environment: EnvironmentSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    let minimal = workspace.join(".cageforge-test-runtime");
    fs::create_dir_all(&minimal).expect("minimal runtime fixture directory");
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
    ])
    .with_additional_protected_relative_path(".cageforge-test-protected")
    .expect("protected test path");
    request_with_filesystem_environment(
        workspace,
        filesystem,
        network
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .expect("Windows pipe policy for native fixture"),
        command,
        environment,
    )
}

fn request_with_full_filesystem_environment(
    workspace: &Path,
    network: NetworkPolicy,
    command: CommandSpec,
    environment: EnvironmentSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    request_with_filesystem_environment(
        workspace,
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        ]),
        network,
        command,
        environment,
    )
}

fn request_with_filesystem_environment(
    workspace: &Path,
    filesystem: FilesystemPolicy,
    network: NetworkPolicy,
    command: CommandSpec,
    environment: EnvironmentSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    let minimal = workspace.join(".cageforge-test-runtime");
    fs::create_dir_all(&minimal).expect("minimal runtime fixture directory");
    request_with_runtime(
        workspace,
        filesystem,
        network,
        command,
        environment,
        minimal,
    )
}

fn request_with_runtime(
    workspace: &Path,
    filesystem: FilesystemPolicy,
    network: NetworkPolicy,
    command: CommandSpec,
    environment: EnvironmentSpec,
    minimal: PathBuf,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    let policy = SandboxPolicy::new(filesystem, network);
    let ceiling = PolicyCeiling::new(
        SandboxPolicy::full_access()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .expect("owner allows Windows pipe policy"),
        environment.clone(),
    );
    let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling))
        .expect("policies compose");
    let context = PathResolutionContext::new()
        .with_workspace_root(workspace.to_path_buf())
        .expect("workspace root")
        .with_minimal_path(minimal)
        .expect("minimal runtime fixture directory")
        .with_current_directory(workspace.to_path_buf())
        .expect("current directory");
    let command = CommandRequest::new(command)
        .with_working_directory(workspace.to_path_buf())
        .expect("working directory")
        .with_environment(environment);
    (command, effective, context)
}

fn fixture_command(path: &Path) -> CommandSpec {
    CommandSpec::new(path)
        .expect("sandbox fixture command")
        .with_args(["--exact", "sandbox_process_fixture", "--nocapture"])
        .expect("sandbox fixture arguments")
}

fn with_test_backend(timeout: Duration, check: impl FnOnce(&WindowsBackend, &Path)) {
    with_test_setup(timeout, |backend, path, _| check(&backend, path));
}

fn with_test_setup(timeout: Duration, check: impl FnOnce(WindowsBackend, &Path, &WindowsSetup)) {
    let _guard = setup_test_lock();
    let temp = tempfile::tempdir().unwrap();
    let config = test_setup_config()
        .with_state_directory(temp.path().join("state"))
        .unwrap()
        .with_setup_helper_path(PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup")))
        .unwrap()
        .with_command_runner_path(PathBuf::from(env!(
            "CARGO_BIN_EXE_cageforge-windows-command-runner"
        )))
        .unwrap();
    let setup = WindowsSetup::new(config);
    let mut cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };
    setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .unwrap();
    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(timeout)
            .unwrap(),
    )
    .unwrap();
    check(backend, temp.path(), &setup);
    setup
        .uninstall()
        .expect("clean up verified Windows fixture");
    cleanup.armed = false;
}

fn test_setup_config() -> WindowsSetupConfig {
    // Cargo builds the fixtures separately. Capture both trusted outputs before setup.
    let pin = |path: &str| Sha256::digest(fs::read(path).expect("Cargo helper fixture")).into();
    WindowsSetupConfig::new().with_helper_digests(
        pin(env!("CARGO_BIN_EXE_cageforge-windows-setup")),
        pin(env!("CARGO_BIN_EXE_cageforge-windows-command-runner")),
    )
}

fn setup_test_lock() -> std::sync::MutexGuard<'static, ()> {
    SETUP_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[allow(unsafe_code)]
fn start_test_named_pipe(
    name: &str,
    sddl: String,
    pid: u32,
    read_expected: bool,
) -> Result<TestNamedPipeServer, String> {
    let wide_name = name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let name = name.to_owned();
    let thread_name = name.clone();
    let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
    let (stop_sender, stop_receiver) = mpsc::channel();
    let connected = thread::spawn(move || {
        let wide_descriptor: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_descriptor.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "create test pipe descriptor: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let create_instance = |first_instance: bool| -> Result<OwnedHandle, String> {
            let flags = PIPE_ACCESS_DUPLEX
                | if first_instance {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            let raw_handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    flags,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    4096,
                    4096,
                    NAMED_PIPE_FIXTURE_DEFAULT_TIMEOUT_MS,
                    &attributes,
                )
            };
            if raw_handle.is_null() || raw_handle == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "create named-pipe test server {thread_name:?}: Windows error {}",
                    unsafe { GetLastError() }
                ));
            }
            Ok(unsafe { OwnedHandle::from_raw_handle(raw_handle as RawHandle) })
        };
        let mut connection_count = 0;
        let mut ready_sender = Some(ready_sender);
        let mut handles = Vec::with_capacity(NAMED_PIPE_FIXTURE_INSTANCE_RESERVE);
        let mut connected_handles = Vec::new();
        for index in 0..NAMED_PIPE_FIXTURE_INSTANCE_RESERVE {
            match create_instance(index == 0) {
                Ok(instance) => handles.push(instance),
                Err(error) => {
                    let error = format!(
                        "create named-pipe test server instance {index} {thread_name:?}: {error}"
                    );
                    if let Some(sender) = ready_sender.take() {
                        let _ = sender.send(Err(error.clone()));
                    }
                    return Err(error);
                }
            }
        }
        let access = package_reads::pipe_permissions(pid, &handles[0]);
        eprintln!("test pipe {thread_name}: native DACL (read, write) = {access:?}");
        if access != (read_expected, false) {
            let message =
                format!("test pipe DACL expected ({read_expected}, false), got {access:?}");
            if let Some(sender) = ready_sender.take() {
                let _ = sender.send(Err(message.clone()));
            }
            return Err(message);
        }
        if let Some(sender) = ready_sender.take() {
            let _ = sender.send(Ok(()));
        }
        loop {
            if stop_receiver.try_recv().is_ok() {
                return Ok(connection_count > 0);
            }
            let mut index = 0;
            while index < handles.len() {
                let current_handle = handles[index].as_raw_handle();
                let result = unsafe { ConnectNamedPipe(current_handle as _, std::ptr::null_mut()) };
                let connected = if result != 0 {
                    true
                } else {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_PIPE_CONNECTED {
                        true
                    } else if code == ERROR_NO_DATA {
                        // The child may close immediately after the approved
                        // open. Windows then reports the completed connection
                        // to the next synchronous ConnectNamedPipe poll as
                        // ERROR_NO_DATA.
                        true
                    } else if code == ERROR_PIPE_LISTENING {
                        false
                    } else {
                        return Err(format!("ConnectNamedPipe failed: Windows error {code}"));
                    }
                };
                if connected {
                    connection_count += 1;
                    connected_handles.push(handles.swap_remove(index));
                } else {
                    index += 1;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    match ready_receiver.recv_timeout(FIXTURE_START_DEADLINE) {
        Ok(Ok(())) => Ok(TestNamedPipeServer {
            stop_sender,
            connected: Some(connected),
        }),
        Ok(Err(error)) => {
            let _ = stop_sender.send(());
            let _ = connected.join();
            Err(error)
        }
        Err(error) => {
            let _ = stop_sender.send(());
            let _ = connected.join();
            Err(format!(
                "named-pipe test server {name:?} did not become ready: {error}"
            ))
        }
    }
}

#[allow(unsafe_code)]
fn child_package_sid(pid: u32) -> String {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{TOKEN_APPCONTAINER_INFORMATION, TokenAppContainerSid};
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    assert!(
        !process.is_null(),
        "open native pipe fixture process: {}",
        unsafe { GetLastError() }
    );
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buffer = [0usize; 128];
    let mut used = 0;
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenAppContainerSid,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut used,
            )
        },
        0
    );
    assert!(used as usize >= size_of::<TOKEN_APPCONTAINER_INFORMATION>());
    let info = unsafe { &*buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>() };
    assert!(
        !info.TokenAppContainer.is_null(),
        "fixture must have a package SID"
    );
    let mut wide = std::ptr::null_mut();
    assert_ne!(
        unsafe { ConvertSidToStringSidW(info.TokenAppContainer, &mut wide) },
        0
    );
    let length =
        unsafe { windows_sys::Win32::System::Memory::LocalSize(wide.cast()) } / size_of::<u16>();
    let buffer = unsafe { std::slice::from_raw_parts(wide, length) };
    let text = buffer
        .split(|unit| *unit == 0)
        .next()
        .map(String::from_utf16);
    unsafe { LocalFree(wide.cast()) };
    text.unwrap().unwrap()
}

#[test]
fn strict_named_pipes_refuse_launch_and_os_policy_uses_windows_permissions() {
    let _setup_test_guard = setup_test_lock();
    let temporary = tempfile::tempdir().expect("temporary directory");
    let state_base_directory = temporary.path().join("state");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let config = test_setup_config()
        .with_state_directory(&state_base_directory)
        .expect("absolute state directory")
        .with_setup_helper_path(helper)
        .expect("absolute setup helper")
        .with_command_runner_path(runner)
        .expect("absolute command runner");
    let setup = WindowsSetup::new(config);
    let mut cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };
    let installed = setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("install native Windows setup");
    let backend_config = WindowsBackendConfig::new()
        .with_backend(cageforge_policy::WindowsBackendMode::Acl)
        .with_setup(setup.config().clone())
        .with_default_timeout(END_TO_END_PROBE_TIMEOUT)
        .expect("bounded named-pipe probe timeout");
    let backend = WindowsBackend::new(backend_config).expect("construct verified backend");

    let suffix = format!("{}-{}", std::process::id(), temporary.path().display());
    let suffix = Sha256::digest(suffix.as_bytes());
    let suffix = suffix
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let suffix = &suffix[..16];
    let allowed_name = format!(r"\\.\pipe\cageforge-{suffix}-allowed");
    let denied_name = format!(r"\\.\pipe\cageforge-{suffix}-denied");
    let loopback_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback target");
    let loopback_address = loopback_target
        .local_addr()
        .expect("loopback target address");
    let workspace = temporary.path().join("workspace");
    fs::create_dir_all(&workspace).expect("workspace");
    let fixture = workspace.join("cageforge-windows-named-pipe-fixture.exe");
    fs::copy(
        env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
        &fixture,
    )
    .expect("copy named-pipe fixture into the writable workspace");
    let environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "named-pipe-descendant")
        .expect("named-pipe descendant fixture mode")
        .with_var(SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED, &allowed_name)
        .expect("approved pipe environment")
        .with_var(SANDBOX_FIXTURE_NAMED_PIPE_DENIED, &denied_name)
        .expect("denied pipe environment")
        .with_var(SANDBOX_FIXTURE_NETWORK_TARGET, loopback_address.to_string())
        .expect("loopback target environment");
    let assert_strict = |outcome| {
        assert!(matches!(
            outcome,
            Err(WindowsBackendError::UnsupportedCapability {
                capability: cageforge_backend_api::BackendCapability::NetworkWindowsNamedPipeRules
            })
        ))
    };
    for network in [
        NetworkPolicy::disabled(),
        NetworkPolicy::disabled()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::Strict)
            .expect("explicit strict mode"),
    ] {
        let (command, effective, context) = request_with_full_filesystem_environment(
            &workspace,
            network,
            access_fixture_command(&fixture),
            environment.clone(),
        );
        assert_strict(
            backend
                .prepare(BackendRequest::new(&command, &effective), &context)
                .map(|_| ()),
        );
    }
    let (command, effective, context) = request_with_full_filesystem_environment(
        &workspace,
        Config::from_toml(include_str!(
            "../../cageforge-config/examples/local-ipc-platforms.toml"
        ))
        .expect("local IPC example")
        .resolve_default_for_platform(PlatformId::Windows)
        .expect("Windows IPC profile")
        .policy()
        .network()
        .clone(),
        access_fixture_command(&fixture),
        environment,
    );
    let command = command.with_stdio(
        cageforge_command::StdioSpec::captured().with_stdin(cageforge_command::StdioMode::Pipe),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare explicitly approved Windows policy");
    let mut child = backend.spawn(prepared).expect("spawn named-pipe probe");
    let package = child_package_sid(child.id());
    let owner = installed.owner_sid();
    let account = installed.accounts().expect("ACL identities").offline_sid();
    // Only the test server owns these objects. Both DACLs admit the server owner;
    // the readable pipe additionally admits this sandbox account and package.
    let server_acl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{owner})");
    let read_acl = format!("{server_acl}(A;;FR;;;{account})(A;;FR;;;{package})");
    let allowed_server = start_test_named_pipe(&allowed_name, read_acl, child.id(), true)
        .expect("start read-granted pipe");
    let denied_server = start_test_named_pipe(&denied_name, server_acl, child.id(), false)
        .expect("start owner-only pipe");
    child
        .stdin()
        .expect("pipe fixture stdin")
        .write_all(b"R")
        .expect("release pipe fixture");
    child.close_stdin().expect("close fixture input");
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => {
            let mut stdout = String::new();
            if let Some(mut stream) = child.take_stdout() {
                let _ = stream.read_to_string(&mut stdout);
            }
            let mut stderr = String::new();
            if let Some(mut stream) = child.take_stderr() {
                let _ = stream.read_to_string(&mut stderr);
            }
            panic!("wait named-pipe probe: {error}; stdout={stdout:?}; stderr={stderr:?}");
        }
    };
    let mut stdout = String::new();
    child
        .stdout()
        .expect("named-pipe probe stdout")
        .read_to_string(&mut stdout)
        .expect("read named-pipe probe stdout");
    let mut stderr = String::new();
    child
        .stderr()
        .expect("named-pipe probe stderr")
        .read_to_string(&mut stderr)
        .expect("read named-pipe probe stderr");
    assert!(
        status.success(),
        "named-pipe probe failed: {status}; stdout={stdout:?}; stderr={stderr:?}"
    );
    assert!(
        stdout.contains("named-pipe-descendant-ok"),
        "named-pipe descendant probe did not report its result: {stdout}"
    );
    drop(child);
    assert!(allowed_server.finish().expect("approved named-pipe server"));
    assert!(!denied_server.finish().expect("denied named-pipe server"));
    assert_no_connection(&loopback_target, "named-pipe descendant loopback bypass");

    drop(backend);
    setup.uninstall().expect("cleanup Windows setup");
    cleanup.armed = false;
}

fn access_fixture_command(path: &Path) -> CommandSpec {
    CommandSpec::new(path).expect("denied-read fixture command")
}

fn check_denied_proxy_route(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    mode: &str,
) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind denied proxy target");
    let address = target.local_addr().expect("denied proxy target address");
    let policy = restricted_proxy_policy();
    let mut child = spawn_network_probe(backend, workspace, fixture, policy, mode, address);
    let result = probe_result(&mut child, mode);
    assert_no_connection(&target, mode);
    result.unwrap_or_else(|error| panic!("{error}"));
}

fn restricted_proxy_policy() -> NetworkPolicy {
    NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_unix_socket_mode(UnixSocketMode::Enabled)
}

fn allowed_loopback_policy() -> NetworkPolicy {
    restricted_proxy_policy()
        .with_domain("127.0.0.1", DomainAccess::Allow)
        .expect("allow the loopback fixture")
}

fn check_fresh_http_route(policy: NetworkPolicy, mode: &str, interface: Ipv4Addr) {
    with_network_fixture(|backend, workspace, fixture| {
        check_allowed_http_route(backend, workspace, fixture, policy, mode, interface);
    });
}

#[test]
fn disabled_network_blocks_icmp_loopback_echo() {
    with_network_fixture(|backend, workspace, fixture| {
        verify_test_host_icmp_echo(fixture);
        run_network_probe(
            backend,
            workspace,
            fixture,
            NetworkPolicy::disabled(),
            "direct-icmp-denied",
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        );
    });
}

fn with_network_fixture(check: impl FnOnce(&WindowsBackend, &Path, &Path)) {
    with_test_backend(NATIVE_NETWORK_PROBE_TIMEOUT, |backend, directory| {
        let workspace = directory.join("workspace");
        fs::create_dir(&workspace).expect("create network fixture workspace");
        let fixture = workspace.join("network-fixture.exe");
        fs::copy(
            env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
            &fixture,
        )
        .expect("copy network fixture into the workspace");
        check(backend, &workspace, &fixture);
    });
}

fn check_allowed_http_route(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    policy: NetworkPolicy,
    mode: &str,
    interface: Ipv4Addr,
) {
    let listener = TcpListener::bind((interface, 0)).expect("HTTP listener");
    let target = listener.local_addr().expect("HTTP server address");
    // Exercise the same listener from the VM before starting the isolated client.
    let control = TcpStream::connect_timeout(&target, FIXTURE_IO_TIMEOUT)
        .expect("VM can reach the HTTP fixture");
    let (_, peer) = listener.accept().expect("accept VM control");
    assert_eq!(peer, control.local_addr().expect("VM control address"));
    drop(control);
    let mut child = spawn_network_probe(backend, workspace, fixture, policy, mode, target);
    let (finished, done) = mpsc::channel();
    let (client_result, server_result) = thread::scope(|scope| {
        let server = scope.spawn(|| serve_one_http_request(&listener, done));
        let result = probe_result(&mut child, mode);
        drop(finished);
        (result, server.join().expect("HTTP fixture thread panicked"))
    });
    assert!(
        client_result.is_ok() && server_result.is_ok(),
        "{mode} to {target} failed: client={client_result:?}, server={server_result:?}"
    );
}

fn verify_test_host_icmp_echo(fixture: &Path) {
    let output = Command::new(fixture)
        .env(SANDBOX_FIXTURE_MODE, "direct-icmp-control")
        .output()
        .expect("run ICMP control outside the Cageforge sandbox");
    assert!(
        output.status.success(),
        "host ICMP echo control failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn network_environment(mode: &str, target: SocketAddr) -> EnvironmentSpec {
    EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, mode)
        .expect("network fixture mode")
        .with_var(SANDBOX_FIXTURE_NETWORK_TARGET, target.to_string())
        .expect("network fixture target")
}

fn run_network_probe(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    network: NetworkPolicy,
    mode: &str,
    target: SocketAddr,
) {
    let mut child = spawn_network_probe(backend, workspace, fixture, network, mode, target);
    wait_for_network_probe(&mut child, mode);
}

fn spawn_network_probe(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    network: NetworkPolicy,
    mode: &str,
    target: SocketAddr,
) -> WindowsChild {
    let (command, effective, context) = request_with_environment(
        workspace,
        network,
        access_fixture_command(fixture),
        network_environment(mode, target),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare network probe");
    backend.spawn(prepared).expect("spawn network probe")
}

fn wait_for_network_probe(child: &mut WindowsChild, mode: &str) {
    if let Err(error) = probe_result(child, mode) {
        panic!("{error}");
    }
}

fn probe_result(child: &mut WindowsChild, mode: &str) -> Result<(), String> {
    let status = child
        .wait()
        .map_err(|error| format!("network probe {mode:?} did not complete: {error}"))?;
    let mut stdout = String::new();
    child
        .stdout()
        .ok_or_else(|| format!("network probe {mode:?} did not capture stdout"))?
        .read_to_string(&mut stdout)
        .map_err(|error| format!("read network probe {mode:?} stdout: {error}"))?;
    let mut stderr = String::new();
    child
        .stderr()
        .ok_or_else(|| format!("network probe {mode:?} did not capture stderr"))?
        .read_to_string(&mut stderr)
        .map_err(|error| format!("read network probe {mode:?} stderr: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "network probe {mode:?} failed with {status}; stdout: {stdout}; stderr: {stderr}"
        ))
    }
}

fn run_access_probe(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    mode: &str,
    environment: EnvironmentSpec,
) {
    let mut child = start_access_probe(backend, workspace, fixture, mode, environment);
    if let Err(error) = probe_result(&mut child, mode) {
        panic!("{error}");
    }
}

fn start_access_probe(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    mode: &str,
    environment: EnvironmentSpec,
) -> WindowsChild {
    let (command, effective, context) = restricted_request_with_environment(
        workspace,
        access_fixture_command(fixture),
        environment,
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .unwrap_or_else(|error| panic!("prepare {mode} probe: {error}"));
    backend
        .spawn(prepared)
        .unwrap_or_else(|error| panic!("spawn {mode} probe: {error}"))
}

#[allow(unsafe_code)]
fn check_unrelated_handle_exclusion(
    backend: &WindowsBackend,
    workspace: &Path,
    fixture: &Path,
    sentinel: &Path,
) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{
        ERROR_SHARING_VIOLATION, HANDLE_FLAG_INHERIT, SetHandleInformation,
    };

    // Windows keeps exclusive sharing in effect until the final copy of this
    // file handle closes, including any copy inherited into another process.
    let exclusive = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(sentinel)
        .expect("create exclusive parent file");
    assert_ne!(
        unsafe {
            SetHandleInformation(
                exclusive.as_raw_handle() as _,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        },
        0
    );
    assert_eq!(
        fs::File::open(sentinel).unwrap_err().raw_os_error(),
        Some(ERROR_SHARING_VIOLATION as i32)
    );
    let environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "unrelated-handle")
        .expect("handle fixture mode");
    let (command, effective, context) = restricted_request_with_environment(
        workspace,
        access_fixture_command(fixture),
        environment,
    );
    let command = command.with_stdio(
        cageforge_command::StdioSpec::captured().with_stdin(cageforge_command::StdioMode::Pipe),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare handle probe");
    let mut child = backend.spawn(prepared).expect("spawn handle probe");
    drop(exclusive);
    let _reopened = fs::File::open(sentinel)
        .expect("the live sandbox or runner retained an unrelated parent handle");
    assert!(child.try_wait().expect("poll handle probe").is_none());
    child
        .stdin()
        .expect("fixture input")
        .write_all(&[1])
        .expect("release handle probe");
    wait_for_network_probe(&mut child, "unrelated-handle");
}

#[allow(unsafe_code)]
fn assert_unrelated_event_is_unsignaled(event: &OwnedHandle, phase: &str) {
    assert_eq!(
        unsafe { WaitForSingleObject(event.as_raw_handle() as _, 0) },
        WAIT_TIMEOUT,
        "an unrelated inheritable parent Event was signaled {phase}"
    );
}

#[allow(unsafe_code)]
fn unrelated_named_event(unique_name: &str) -> (String, OwnedHandle) {
    let name = format!("Local\\Cageforge-unrelated-{unique_name}");
    let wide_name = name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let descriptor_text = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut descriptor = std::ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor_text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        },
        0,
        "create unrelated named Event security descriptor: Windows error {}",
        unsafe { GetLastError() }
    );
    let descriptor = LocalSecurityDescriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let event = unsafe { CreateEventW(&attributes, 1, 0, wide_name.as_ptr()) };
    assert!(
        !event.is_null(),
        "create unrelated named parent Event: Windows error {}",
        unsafe { GetLastError() }
    );
    (name, unsafe {
        OwnedHandle::from_raw_handle(event as RawHandle)
    })
}

fn start_udp_server() -> (SocketAddr, thread::JoinHandle<io::Result<bool>>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("UDP listener");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("UDP listener timeout");
    let address = socket.local_addr().expect("UDP server address");
    let server = thread::spawn(move || {
        let mut packet = [0u8; 256];
        match socket.recv_from(&mut packet) {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    });
    (address, server)
}

fn start_tcp_probe_server_at(
    address: SocketAddr,
) -> (SocketAddr, thread::JoinHandle<io::Result<bool>>) {
    let listener = TcpListener::bind(address).expect("TCP probe listener");
    let address = listener.local_addr().expect("TCP probe server address");
    let server = thread::spawn(move || {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + FIXTURE_START_DEADLINE;
        loop {
            match listener.accept() {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Ok(false);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    });
    (address, server)
}

fn serve_one_http_request(listener: &TcpListener, done: mpsc::Receiver<()>) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                return serve_http_connection(&mut stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if done.recv_timeout(Duration::from_millis(10))
                    != Err(mpsc::RecvTimeoutError::Timeout)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client finished without reaching the live HTTP listener",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn non_loopback_interface() -> Ipv4Addr {
    let route_probe =
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind non-loopback route probe");
    route_probe
        .connect(SocketAddr::from(([192, 0, 2, 1], 9)))
        .expect("select non-loopback route");
    let local_address = route_probe
        .local_addr()
        .expect("read non-loopback route address");
    match local_address.ip() {
        std::net::IpAddr::V4(address) if !address.is_loopback() && !address.is_unspecified() => {
            address
        }
        address => panic!("route probe selected unusable non-loopback address {address}"),
    }
}

fn start_counting_http_server(
    address: SocketAddr,
    complete: mpsc::Receiver<()>,
) -> (SocketAddr, thread::JoinHandle<io::Result<usize>>) {
    let listener = TcpListener::bind(address).expect("counting HTTP listener");
    let address = listener.local_addr().expect("counting HTTP server address");
    let server = thread::spawn(move || {
        listener.set_nonblocking(true)?;
        let mut connections = 0;
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false)?;
                    serve_http_connection(&mut stream)?;
                    connections += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    match complete.try_recv() {
                        Err(mpsc::TryRecvError::Disconnected) if connections > 0 => loop {
                            match listener.accept() {
                                Ok((mut stream, _)) => {
                                    stream.set_nonblocking(false)?;
                                    serve_http_connection(&mut stream)?;
                                    connections += 1;
                                }
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                    return Ok(connections);
                                }
                                Err(error) => return Err(error),
                            }
                        },
                        Err(mpsc::TryRecvError::Disconnected) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "parallel allowed sandbox did not reach the HTTP fixture",
                            ));
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                        Ok(()) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "parallel HTTP fixture received an unexpected completion signal",
                            ));
                        }
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    });
    (address, server)
}

fn serve_http_connection(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(FIXTURE_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(FIXTURE_IO_TIMEOUT))?;
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sandboxed client closed before a complete HTTP request",
            ));
        }
        request.extend_from_slice(&chunk[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if request.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sandboxed HTTP request exceeded the fixture header limit",
            ));
        }
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
    stream.shutdown(Shutdown::Write)
}

fn assert_no_connection(listener: &TcpListener, boundary: &str) {
    listener
        .set_nonblocking(true)
        .expect("set denied target nonblocking");
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("{boundary} reached the denied host target"),
        Err(error) => panic!("inspect denied host target: {error}"),
    }
}

fn current_token_diagnostic() -> String {
    match Command::new("whoami").arg("/all").output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Ok(output) => format!(
            "whoami /all exited with {}; stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim(),
        ),
        Err(error) => format!("could not run whoami /all: {error}"),
    }
}

#[allow(unsafe_code)]
fn current_restricted_sid_count() -> Result<u32, String> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!("open process token: Windows error {}", unsafe {
            GetLastError()
        }));
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let mut length = 0u32;
    let initial = unsafe {
        GetTokenInformation(
            token.as_raw_handle() as _,
            TokenRestrictedSids,
            std::ptr::null_mut(),
            0,
            &mut length,
        )
    };
    if initial != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || length == 0 {
        return Err("size restricted SID token information".to_string());
    }
    let mut buffer = vec![0u8; length as usize];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as _,
            TokenRestrictedSids,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(format!(
            "read restricted SID token information: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    if buffer.len() < offset_of!(TOKEN_GROUPS, Groups) {
        return Err("truncated restricted SID token information".to_string());
    }
    Ok(unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<u32>()) })
}

fn acl_diagnostic(path: &Path) -> String {
    match Command::new("icacls").arg(path).output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Ok(output) => format!(
            "icacls exited with {}; stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => format!("could not run icacls: {error}"),
    }
}

fn raw_acl_diagnostic(path: &Path) -> String {
    let literal_path = path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath '{literal_path}').GetSecurityDescriptorBinaryForm(), 0); $descriptor.DiscretionaryAcl | ForEach-Object {{ \"type=$($_.AceType) flags=$([int]$_.AceFlags) mask=$($_.AccessMask) sid=$($_.SecurityIdentifier.Value)\" }}"
    );
    match Command::new(POWERSHELL_COMMAND)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Ok(output) => format!(
            "raw ACL inspection failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => format!("could not run raw ACL inspection: {error}"),
    }
}

fn raw_dacl_fingerprint(path: &Path) -> String {
    let literal_path = path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath '{literal_path}').GetSecurityDescriptorBinaryForm(), 0); $bytes = New-Object byte[] $descriptor.DiscretionaryAcl.BinaryLength; $descriptor.DiscretionaryAcl.GetBinaryForm($bytes, 0); $hasher = [System.Security.Cryptography.SHA256]::Create(); try {{ $hash = $hasher.ComputeHash($bytes) }} finally {{ $hasher.Dispose() }}; \"bytes=$($bytes.Length) sha256=$([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())\""
    );
    match Command::new(POWERSHELL_COMMAND)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        Ok(output) => format!(
            "raw DACL fingerprint failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => format!("could not fingerprint raw DACL: {error}"),
    }
}

#[allow(unsafe_code)]
fn process_exit_code(process_id: u32) -> Result<Option<u32>, u32> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if handle.is_null() {
        return Err(unsafe { GetLastError() });
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
    let mut exit_code = 0;
    if unsafe { GetExitCodeProcess(handle.as_raw_handle() as _, &mut exit_code) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok((exit_code != STILL_ACTIVE as u32).then_some(exit_code))
}

fn wait_for_fixture_exit(process_id: u32) -> Result<u32, String> {
    let deadline = Instant::now() + FIXTURE_START_DEADLINE;
    loop {
        match process_exit_code(process_id) {
            Ok(Some(exit_code)) => return Ok(exit_code),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => return Err("the process remained active".to_string()),
            // OpenProcess reports this after the kernel has removed the terminated PID.
            Err(ERROR_INVALID_PARAMETER) => return Ok(0),
            Err(code) => return Err(format!("failed to query the process: Windows error {code}")),
        }
    }
}

#[allow(unsafe_code)]
fn describe_wait_chain_node(node: WAITCHAIN_NODE_INFO) -> String {
    if node.ObjectType == WctThreadType {
        let thread = unsafe { node.Anonymous.ThreadObject };
        return format!(
            "{}:{}(process={}, thread={}, wait_ms={}, context_switches={})",
            node.ObjectType,
            node.ObjectStatus,
            thread.ProcessId,
            thread.ThreadId,
            thread.WaitTime,
            thread.ContextSwitches,
        );
    }
    let lock = unsafe { node.Anonymous.LockObject };
    let name = String::from_utf16_lossy(&lock.ObjectName);
    let name = name
        .split_once('\0')
        .map_or(name.as_str(), |(name, _)| name);
    format!(
        "{}:{}(name={name:?}, timeout={}, alertable={})",
        node.ObjectType, node.ObjectStatus, lock.Timeout, lock.Alertable
    )
}

#[allow(unsafe_code)]
fn fixture_wait_chains(process_id: u32) -> Result<String, String> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(format!(
            "failed to snapshot process threads: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot as RawHandle) };
    let session = unsafe { OpenThreadWaitChainSession(0, None) };
    if session.is_null() {
        return Err(format!(
            "failed to open a wait-chain session: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let session = WaitChainSession(session);
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    if unsafe { Thread32First(snapshot.as_raw_handle() as _, &mut entry) } == 0 {
        return Err(format!(
            "failed to read the first process thread: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut chains = Vec::new();
    loop {
        if entry.th32OwnerProcessID == process_id {
            let mut nodes = [WAITCHAIN_NODE_INFO::default(); WCT_MAX_NODE_COUNT as usize];
            let mut node_count = WCT_MAX_NODE_COUNT;
            let mut cycle = 0;
            if unsafe {
                GetThreadWaitChain(
                    session.0,
                    0,
                    WCT_OUT_OF_PROC_FLAG | WCT_OUT_OF_PROC_COM_FLAG | WCT_OUT_OF_PROC_CS_FLAG,
                    entry.th32ThreadID,
                    &mut node_count,
                    nodes.as_mut_ptr(),
                    &mut cycle,
                )
            } == 0
            {
                return Err(format!(
                    "failed to inspect wait chain for thread {}: Windows error {}",
                    entry.th32ThreadID,
                    unsafe { GetLastError() }
                ));
            }
            let nodes = nodes
                .into_iter()
                .take(node_count as usize)
                .map(describe_wait_chain_node)
                .collect::<Vec<_>>()
                .join(" -> ");
            chains.push(format!(
                "thread {} cycle={} [{nodes}]",
                entry.th32ThreadID, cycle
            ));
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if unsafe { Thread32Next(snapshot.as_raw_handle() as _, &mut entry) } == 0 {
            break;
        }
    }
    if chains.is_empty() {
        Err("the process had no visible threads".to_string())
    } else {
        Ok(chains.join("; "))
    }
}

#[test]
fn sandbox_process_fixture() {
    let Some(mode) = std::env::var_os(SANDBOX_FIXTURE_MODE) else {
        return;
    };
    match mode.to_string_lossy().as_ref() {
        "denied-read" => {
            let path = PathBuf::from(
                std::env::var_os(SANDBOX_FIXTURE_DENIED_READ).expect("denied-read fixture path"),
            );
            let progress = PathBuf::from(
                std::env::var_os(SANDBOX_FIXTURE_PROGRESS).expect("denied-read fixture progress"),
            );
            fs::write(&progress, b"before-denied-read").expect("record denied-read start");
            match fs::read(&path) {
                Ok(_) => panic!("sandbox fixture read denied host file {path:?}"),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    print!("denied");
                }
                Err(error) => panic!("sandbox fixture received unexpected read error: {error}"),
            }
            fs::write(progress, b"after-denied-read").expect("record denied-read completion");
        }
        "descendant-root" => {
            println!(
                "descendant-root restricted SID count: {:?}",
                current_restricted_sid_count()
            );
            let executable = std::env::current_exe().expect("fixture executable");
            let ready = PathBuf::from(
                std::env::var_os(SANDBOX_FIXTURE_READY).expect("descendant readiness path"),
            );
            let mut descendant = Command::new(executable)
                .args(["--exact", "sandbox_process_fixture", "--nocapture"])
                .env(SANDBOX_FIXTURE_MODE, "descendant")
                .spawn()
                .expect("spawn descendant fixture");
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !ready.exists() && std::time::Instant::now() < deadline {
                if let Some(status) = descendant.try_wait().expect("poll descendant fixture") {
                    panic!("descendant fixture exited before becoming ready: {status}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(ready.is_file(), "descendant fixture did not become ready");
            // The enclosing WindowsChild Job Object must terminate this process after
            // the root fixture exits; waiting here would erase that boundary test.
            std::mem::forget(descendant);
        }
        "descendant" => {
            println!(
                "descendant restricted SID count: {:?}",
                current_restricted_sid_count()
            );
            let ready = PathBuf::from(
                std::env::var_os(SANDBOX_FIXTURE_READY).expect("descendant readiness path"),
            );
            let marker = PathBuf::from(
                std::env::var_os(SANDBOX_FIXTURE_MARKER).expect("descendant marker path"),
            );
            fs::write(&ready, b"ready").unwrap_or_else(|error| {
                panic!(
                    "write descendant readiness marker: {error}; token: {}",
                    current_token_diagnostic(),
                )
            });
            std::thread::sleep(Duration::from_secs(2));
            fs::write(marker, b"escaped").expect("write descendant escape marker");
        }
        "sleep" => std::thread::sleep(Duration::from_secs(30)),
        other => panic!("unknown Windows sandbox fixture mode: {other}"),
    }
}

#[test]
fn parent_death_child_harness() {
    if std::env::var_os(PARENT_DEATH_MODE).is_none() {
        return;
    }
    let state_base_directory =
        PathBuf::from(std::env::var_os(PARENT_DEATH_STATE).expect("parent-death state directory"));
    let child_marker =
        PathBuf::from(std::env::var_os(PARENT_DEATH_CHILD).expect("parent-death child marker"));
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let setup_config = test_setup_config()
        .with_state_directory(&state_base_directory)
        .expect("parent-death state directory")
        .with_setup_helper_path(helper)
        .expect("parent-death setup helper")
        .with_command_runner_path(runner)
        .expect("parent-death command runner");
    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup_config)
            .with_default_timeout(Duration::from_secs(30))
            .expect("parent-death timeout"),
    )
    .expect("parent-death backend");
    let workspace = state_base_directory.join("parent-death-workspace");
    fs::create_dir_all(&workspace).expect("parent-death workspace");
    let fixture = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"));
    let environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "sleep")
        .expect("parent-death fixture mode");
    let (command, effective, context) =
        restricted_request_with_environment(&workspace, fixture_command(&fixture), environment);
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare parent-death child");
    let child = backend.spawn(prepared).expect("spawn parent-death child");
    fs::write(&child_marker, child.id().to_string()).expect("publish parent-death child PID");

    // The test process is the last owner of the parent Job handle. Exiting here
    // deliberately skips Rust destructors; KILL_ON_JOB_CLOSE must terminate the
    // complete sandbox boundary and release its kernel ownership.
    std::process::exit(0);
}

fn run_parent_process_death_probe(state_base_directory: &Path, temporary_root: &Path) {
    let child_marker = temporary_root.join("parent-death-child.pid");
    let mut parent = Command::new(std::env::current_exe().expect("integration test executable"))
        .args(["--exact", "parent_death_child_harness", "--nocapture"])
        .env(PARENT_DEATH_MODE, "1")
        .env(PARENT_DEATH_STATE, state_base_directory)
        .env(PARENT_DEATH_CHILD, &child_marker)
        .spawn()
        .expect("spawn parent-death harness");
    let status = parent.wait().expect("wait for parent-death harness");
    assert!(status.success(), "parent-death harness failed: {status}");
    let child_id = fs::read_to_string(&child_marker)
        .expect("read parent-death child PID")
        .trim()
        .parse::<u32>()
        .expect("parse parent-death child PID");
    wait_for_fixture_exit(child_id)
        .unwrap_or_else(|detail| panic!("parent death left the sandbox boundary active: {detail}"));
}

#[test]
fn backend_configuration_rejects_a_zero_default_timeout() {
    let error = WindowsBackendConfig::new()
        .with_backend(cageforge_policy::WindowsBackendMode::Acl)
        .with_default_timeout(Duration::ZERO)
        .expect_err("zero timeout");

    assert_eq!(error, WindowsBackendConfigError::ZeroDefaultTimeout);
}

#[test]
fn both_helper_hashes_are_checked_before_elevation() {
    let setup = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let setup_digest = Sha256::digest(fs::read(&setup).unwrap()).into();
    let runner_digest = Sha256::digest(fs::read(&runner).unwrap()).into();
    for (first, second, name) in [
        ([0; 32], runner_digest, "cageforge-windows-setup.exe"),
        (
            setup_digest,
            [0; 32],
            "cageforge-windows-command-runner.exe",
        ),
    ] {
        let config = WindowsSetupConfig::new()
            .with_setup_helper_path(&setup)
            .unwrap()
            .with_command_runner_path(&runner)
            .unwrap()
            .with_helper_digests(first, second);
        let error = WindowsSetup::new(config)
            .install_for(cageforge_windows::WindowsSetupTarget::Acl)
            .expect_err("bad pin");
        assert!(
            matches!(error, WindowsSetupError::NativeHelpers(cageforge_windows::HelperError::Checksum(actual)) if actual == name)
        );
    }
}

#[test]
fn setup_configuration_rejects_relative_security_paths() {
    let state_error = WindowsSetupConfig::new()
        .with_state_directory(PathBuf::from("relative-state"))
        .expect_err("relative state directory");
    let helper_error = test_setup_config()
        .with_setup_helper_path(PathBuf::from("relative-helper.exe"))
        .expect_err("relative helper path");
    let runner_error = WindowsSetupConfig::new()
        .with_command_runner_path(PathBuf::from("relative-runner.exe"))
        .expect_err("relative command runner path");

    assert_eq!(
        state_error,
        WindowsBackendConfigError::RelativeStateDirectory {
            path: PathBuf::from("relative-state"),
        }
    );
    assert_eq!(
        helper_error,
        WindowsBackendConfigError::RelativeSetupHelper {
            path: PathBuf::from("relative-helper.exe"),
        }
    );
    assert_eq!(
        runner_error,
        WindowsBackendConfigError::RelativeCommandRunner {
            path: PathBuf::from("relative-runner.exe"),
        }
    );
}

#[test]
fn elevated_setup_rejects_a_reparse_state_root_before_touching_its_target() {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let target = temporary.path().join("reparse-target");
    let selected = temporary.path().join("selected-state-root");
    fs::create_dir(&target).expect("state-root reparse target");
    std::os::windows::fs::symlink_dir(&target, &selected).expect("state-root directory symlink");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let config = test_setup_config()
        .with_state_directory(&selected)
        .expect("absolute state directory")
        .with_setup_helper_path(helper)
        .expect("absolute setup helper")
        .with_command_runner_path(runner)
        .expect("absolute command runner");
    let setup = WindowsSetup::new(config);

    assert!(matches!(
        setup
            .install()
            .expect_err("reparse state root must fail closed"),
        WindowsSetupError::HelperFailed {
            code: cageforge_windows::WindowsSetupFailureCode::InvalidStateDirectory,
            ..
        }
    ));
    assert_eq!(
        fs::read_dir(&target)
            .expect("inspect untouched reparse target")
            .count(),
        0,
        "elevated setup followed the reparse root before rejecting it"
    );
}

#[test]
fn restricted_command_can_start_a_native_runtime_program() {
    check_concurrent_native_commands(NetworkPolicy::disabled());
}

fn check_concurrent_native_commands(network: NetworkPolicy) {
    let _setup_test_guard = setup_test_lock();
    let temporary = tempfile::tempdir().expect("temporary directory");
    let state_base_directory = temporary.path().join("state");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let config = test_setup_config()
        .with_state_directory(&state_base_directory)
        .expect("absolute state directory")
        .with_setup_helper_path(helper)
        .expect("absolute setup helper")
        .with_command_runner_path(runner)
        .expect("absolute command runner");
    let workspace = tempfile::tempdir().expect("workspace");
    let setup = WindowsSetup::new(config);
    let cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };
    let details = setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("native runtime setup");
    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(Duration::from_secs(15))
            .expect("bounded timeout"),
    )
    .expect("native runtime backend");
    let minimal_runtime = workspace.path().join(".cageforge-test-runtime");
    fs::create_dir_all(&minimal_runtime).expect("minimal runtime fixture directory");
    let system_root = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    let system32 = system_root.join("System32");
    let command = CommandSpec::new(system32.join("cmd.exe")).expect("cmd.exe");
    let environment = EnvironmentSpec::inherit_core();
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        ]),
        network
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .expect("explicit OS policy"),
    );
    let ceiling = PolicyCeiling::new(
        SandboxPolicy::full_access()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .expect("owner allows Windows pipe policy"),
        environment.clone(),
    );
    let effective =
        compose(CompositionRequest::new(&policy, &environment, &ceiling)).expect("compose policy");
    let request = CommandRequest::new(
        command
            .with_args(["/d", "/c", "exit", "0"])
            .expect("cmd.exe arguments"),
    )
    .with_working_directory(workspace.path().to_path_buf())
    .expect("working directory")
    .with_environment(environment);
    let context = PathResolutionContext::new()
        .with_workspace_root(workspace.path().to_path_buf())
        .expect("workspace root")
        .with_minimal_path(minimal_runtime)
        .expect("minimal runtime fixture directory")
        .with_current_directory(workspace.path().to_path_buf())
        .expect("current directory");
    let prepared = backend
        .prepare(BackendRequest::new(&request, &effective), &context)
        .expect("prepare native runtime command");
    let mut child = backend
        .spawn(prepared)
        .expect("spawn native runtime command");
    let status = child.wait().expect("wait native runtime command");
    assert!(
        status.success(),
        "restricted native runtime probe failed: {status:?}; setup root: {:?}",
        details.state_directory()
    );
    let backend: Arc<dyn cageforge_backend_api::Backend> = Arc::new(backend);
    const WORKERS: usize = 20;
    let start = std::sync::Barrier::new(WORKERS);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let backend = Arc::clone(&backend);
                let request = BackendRequest::new(&request, &effective);
                let context = &context;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    let mut child = backend.launch(request, context).expect("dynamic launch");
                    assert!(child.wait().expect("dynamic wait").success());
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("dynamic worker");
        }
    });
    drop(backend);
    drop(cleanup);
}

#[test]
fn directory_listing_tracks_grants_with_an_open_reader() {
    check_directory_listing(NetworkPolicy::disabled());
}

fn check_directory_listing(network: NetworkPolicy) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_READ,
    };

    let profile = tempfile::tempdir().expect("private profile");
    let directory = profile.path();
    let file = directory.join("approved.txt");
    fs::write(&file, b"approved").unwrap();
    fs::write(directory.join("neighbor.txt"), b"neighbor").unwrap();
    let original = volume_dacl::Snapshot::read(directory);
    with_network_fixture(|backend, workspace, fixture| {
        // Simulate a directory watcher which shares reads but not data writes.
        // Keep it open across the first ACL update and both policy changes.
        let _reader = fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(directory)
            .expect("open directory reader");
        let launch = |root: &Path, expectation: &str| {
            let command = CommandSpec::new(fixture)
                .unwrap()
                .with_args([
                    std::ffi::OsStr::new("--directory-listing-probe"),
                    directory.as_os_str(),
                    std::ffi::OsStr::new(expectation),
                ])
                .unwrap();
            let filesystem = FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
                FilesystemRule::new(PathSelector::absolute(root).unwrap(), Access::Read),
            ]);
            let (request, effective, context) = request_with_filesystem_environment(
                workspace,
                filesystem,
                network
                    .clone()
                    .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
                    .unwrap(),
                command,
                EnvironmentSpec::inherit_core()
                    .with_var("USERPROFILE", directory)
                    .unwrap(),
            );
            let prepared = backend
                .prepare(BackendRequest::new(&request, &effective), &context)
                .expect("prepare directory listing probe");
            let mut child = backend
                .spawn(prepared)
                .expect("launch directory listing probe");
            probe_result(&mut child, expectation).unwrap();
        };
        launch(&file, "leaf");
        assert_eq!(volume_dacl::Snapshot::read(directory), original);
        launch(directory, "directory");
        assert_ne!(volume_dacl::Snapshot::read(directory), original);
        // The previous directory ACE can remain journaled until uninstall.
        // The next file-only token must gain no access through it.
        launch(&file, "leaf");
    });
    assert_eq!(volume_dacl::Snapshot::read(directory), original);
}

#[test]
fn explicit_read_file_root_supports_launch_and_exact_acl_cleanup() {
    check_read_file_root_and_cleanup(NetworkPolicy::disabled());
}

fn check_read_file_root_and_cleanup(network: NetworkPolicy) {
    let _setup_test_guard = setup_test_lock();
    let temporary = tempfile::tempdir().expect("temporary state");
    let config = test_setup_config()
        .with_state_directory(temporary.path().join("state"))
        .expect("absolute state directory")
        .with_setup_helper_path(PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup")))
        .expect("setup helper")
        .with_command_runner_path(PathBuf::from(env!(
            "CARGO_BIN_EXE_cageforge-windows-command-runner"
        )))
        .expect("command runner");
    let workspace = tempfile::tempdir().expect("workspace");
    let resources = tempfile::tempdir().expect("external resources");
    let setup = WindowsSetup::new(config);
    let mut cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };
    setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("install file-root setup");
    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(END_TO_END_PROBE_TIMEOUT)
            .expect("bounded probe"),
    )
    .expect("file-root backend");
    // Keep the file outside the writable workspace and grant only this leaf.
    let file = resources.path().join("single-resource.jar");
    let spaced_file = resources.path().join("single resource.jar");
    let sibling = resources.path().join("unrelated.txt");
    fs::write(&file, b"cageforge-file-root\r\n").expect("readable file");
    fs::write(&spaced_file, b"cageforge-file-root\r\n").expect("readable spaced file");
    fs::write(&sibling, b"unrelated").expect("neighboring file");
    let paths = [
        file.as_path(),
        sibling.as_path(),
        resources.path(),
        spaced_file.as_path(),
    ];
    let before = paths.map(raw_dacl_fingerprint);
    for descriptor in &before {
        assert!(
            descriptor.starts_with("bytes="),
            "DACL capture failed: {descriptor}"
        );
    }
    let system_root = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    let fixture = workspace.path().join("file-root-probe.exe");
    fs::copy(
        env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
        &fixture,
    )
    .expect("copy file-root fixture");
    let direct_probe = || {
        CommandSpec::new(&fixture)
            .expect("fixture command")
            .with_args([
                std::ffi::OsStr::new("--file-root-probe"),
                file.as_os_str(),
                sibling.as_os_str(),
                spaced_file.as_os_str(),
            ])
            .expect("fixture arguments")
    };
    let shell = |script: String| {
        CommandSpec::new(system_root.join("System32/cmd.exe"))
            .expect("system cmd.exe")
            .with_args(["/d", "/c", script.as_str()])
            .expect("cmd arguments")
    };
    for (command, allow_parent, expected_success, expected_stdout) in [
        (direct_probe(), false, true, Some("file-root-contract-ok")),
        (direct_probe(), false, true, Some("file-root-contract-ok")),
        // TYPE enumerates the directory, beyond opening the approved file.
        (
            shell(format!("type {}", file.display())),
            false,
            false,
            Some(""),
        ),
        (
            shell(format!("echo forbidden>> {}", file.display())),
            false,
            false,
            Some(""),
        ),
        // Keep the identical shell command as a positive control with an
        // explicit directory grant; never infer that grant from a file rule.
        (
            shell(format!("type {}", file.display())),
            true,
            true,
            Some("cageforge-file-root\r\n"),
        ),
    ] {
        assert_eq!(
            raw_dacl_fingerprint(&sibling),
            before[1],
            "sibling DACL changed by file grant"
        );
        assert_eq!(
            raw_dacl_fingerprint(resources.path()),
            before[2],
            "parent DACL changed by file grant"
        );
        let environment = EnvironmentSpec::inherit_core();
        let mut rules = vec![
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::absolute(&file).expect("absolute file"),
                Access::Read,
            ),
            FilesystemRule::new(
                PathSelector::absolute(&spaced_file).expect("absolute spaced file"),
                Access::Read,
            ),
        ];
        if allow_parent {
            rules.push(FilesystemRule::new(
                PathSelector::absolute(resources.path()).expect("absolute resource directory"),
                Access::Read,
            ));
        }
        let filesystem = FilesystemPolicy::restricted(rules);
        let (request, effective, context) = request_with_filesystem_environment(
            workspace.path(),
            filesystem,
            network
                .clone()
                .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
                .expect("Windows policy for file test"),
            command,
            environment,
        );
        let prepared = backend
            .prepare(BackendRequest::new(&request, &effective), &context)
            .expect("prepare explicit file-root policy");
        let mut child = backend
            .spawn(prepared)
            .expect("spawn with explicit read file root");
        let status = child.wait().expect("wait file-root command");
        let mut stdout = String::new();
        child
            .stdout()
            .expect("stdout")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        // System cmd.exe can write localized diagnostics in the active OEM code page.
        let mut stderr = Vec::new();
        child
            .stderr()
            .expect("stderr")
            .read_to_end(&mut stderr)
            .expect("read stderr");
        let stderr = String::from_utf8_lossy(&stderr);
        assert_eq!(
            status.success(),
            expected_success,
            "allow_parent={allow_parent}; status={status:?}; stdout={stdout:?}; stderr={stderr:?}"
        );
        if let Some(expected_stdout) = expected_stdout {
            assert_eq!(stdout, expected_stdout);
        }
        assert_eq!(
            fs::read(&file).expect("read original file"),
            b"cageforge-file-root\r\n"
        );
    }
    drop(backend);
    setup
        .uninstall()
        .expect("restore file-root ACL and uninstall");
    cleanup.armed = false;
    assert_eq!(
        paths.map(raw_dacl_fingerprint),
        before,
        "original DACLs were not restored"
    );
}

#[test]
fn runnable_windows_profile_launches_through_the_native_backend_api() {
    let _setup_test_guard = setup_test_lock();
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../cageforge-config/examples/runnable/windows/smoke.toml");
    let profile = Config::from_file(&config_path)
        .expect("Windows runnable configuration")
        .resolve_default_for_platform(PlatformId::Windows)
        .expect("Windows runnable profile");
    let temporary = tempfile::tempdir().expect("Windows runnable state");
    let state_base_directory = temporary.path().join("state");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let setup_config = test_setup_config()
        .with_state_directory(&state_base_directory)
        .expect("absolute state directory")
        .with_setup_helper_path(helper)
        .expect("absolute setup helper")
        .with_command_runner_path(runner)
        .expect("absolute command runner");
    let workspace = tempfile::tempdir().expect("runnable workspace");
    let setup = WindowsSetup::new(setup_config);
    let _cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };
    setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("install native Windows setup");
    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(Duration::from_secs(15))
            .expect("bounded timeout"),
    )
    .expect("native Windows backend");
    let system_root = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    let minimal_runtime = system_root.join("System32");
    let context = PathResolutionContext::new()
        .with_workspace_root(workspace.path().to_path_buf())
        .expect("workspace root")
        .with_minimal_path(minimal_runtime)
        .expect("Windows minimal runtime")
        .with_current_directory(workspace.path().to_path_buf())
        .expect("current directory");
    let command = profile
        .command()
        .cloned()
        .expect("runnable profile command")
        .with_working_directory(workspace.path().to_path_buf())
        .expect("runnable working directory");
    let environment = command.environment().clone();
    let ceiling = PolicyCeiling::new(
        SandboxPolicy::full_access()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .expect("owner allows Windows pipe policy"),
        environment.clone(),
    );
    let effective = compose(CompositionRequest::new(
        profile.policy(),
        &environment,
        &ceiling,
    ))
    .expect("compose Windows runnable policy");
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare Windows runnable profile");
    let mut child = backend
        .spawn(prepared)
        .expect("spawn Windows runnable profile");
    let status = child.wait().expect("wait for Windows runnable profile");
    let mut stdout = String::new();
    child
        .stdout()
        .expect("Windows runnable stdout")
        .read_to_string(&mut stdout)
        .expect("read Windows runnable stdout");
    let mut stderr = String::new();
    child
        .stderr()
        .expect("Windows runnable stderr")
        .read_to_string(&mut stderr)
        .expect("read Windows runnable stderr");
    assert!(
        status.success(),
        "Windows runnable profile failed: {status:?}; stdout={stdout:?}; stderr={stderr:?}"
    );
    assert!(stdout.contains("cageforge-windows-smoke"));
}

#[test]
fn setup_state_recovery_active_child_exclusion_and_cleanup_are_end_to_end() {
    let _setup_test_guard = setup_test_lock();
    let temporary = tempfile::tempdir().expect("temporary directory");
    let state_base_directory = temporary.path().join("state");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let config = test_setup_config()
        .with_state_directory(&state_base_directory)
        .expect("absolute state directory")
        .with_setup_helper_path(helper)
        .expect("absolute setup helper")
        .with_command_runner_path(runner)
        .expect("absolute command runner");
    let workspace = tempfile::tempdir().expect("sandbox workspace");
    let setup = WindowsSetup::new(config);
    let mut cleanup = SetupCleanup {
        setup: &setup,
        armed: true,
    };

    let windows = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    let volume = windows.ancestors().last().expect("system volume root");
    let original_acl = volume_dacl::Snapshot::read(volume);
    let first = setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("first elevated setup");
    let installed_acl = volume_dacl::Snapshot::read(volume);
    installed_acl.assert_install_delta(&original_acl);
    assert_ne!(
        first.accounts().expect("ACL identities").offline_sid(),
        first.accounts().expect("ACL identities").online_sid()
    );
    assert_eq!(first.proxy_ports().len(), 1);
    assert!(matches!(
        setup.status().expect("verified setup status"),
        WindowsSetupStatus::Ready(_)
    ));

    let marker_path = first.state_directory().join("setup.json");
    let marker_backup = temporary.path().join("setup-marker.backup");
    let marker_reparse_target = temporary.path().join("setup-marker-target.json");
    fs::write(
        &marker_reparse_target,
        fs::read(&marker_path).expect("read protected marker fixture"),
    )
    .expect("setup marker reparse target");
    fs::rename(&marker_path, &marker_backup).expect("retain protected setup marker");
    std::os::windows::fs::symlink_file(&marker_reparse_target, &marker_path)
        .expect("setup marker file symlink");
    assert!(matches!(
        setup.status().expect_err("reparse marker must fail closed"),
        WindowsSetupError::StatePathUnsafe { path, .. } if path == marker_path
    ));
    fs::remove_file(&marker_path).expect("remove setup marker symlink");
    fs::rename(&marker_backup, &marker_path).expect("restore protected setup marker");

    let manifest_path = first
        .state_directory()
        .join("bin")
        .join("runner-manifest.json");
    let manifest_backup = temporary.path().join("runner-manifest.backup");
    let manifest_reparse_target = temporary.path().join("runner-manifest-target.json");
    fs::write(
        &manifest_reparse_target,
        fs::read(&manifest_path).expect("read protected runner manifest fixture"),
    )
    .expect("runner manifest reparse target");
    fs::rename(&manifest_path, &manifest_backup).expect("retain protected runner manifest");
    std::os::windows::fs::symlink_file(&manifest_reparse_target, &manifest_path)
        .expect("runner manifest file symlink");
    assert!(matches!(
        setup
            .status()
            .expect_err("reparse runner manifest must fail closed"),
        WindowsSetupError::Verification(
            WindowsSetupVerificationError::ProtectedPathUnsafe { path, .. }
        ) if path == manifest_path
    ));
    fs::remove_file(&manifest_path).expect("remove runner manifest symlink");
    fs::rename(&manifest_backup, &manifest_path).expect("restore protected runner manifest");
    assert!(matches!(
        setup.status().expect("status after restoring pinned files"),
        WindowsSetupStatus::Ready(_)
    ));

    let credential_path = first.state_directory().join("credentials.json.dpapi");
    let credential_reparse_target = temporary.path().join("credential-reparse-target.txt");
    fs::write(&credential_reparse_target, b"must remain unchanged")
        .expect("credential reparse target");
    fs::remove_file(&credential_path).expect("remove protected credential fixture");
    std::os::windows::fs::symlink_file(&credential_reparse_target, &credential_path)
        .expect("credential file symlink");

    let second = setup
        .install_for(cageforge_windows::WindowsSetupTarget::Acl)
        .expect("idempotent elevated setup");
    assert_eq!(volume_dacl::Snapshot::read(volume), installed_acl);
    assert_eq!(
        fs::read(&credential_reparse_target).expect("read credential reparse target"),
        b"must remain unchanged",
        "elevated setup followed an existing credential reparse point"
    );
    assert!(
        !fs::symlink_metadata(&credential_path)
            .expect("reconciled credential metadata")
            .file_type()
            .is_symlink(),
        "credential reconciliation retained the attacker-controlled reparse point"
    );
    assert_eq!(first.owner_sid(), second.owner_sid());
    assert_eq!(first.accounts(), second.accounts());
    assert_eq!(first.proxy_ports(), second.proxy_ports());

    let capability_state = second.state_directory().join("capabilities.db");
    let capability_backup = second.state_directory().join("capabilities.json.backup");
    let original_state = br#"{"version":1,"namespace_sid":"S-1-5-21-1-2-3-4","entries":[],"acl_objects":[],"materialized_objects":[]}"#;
    // Save the empty, protected rollback file for the staged-write fixture.
    // Copying bytes into a new file would give it the directory's inherited ACL.
    let rollback = capability_state.with_extension("db-journal");
    assert_eq!(fs::metadata(&rollback).unwrap().len(), 0);
    let fixture = capability_state.with_extension("fixture");
    fs::rename(&rollback, &fixture).unwrap();
    fs::rename(&capability_state, &capability_backup)
        .expect("simulate an interrupted atomic state replacement");
    fs::write(&capability_backup, b"{}").expect("corrupt protected backup contents");
    assert!(matches!(
        setup
            .verify()
            .expect_err("malformed backup must fail closed"),
        WindowsSetupError::Verification(
            WindowsSetupVerificationError::CapabilityStateInvalid { path, .. }
        ) if path == capability_state
    ));
    assert!(matches!(
        WindowsBackend::new(WindowsBackendConfig::new().with_backend(cageforge_policy::WindowsBackendMode::Acl).with_setup(setup.config().clone())),
        Err(WindowsBackendError::Setup(WindowsSetupError::Verification(
            WindowsSetupVerificationError::CapabilityStateInvalid { path, .. }
        ))) if path == capability_state
    ));
    assert!(!capability_state.exists());
    assert!(capability_backup.is_file());
    fs::write(&capability_backup, original_state).expect("restore valid backup fixture");
    assert!(matches!(
        setup.status(),
        Err(WindowsSetupError::Verification(
            WindowsSetupVerificationError::CapabilityStateInvalid { path, .. }
        )) if path == capability_state
    ));
    assert!(!capability_state.exists());
    assert_eq!(fs::read(&capability_backup).unwrap(), original_state);
    assert_eq!(setup.verify().expect("recover protected backup"), second);
    assert!(capability_state.is_file());
    assert!(!capability_backup.exists());

    let pending = capability_state.with_extension("db.next");
    fs::rename(&fixture, &pending).unwrap();
    fs::write(&pending, b"incomplete replacement").unwrap();
    let primary = fs::read(&capability_state).unwrap();
    let status = setup.status().expect("read primary without recovery");
    assert_eq!(WindowsSetupDetails::try_from(status).unwrap(), second);
    assert_eq!(fs::read(&capability_state).unwrap(), primary);
    assert_eq!(fs::read(&pending).unwrap(), b"incomplete replacement");
    assert_eq!(setup.verify().expect("discard stale replacement"), second);
    assert!(!pending.exists());

    let backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(NATIVE_NETWORK_PROBE_TIMEOUT)
            .expect("bounded end-to-end probe timeout"),
    )
    .expect("backend after capability-state recovery");
    let runner_path = backend.command_runner_path().expect("ACL runner");
    assert!(
        fs::OpenOptions::new()
            .write(true)
            .open(runner_path)
            .is_err(),
        "a verified backend did not pin its command runner against writes"
    );
    assert!(
        fs::rename(
            runner_path,
            temporary.path().join("displaced-command-runner.exe")
        )
        .is_err(),
        "a verified backend did not pin its command runner against replacement"
    );
    let runner_manifest_path = first
        .state_directory()
        .join("bin")
        .join("runner-manifest.json");
    assert!(
        fs::OpenOptions::new()
            .write(true)
            .open(&runner_manifest_path)
            .is_err(),
        "a verified backend did not pin its runner manifest against writes"
    );
    assert!(
        fs::rename(
            &runner_manifest_path,
            temporary.path().join("displaced-runner-manifest.json"),
        )
        .is_err(),
        "a verified backend did not pin its runner manifest against replacement"
    );
    let fixture = workspace.path().join("cageforge-windows-fixture.exe");
    fs::copy(
        std::env::current_exe().expect("integration-test fixture executable"),
        &fixture,
    )
    .expect("copy sandbox fixture into the writable workspace");
    let access_fixture = workspace
        .path()
        .join("cageforge-windows-access-fixture.exe");
    fs::copy(
        env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
        &access_fixture,
    )
    .expect("copy denied-read fixture into the writable workspace");

    let missing_command = workspace.path().join("cageforge-windows-missing.exe");
    let (missing_command_request, missing_effective, missing_context) =
        restricted_request_with_environment(
            workspace.path(),
            access_fixture_command(&missing_command),
            EnvironmentSpec::inherit_core(),
        );
    let missing_prepared = backend
        .prepare(
            BackendRequest::new(&missing_command_request, &missing_effective),
            &missing_context,
        )
        .expect("prepare missing-command failure probe");
    let missing_error = match backend.spawn(missing_prepared) {
        Ok(_) => panic!("missing command must fail through the runner protocol"),
        Err(error) => error,
    };
    assert!(
        matches!(
            missing_error,
            WindowsBackendError::RunnerFailure {
                stage: WindowsRunnerFailureStage::Process,
                code: WindowsRunnerFailureCode::ProcessStart,
                ..
            }
        ),
        "missing command error: {missing_error:?}"
    );
    assert!(
        matches!(
            setup
                .status()
                .expect("verify state after runtime persistence"),
            WindowsSetupStatus::Ready(_)
        ),
        "runtime capability-state persistence weakened the protected setup"
    );

    let outside_secret = temporary.path().join("outside-secret.txt");
    let outside_secret_ads = PathBuf::from(format!("{}:cageforge", outside_secret.display()));
    let outside_secret_device = PathBuf::from(format!(r"\\?\{}", outside_secret.display()));
    let access_progress = workspace.path().join("denied-read-progress.txt");
    let minimal_write = workspace
        .path()
        .join(".cageforge-test-runtime")
        .join("write-must-be-denied.txt");
    fs::write(&outside_secret, b"host secret").expect("outside secret fixture");
    fs::write(&outside_secret_ads, b"host alternate data stream")
        .expect("outside secret alternate data stream fixture");
    let environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "denied-read")
        .expect("denied-read fixture mode")
        .with_var(SANDBOX_FIXTURE_DENIED_READ, outside_secret.as_os_str())
        .expect("denied-read fixture environment")
        .with_var(
            SANDBOX_FIXTURE_DENIED_READ_ADS,
            outside_secret_ads.as_os_str(),
        )
        .expect("denied alternate data stream fixture environment")
        .with_var(
            SANDBOX_FIXTURE_DENIED_READ_DEVICE,
            outside_secret_device.as_os_str(),
        )
        .expect("denied device path fixture environment")
        .with_var(SANDBOX_FIXTURE_DENIED_WRITE, minimal_write.as_os_str())
        .expect("denied-write fixture environment")
        .with_var(SANDBOX_FIXTURE_PROGRESS, access_progress.as_os_str())
        .expect("denied-read fixture progress");
    let access_probe = access_fixture_command(&access_fixture);
    let (command, effective, context) =
        restricted_request_with_environment(workspace.path(), access_probe, environment);
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare denied-read probe");
    let mut access_child = backend.spawn(prepared).expect("spawn denied-read probe");
    let fixture_exit = wait_for_fixture_exit(access_child.id()).unwrap_or_else(|detail| {
        let progress = fs::read_to_string(&access_progress).ok();
        let wait_chains = fixture_wait_chains(access_child.id());
        panic!(
            "denied-read fixture did not exit promptly: {detail}; fixture progress: {progress:?}; fixture wait chains: {wait_chains:?}"
        );
    });
    assert_eq!(fixture_exit, 0, "denied-read fixture exit status");
    let access_status = access_child.wait().unwrap_or_else(|error| {
        let progress = fs::read_to_string(&access_progress).ok();
        panic!("wait for denied-read probe: {error}; fixture progress: {progress:?}");
    });
    let mut access_stdout = String::new();
    access_child
        .stdout()
        .expect("captured probe stdout")
        .read_to_string(&mut access_stdout)
        .expect("read probe stdout");
    let mut access_stderr = String::new();
    access_child
        .stderr()
        .expect("captured probe stderr")
        .read_to_string(&mut access_stderr)
        .expect("read probe stderr");
    assert!(
        access_status.success(),
        "outside read probe failed with {access_status}: {access_stderr}"
    );
    assert!(
        access_stdout.contains("denied"),
        "denied-read fixture did not report its typed access result: {access_stdout}"
    );

    run_access_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        "private-desktop",
        EnvironmentSpec::inherit_core()
            .with_var(SANDBOX_FIXTURE_MODE, "private-desktop")
            .expect("private desktop fixture mode"),
    );

    for (mode, description) in [
        ("process-broker", "CreateProcessWithTokenW process broker"),
        ("shell-activation", "ShellExecuteExW shell activation"),
    ] {
        run_access_probe(
            &backend,
            workspace.path(),
            &access_fixture,
            mode,
            EnvironmentSpec::inherit_core()
                .with_var(SANDBOX_FIXTURE_MODE, mode)
                .unwrap_or_else(|error| panic!("{description} fixture mode: {error}")),
        );
    }

    check_unrelated_handle_exclusion(
        &backend,
        workspace.path(),
        &access_fixture,
        &temporary.path().join("parent-handle-sentinel"),
    );

    let named_event_seed = workspace
        .path()
        .file_name()
        .expect("sandbox workspace name")
        .to_string_lossy();
    let (named_event_name, named_event) = unrelated_named_event(&named_event_seed);
    run_access_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        "unrelated-named-object",
        EnvironmentSpec::inherit_core()
            .with_var(SANDBOX_FIXTURE_MODE, "unrelated-named-object")
            .expect("unrelated named object fixture mode")
            .with_var(SANDBOX_FIXTURE_UNRELATED_NAMED_OBJECT, named_event_name)
            .expect("unrelated parent named Event fixture name"),
    );
    assert_unrelated_event_is_unsignaled(&named_event, "during the sandbox launch");

    let disabled_target =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("disabled-network target listener");
    let disabled_address = disabled_target
        .local_addr()
        .expect("disabled-network target address");
    run_network_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        NetworkPolicy::disabled(),
        "direct-denied",
        disabled_address,
    );
    assert_no_connection(&disabled_target, "disabled Windows sandbox network");

    let disabled_ipv6_target =
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("disabled IPv6 target listener");
    let disabled_ipv6_address = disabled_ipv6_target
        .local_addr()
        .expect("disabled IPv6 target address");
    run_network_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        NetworkPolicy::disabled(),
        "direct-ipv6-denied",
        disabled_ipv6_address,
    );
    assert_no_connection(
        &disabled_ipv6_target,
        "disabled Windows sandbox IPv6 loopback network",
    );

    let disabled_non_loopback_target = TcpListener::bind((non_loopback_interface(), 0))
        .expect("bind non-loopback denied target listener");
    let disabled_non_loopback_address = disabled_non_loopback_target
        .local_addr()
        .expect("disabled non-loopback target address");
    run_network_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        NetworkPolicy::disabled(),
        "direct-non-loopback-denied",
        disabled_non_loopback_address,
    );
    assert_no_connection(
        &disabled_non_loopback_target,
        "disabled Windows sandbox non-loopback network",
    );

    let (disabled_udp_target, disabled_udp_server) = start_udp_server();
    run_network_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        NetworkPolicy::disabled(),
        "direct-udp-denied",
        disabled_udp_target,
    );
    assert!(
        !disabled_udp_server
            .join()
            .expect("disabled UDP fixture thread")
            .expect("disabled Windows UDP network probe"),
        "disabled Windows sandbox delivered a direct UDP loopback datagram"
    );

    let (dns_target, dns_server) =
        start_tcp_probe_server_at(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)));
    run_network_probe(
        &backend,
        workspace.path(),
        &access_fixture,
        NetworkPolicy::disabled(),
        "direct-dns-denied",
        dns_target,
    );
    assert!(
        !dns_server
            .join()
            .expect("direct DNS fixture thread")
            .expect("direct DNS network probe"),
        "disabled Windows sandbox reached the direct DNS port"
    );

    verify_test_host_icmp_echo(&access_fixture);
    for mode in [
        "direct-icmp-denied",
        "direct-smb-denied",
        "direct-winhttp-denied",
        "direct-wininet-denied",
        "direct-powershell-denied",
    ] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap_or_else(|error| panic!("{mode} target listener: {error}"));
        let address = target
            .local_addr()
            .unwrap_or_else(|error| panic!("{mode} target address: {error}"));
        run_network_probe(
            &backend,
            workspace.path(),
            &access_fixture,
            NetworkPolicy::disabled(),
            mode,
            address,
        );
        assert_no_connection(&target, mode);
    }

    let workspace_acl_before_descendant = acl_diagnostic(workspace.path());
    let workspace_raw_dacl_before_descendant = raw_dacl_fingerprint(workspace.path());
    let workspace_raw_acl_before_descendant = raw_acl_diagnostic(workspace.path());
    let access_progress_acl_before_descendant = acl_diagnostic(&access_progress);
    let access_progress_raw_acl_before_descendant = raw_acl_diagnostic(&access_progress);
    let filesystem_authorities_before_descendant = checkpoint::diagnostic(
        &capability_state,
        first.accounts().expect("ACL identities").group_sid(),
    );

    let descendant_ready = workspace.path().join("descendant-ready.txt");
    let descendant_marker = workspace.path().join("descendant-escaped.txt");
    let environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "descendant-root")
        .expect("descendant fixture mode")
        .with_var(SANDBOX_FIXTURE_READY, descendant_ready.as_os_str())
        .expect("descendant readiness environment")
        .with_var(SANDBOX_FIXTURE_MARKER, descendant_marker.as_os_str())
        .expect("descendant marker environment");
    let descendant_probe = fixture_command(&fixture);
    let (command, effective, context) =
        restricted_request_with_environment(workspace.path(), descendant_probe, environment);
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare descendant probe");
    let mut descendant_child = backend.spawn(prepared).unwrap_or_else(|error| {
        panic!(
            "spawn descendant lifecycle probe: {error}; workspace ACL: {}; access fixture ACL: {}",
            acl_diagnostic(workspace.path()),
            acl_diagnostic(&access_fixture),
        );
    });
    let status = descendant_child
        .wait()
        .expect("wait for root process and complete Job Object");
    if !status.success() {
        let mut stdout = String::new();
        let mut stderr = String::new();
        descendant_child
            .stdout()
            .expect("captured descendant probe stdout")
            .read_to_string(&mut stdout)
            .expect("read descendant probe stdout");
        descendant_child
            .stderr()
            .expect("captured descendant probe stderr")
            .read_to_string(&mut stderr)
            .expect("read descendant probe stderr");
        panic!(
            "descendant probe root failed: {status}; stdout: {stdout}; stderr: {stderr}; workspace ACL: {}; fixture ACL: {}",
            acl_diagnostic(workspace.path()),
            acl_diagnostic(&fixture),
        );
    }
    assert!(
        descendant_ready.is_file(),
        "descendant did not reach the pre-exit synchronization point"
    );
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        !descendant_marker.exists(),
        "a descendant survived the completed WindowsChild boundary"
    );

    let active_environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "sleep")
        .expect("active-child fixture mode");
    let (command, effective, context) = restricted_request_with_environment(
        workspace.path(),
        fixture_command(&fixture),
        active_environment,
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .expect("prepare restricted launch");
    let mut child = backend.spawn(prepared).expect("spawn restricted child");
    let protected = workspace.path().join(".cageforge-test-protected");
    assert!(
        protected.is_dir(),
        "missing protected path was materialized"
    );
    assert!(matches!(
        setup
            .uninstall()
            .expect_err("active child must exclude uninstall"),
        WindowsSetupError::ActiveSandboxes
    ));
    assert!(protected.is_dir(), "failed uninstall retained its boundary");
    for discard in [false, true] {
        assert!(matches!(
            setup.prune_recovery(discard, false),
            Err(WindowsSetupError::ActiveSandboxes)
        ));
    }
    let active_capability_state =
        fs::read(&capability_state).expect("read state before rejected install");
    assert!(matches!(
        setup
            .install()
            .expect_err("active child must exclude setup reconciliation"),
        WindowsSetupError::ActiveSandboxes
    ));
    assert_eq!(
        fs::read(&capability_state).expect("read state after rejected install"),
        active_capability_state,
        "rejected setup reconciliation must not rewrite capability state"
    );

    drop(backend);
    child.kill().expect("terminate complete sandbox job");
    setup
        .install()
        .expect("confirmed kill must release the active-child lease");
    assert_eq!(
        child.wait().unwrap(),
        cageforge_windows::ChildCompletion::Terminated
    );
    assert_eq!(
        child.try_wait().unwrap(),
        Some(cageforge_windows::ChildCompletion::Terminated)
    );

    let timeout_backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(Duration::from_millis(100))
            .expect("non-zero timeout"),
    )
    .expect("timeout backend");
    let timeout_environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "sleep")
        .expect("timeout fixture mode");
    let (timeout_command, timeout_effective, timeout_context) = restricted_request_with_environment(
        workspace.path(),
        fixture_command(&fixture),
        timeout_environment,
    );
    let timeout_prepared = timeout_backend
        .prepare(
            BackendRequest::new(&timeout_command, &timeout_effective),
            &timeout_context,
        )
        .expect("prepare timed launch");
    let mut timeout_child = timeout_backend
        .spawn(timeout_prepared)
        .expect("spawn timed child");
    // Observe only the OS. Waiting on the child here could drive its timeout.
    wait_for_fixture_exit(timeout_child.id()).expect("watchdog must stop an unpolled command");
    assert!(matches!(
        timeout_child.wait(),
        Err(WindowsBackendError::ProcessTimedOut)
    ));
    assert!(matches!(
        timeout_child.try_wait(),
        Err(WindowsBackendError::ProcessTimedOut)
    ));
    drop(timeout_backend);
    setup
        .install()
        .expect("confirmed timeout must release the active-child lease");
    timeout_child.kill().expect("acknowledge confirmed timeout");
    timeout_child.kill().expect("repeat cleanup after timeout");
    assert!(matches!(
        timeout_child.wait(),
        Err(WindowsBackendError::ProcessTimedOut)
    ));
    drop(timeout_child);
    drop(child);
    drop(descendant_child);
    drop(access_child);

    let drop_backend = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup.config().clone())
            .with_default_timeout(END_TO_END_PROBE_TIMEOUT)
            .expect("bounded drop probe timeout"),
    )
    .expect("drop lifecycle backend");
    let drop_environment = EnvironmentSpec::inherit_core()
        .with_var(SANDBOX_FIXTURE_MODE, "sleep")
        .expect("drop fixture mode");
    let (drop_command, drop_effective, drop_context) = restricted_request_with_environment(
        workspace.path(),
        fixture_command(&fixture),
        drop_environment,
    );
    let drop_prepared = drop_backend
        .prepare(
            BackendRequest::new(&drop_command, &drop_effective),
            &drop_context,
        )
        .expect("prepare drop lifecycle launch");
    let drop_child = drop_backend
        .spawn(drop_prepared)
        .expect("spawn drop lifecycle child");
    let dropped_process_id = drop_child.id();
    drop(drop_child);
    wait_for_fixture_exit(dropped_process_id).unwrap_or_else(|detail| {
        panic!(
            "dropping WindowsChild did not terminate its complete Job Object before releasing cleanup state: {detail}"
        )
    });
    drop(drop_backend);

    run_parent_process_death_probe(&state_base_directory, temporary.path());

    setup.uninstall().unwrap_or_else(|error| {
        panic!(
            "explicit setup cleanup: {error}; workspace ACL before descendant: {workspace_acl_before_descendant}; workspace raw DACL before descendant: {workspace_raw_dacl_before_descendant}; workspace raw ACL before descendant: {workspace_raw_acl_before_descendant}; denied-read progress ACL before descendant: {access_progress_acl_before_descendant}; denied-read progress raw ACL before descendant: {access_progress_raw_acl_before_descendant}; filesystem authorities before descendant: {filesystem_authorities_before_descendant}"
        )
    });
    cleanup.armed = false;
    assert_eq!(volume_dacl::Snapshot::read(volume), original_acl);
    assert!(
        !protected.exists(),
        "uninstall removed exact materialized path"
    );
    assert!(matches!(
        setup.status().expect("status after cleanup"),
        WindowsSetupStatus::Missing { .. }
    ));
}

#[test]
fn different_setup_roots_for_one_owner_fail_closed_before_global_reconciliation() {
    let _setup_test_guard = setup_test_lock();
    let temporary = tempfile::tempdir().expect("temporary directory");
    let first_base = temporary.path().join("first-state");
    let second_base = temporary.path().join("second-state");
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup"));
    let runner = PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-command-runner"));
    let first_config = test_setup_config()
        .with_state_directory(&first_base)
        .expect("first state directory")
        .with_setup_helper_path(&helper)
        .expect("setup helper")
        .with_command_runner_path(&runner)
        .expect("command runner");
    let second_config = test_setup_config()
        .with_state_directory(&second_base)
        .expect("second state directory")
        .with_setup_helper_path(helper)
        .expect("setup helper")
        .with_command_runner_path(runner)
        .expect("command runner");
    let first = WindowsSetup::new(first_config);
    let second = WindowsSetup::new(second_config);

    first.install().expect("first owner setup");
    let error = second
        .install()
        .expect_err("a second owner setup root must be rejected");
    assert!(matches!(
        error,
        WindowsSetupError::OwnerSetupConflict { .. }
    ));
    assert!(matches!(
        first.status().expect("first setup remains verifiable"),
        WindowsSetupStatus::Ready(_)
    ));

    // A crashed or externally interrupted setup can leave only the protected
    // owner binding behind after its temporary root has disappeared. The next
    // setup may recover that stale binding, but must still reject a different
    // root while the original root exists.
    let abandoned_root = first
        .state_directory()
        .expect("first setup state directory");
    drop(first);
    fs::remove_dir_all(&abandoned_root).expect("remove abandoned setup root");
    let recovered_config = test_setup_config()
        .with_state_directory(temporary.path().join("recovered-state"))
        .expect("recovered state directory")
        .with_setup_helper_path(PathBuf::from(env!("CARGO_BIN_EXE_cageforge-windows-setup")))
        .expect("setup helper")
        .with_command_runner_path(PathBuf::from(env!(
            "CARGO_BIN_EXE_cageforge-windows-command-runner"
        )))
        .expect("command runner");
    let recovered = WindowsSetup::new(recovered_config);
    recovered
        .install()
        .expect("stale missing owner root is recoverable");
    recovered.uninstall().expect("recovered setup cleanup");
}

#[test]
fn absent_setup_is_reported_without_creating_host_state() {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let config = WindowsSetupConfig::new()
        .with_state_directory(temporary.path())
        .expect("absolute state directory");
    let setup = WindowsSetup::new(config);
    let state_directory = setup.state_directory().expect("resolved state directory");

    assert!(matches!(
        setup.maintenance(),
        Err(WindowsSetupError::Missing { path }) if path == state_directory.join("setup.json")
    ));
    assert!(!state_directory.exists());
    assert_eq!(
        setup.status().expect("setup status"),
        WindowsSetupStatus::Missing {
            marker_path: state_directory.join("setup.json"),
        }
    );
    assert!(!state_directory.exists());
    assert!(matches!(
        setup.verify(),
        Err(WindowsSetupError::Missing { path }) if path == state_directory.join("setup.json")
    ));
    assert!(!state_directory.exists());
    setup
        .uninstall()
        .expect("uninstalling absent setup is a no-op");
    assert!(!state_directory.exists());
}

#[test]
fn requiring_ready_status_preserves_missing_and_stale_errors() {
    let marker_path = PathBuf::from("setup.json");
    let missing = WindowsSetupStatus::Missing {
        marker_path: marker_path.clone(),
    };
    assert!(matches!(
        WindowsSetupDetails::try_from(missing),
        Err(WindowsSetupError::Missing { path }) if path == marker_path
    ));
    let stale = WindowsSetupStatus::Stale {
        marker_path,
        reason: WindowsSetupStaleReason::AccountIdentity,
    };
    assert!(matches!(
        WindowsSetupDetails::try_from(stale),
        Err(WindowsSetupError::AccountIdentityMismatch)
    ));
}

#[test]
fn backend_requires_verified_setup_without_creating_host_state() {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let setup = WindowsSetupConfig::new()
        .with_state_directory(temporary.path())
        .expect("absolute state directory");
    let state_directory = WindowsSetup::new(setup.clone())
        .state_directory()
        .expect("resolved state directory");

    let error = WindowsBackend::new(
        WindowsBackendConfig::new()
            .with_backend(cageforge_policy::WindowsBackendMode::Acl)
            .with_setup(setup),
    )
    .expect_err("missing setup must reject backend construction");

    assert!(matches!(
        error,
        WindowsBackendError::Setup(WindowsSetupError::Missing { path })
            if path == state_directory.join("setup.json")
    ));
    assert!(!state_directory.exists());
}

#[test]
#[ignore = "requires a Windows host without processmodel.dll"]
fn missing_process_security_environment_rejects_network_before_launch() {
    for _ in 0..2 {
        with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, workspace| {
            let state = backend
                .setup()
                .expect("ACL setup")
                .state_directory()
                .join("capabilities.db");
            let before = fs::read(&state).unwrap();
            for network in [NetworkPolicy::unrestricted(), allowed_loopback_policy()] {
                let (command, effective, context) = request_with_environment(
                    workspace,
                    network,
                    CommandSpec::new("cmd.exe").unwrap(),
                    EnvironmentSpec::inherit_core(),
                );
                let result = backend.prepare(BackendRequest::new(&command, &effective), &context);
                assert!(
                    matches!(
                        result,
                        Err(WindowsBackendError::PsecUnavailable {
                            operation: "load processmodel.dll",
                            native_code: windows_sys::Win32::Foundation::ERROR_MOD_NOT_FOUND,
                        })
                    ),
                    "expected missing system PSEC at prepare: {:?}",
                    result.err()
                );
            }
            assert_eq!(fs::read(state).unwrap(), before);
        });
    }
}

fn assert_deferred(setup: &WindowsSetup) {
    let mut progress = Vec::new();
    let report = setup
        .uninstall_with_progress(|event| {
            assert!(event.completed <= event.total);
            progress.push(event);
        })
        .expect("file conflicts must not retain the installation");
    assert!(report.unresolved > 0);
    assert!(progress.iter().any(|event| event.total > 0));
    assert!(matches!(
        setup.status().unwrap(),
        WindowsSetupStatus::Missing { .. }
    ));
    let path = setup.state_directory().unwrap();
    assert!(!path.join("capabilities.db").exists());
    assert!(!path.join("credentials.json.dpapi").exists());
    assert!(!path.join("maintenance.toml").exists());
    assert!(!path.join("bin").exists());
    assert!(fs::read_dir(&path).unwrap().any(|entry| {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        name.starts_with("recovery-") && name.ends_with(".db")
    }));
}

fn assert_recovered(setup: &WindowsSetup) {
    let report = setup.uninstall().expect("retry retained records");
    assert_eq!(report.unresolved, 0);
    assert!(!setup.state_directory().unwrap().exists());
    assert_eq!(setup.uninstall().unwrap(), Default::default());
}

#[test]
fn uninstall_preserves_setup_until_the_runner_and_manifest_are_released() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, _, setup| {
        let installed = setup.verify().unwrap();
        let blocked = || {
            assert!(matches!(
                setup.uninstall(),
                Err(WindowsSetupError::ActiveSandboxes)
            ));
            assert_eq!(setup.verify().unwrap(), installed);
        };
        // A live backend without a child holds the runner and manifest.
        blocked();
        drop(backend);

        // If only the second file is busy, release the first without deleting it.
        let manifest = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(installed.state_directory().join("bin/runner-manifest.json"))
            .unwrap();
        blocked();
        drop(manifest);
        // The fixture now retries uninstall and requires success.
    });
}

#[test]
fn uninstall_requires_both_protected_directory_and_marker_to_be_gone() {
    let workspace = tempfile::tempdir().unwrap();
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        let root = workspace.path();
        let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
        let cmd = CommandSpec::new(shell)
            .unwrap()
            .with_args(["/d", "/c", "exit 0"])
            .unwrap();
        let (command, effective, context) =
            restricted_request_with_environment(root, cmd, EnvironmentSpec::inherit_core());
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &context)
            .unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        assert!(child.wait().unwrap().success());
        drop(child);
        drop(backend);

        let protected = root.join(".cageforge-test-protected");
        let marker = protected.join(".cageforge-materialized-path");
        let moved = temp.join("retained-marker");
        let blocked = || {
            assert_deferred(setup);
        };
        fs::rename(&marker, &moved).unwrap();
        blocked();
        assert!(protected.is_dir());
        fs::remove_dir(&protected).unwrap();
        blocked();
        assert!(moved.is_file());
        fs::remove_file(&moved).unwrap();

        // A private temp lease removes its entire tree before uninstall.
        workspace.close().unwrap();
        assert_recovered(setup);
        assert!(matches!(
            setup.status().unwrap(),
            WindowsSetupStatus::Missing { .. }
        ));
    });
}

#[test]
fn uninstall_distinguishes_deleted_files_from_live_ids_and_replacements() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let subtree = root.join("temporary");
    fs::create_dir(&subtree).unwrap();
    let file = subtree.join("managed.txt");
    let survivor = root.join("kept.txt");
    fs::write(&file, b"temporary").unwrap();
    fs::write(&survivor, b"kept").unwrap();
    let before = volume_dacl::Snapshot::read(&survivor);
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
        let cmd = CommandSpec::new(shell)
            .unwrap()
            .with_args(["/d", "/c", "exit 0"])
            .unwrap();
        let (command, effective, context) =
            restricted_request_with_environment(root, cmd, EnvironmentSpec::inherit_core());
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &context)
            .unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        assert!(child.wait().unwrap().success());
        drop(child);
        drop(backend);

        let moved = temp.join("moved.txt");
        let link = temp.join("other-link.txt");
        let managed = volume_dacl::Snapshot::read(&file);
        let blocked = || {
            assert_deferred(setup);
        };
        fs::rename(&file, &moved).unwrap();
        blocked();
        assert_eq!(volume_dacl::Snapshot::read(&moved), managed);
        fs::write(&file, b"replacement").unwrap();
        let replacement = volume_dacl::Snapshot::read(&file);
        blocked();
        assert_eq!(volume_dacl::Snapshot::read(&file), replacement);
        assert_eq!(fs::read(&file).unwrap(), b"replacement");
        fs::remove_file(&file).unwrap();
        fs::hard_link(&moved, &link).unwrap();
        fs::remove_file(&moved).unwrap();
        blocked();
        assert_eq!(volume_dacl::Snapshot::read(&link), managed);
        fs::remove_file(link).unwrap();
        let recovered = setup.prune_recovery(false, false).unwrap();
        assert_eq!(recovered.unresolved, 0);
        assert!(recovered.restored > 0);
        assert_recovered(setup);
        // The fixture repeats uninstall after this callback.
    });
    assert_eq!(volume_dacl::Snapshot::read(&survivor), before);
    assert_eq!(fs::read(&survivor).unwrap(), b"kept");
    assert!(!file.exists());
}

#[allow(unsafe_code)]
fn profile_registered(sid: &str) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegOpenKeyExW,
    };
    let key: Vec<_> = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut handle = std::ptr::null_mut();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return false;
    }
    assert_eq!(result, ERROR_SUCCESS);
    unsafe { RegCloseKey(handle) };
    true
}

fn set_cache_owner(paths: &[&Path]) {
    // Elevated runners may default to Administrators ownership. Only the
    // cache fixtures should be owned by the setup user.
    let output = Command::new(POWERSHELL_COMMAND)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
            foreach ($path in ($env:CACHE_ITEMS -split ';')) {
                $item = Get-Item -LiteralPath $path
                $acl = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner)
                $acl.SetOwner($owner)
                $item.SetAccessControl($acl)
            }
        "#,
        ])
        .env("CACHE_ITEMS", std::env::join_paths(paths).unwrap())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_cache_once(backend: WindowsBackend, workspace: &Path, root: &Path) {
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        FilesystemRule::new(PathSelector::absolute(root).unwrap(), Access::Read),
    ]);
    let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    let (command, effective, context) = request_with_filesystem_environment(
        workspace,
        filesystem,
        NetworkPolicy::disabled()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .unwrap(),
        CommandSpec::new(shell)
            .unwrap()
            .with_args(["/d", "/c", "exit 0"])
            .unwrap(),
        EnvironmentSpec::inherit_core(),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .unwrap();
    let mut child = backend.spawn(prepared).unwrap();
    assert!(child.wait().unwrap().success());
    drop(child);
    drop(backend);
}

#[test]
fn uninstall_retry_does_not_adopt_old_permissions_or_discard_a_live_database() {
    use cageforge_windows::WindowsSetupTarget;
    let workspace = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let file = cache.path().join("index");
    fs::write(&file, b"old cache").unwrap();
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        read_cache_once(backend, workspace.path(), cache.path());
        let old = setup.verify().unwrap();
        let moved = temp.join("not-in-the-cache");
        fs::rename(&file, &moved).unwrap();
        let permissions = volume_dacl::Snapshot::read(&moved);
        let path = setup.state_directory().unwrap();
        // A file left in bin interrupts teardown after machine resources
        // have been removed but before the old journal can be retired.
        let settings = path.join("maintenance.toml");
        let edits = b"[acl.cleanup]\nenabled = false\n";
        fs::write(&settings, edits).unwrap();
        let extra = path.join("bin").join("unrelated.txt");
        fs::write(&extra, b"leave intact").unwrap();
        assert!(setup.uninstall().is_err());
        assert_eq!(fs::read(&extra).unwrap(), b"leave intact");
        assert_eq!(fs::read(&settings).unwrap(), edits);
        assert!(setup.install_for(WindowsSetupTarget::Acl).is_err());
        fs::remove_file(&extra).unwrap();
        assert_deferred(setup);

        let archive = fs::read_dir(&path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "db"))
            .unwrap();
        let before = fs::read(&archive).unwrap();
        let preview = setup.prune_recovery(false, true).unwrap();
        assert!(preview.unresolved > 0);
        assert_eq!(preview.restored, 0);
        assert_eq!(setup.prune_recovery(true, true).unwrap(), preview);
        assert_eq!(fs::read(&archive).unwrap(), before);
        assert!(!archive.with_extension("db-journal").exists());
        let fresh = setup.install_for(WindowsSetupTarget::Acl).unwrap();
        assert_ne!(
            old.accounts().unwrap().group_sid(),
            fresh.accounts().unwrap().group_sid()
        );
        let active = path.join("capabilities.db");
        let live = fs::read(&active).unwrap();
        assert_ne!(live, before);
        assert_eq!(setup.stats().unwrap().objects, 0);
        let retried = setup.prune_recovery(false, false).unwrap();
        assert!(retried.unresolved > 0);
        let discarded = setup.prune_recovery(true, false).unwrap();
        assert_eq!(discarded.restored, retried.unresolved);
        assert_eq!(discarded.unresolved, 0);
        assert!(!archive.exists());
        assert!(!archive.with_extension("db-journal").exists());
        assert_eq!(fs::read(active).unwrap(), live);
        assert_eq!(fs::read(&moved).unwrap(), b"old cache");
        assert_eq!(volume_dacl::Snapshot::read(&moved), permissions);
        assert_eq!(
            setup.prune_recovery(true, false).unwrap(),
            Default::default()
        );
        assert_eq!(
            setup.verify().unwrap().accounts().unwrap().group_sid(),
            fresh.accounts().unwrap().group_sid()
        );
        assert_recovered(setup);
    });
}

#[test]
fn uninstall_leaves_a_recreated_private_ntfs_tree_untouched() {
    let workspace = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = cache.path().join("cache");
    let file = root.join("index");
    fs::create_dir(&root).unwrap();
    fs::write(&file, b"old").unwrap();
    set_cache_owner(&[&root, &file]);
    let original = volume_dacl::Snapshot::read(&file);
    let initial_root = volume_dacl::Snapshot::read(&root);
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        read_cache_once(backend, workspace.path(), &root);
        assert_ne!(volume_dacl::Snapshot::read(&file), original);
        assert_ne!(volume_dacl::Snapshot::read(&root), initial_root);
        let moved = temp.join("still-live");
        fs::rename(&root, &moved).unwrap();
        // A previous uninstall saw one replacement. A cache refresh can
        // replace it again before a newer CLI resumes the old installation.
        fs::create_dir(&root).unwrap();
        fs::write(&file, b"intermediate").unwrap();
        set_cache_owner(&[&root, &file]);
        let intermediate = volume_dacl::Snapshot::read(&file);
        assert_deferred(setup);
        assert_eq!(volume_dacl::Snapshot::read(&file), intermediate);
        assert_eq!(fs::read(&file).unwrap(), b"intermediate");
        fs::remove_file(&file).unwrap();
        fs::remove_dir(&root).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(&file, b"new").unwrap();
        set_cache_owner(&[&root, &file]);
        let replacement = volume_dacl::Snapshot::read(&file);
        let directory = volume_dacl::Snapshot::read(&root);
        let unchanged = || {
            assert_eq!(fs::read(&file).unwrap(), b"new");
            assert_eq!(volume_dacl::Snapshot::read(&file), replacement);
            assert_eq!(volume_dacl::Snapshot::read(&root), directory);
        };
        let blocked = || {
            assert_deferred(setup);
            unchanged();
        };
        blocked(); // The old file and its directory still exist under another name.
        fs::remove_file(moved.join("index")).unwrap();
        blocked(); // The old directory alone still exists.
        fs::remove_dir(moved).unwrap();
        let link = temp.join("other-link");
        fs::hard_link(&file, &link).unwrap();
        blocked();
        fs::remove_file(link).unwrap();
        assert_recovered(setup);
        unchanged();
        assert!(matches!(
            setup.status().unwrap(),
            WindowsSetupStatus::Missing { .. }
        ));
    });
}

#[test]
fn uninstall_does_not_propagate_the_parent_acl_into_a_replaced_cache() {
    let workspace = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let cache = root.join("cache");
    let file = cache.join("index");
    fs::create_dir(&cache).unwrap();
    fs::write(&file, b"old").unwrap();
    set_cache_owner(&[root, &cache, &file]);
    let original = volume_dacl::Snapshot::read(root);
    let staging = tempfile::tempdir().unwrap();
    let private = staging.path().join("new");
    // Model a cache built elsewhere with a private, unprotected DACL. Moving
    // the tree on the same volume preserves the explicit permissions.
    let output = Command::new(POWERSHELL_COMMAND)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $base = Get-Item -LiteralPath $env:STAGING
            $acl = $base.GetAccessControl()
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $owner, 'FullControl', 'None', 'None', 'Allow'))
            $base.SetAccessControl($acl)
            $dir = [IO.Directory]::CreateDirectory((Join-Path $base.FullName 'new'))
            $index = Join-Path $dir.FullName 'index'
            [IO.File]::WriteAllText($index, 'new')
            foreach ($path in $index, $dir.FullName) {
                $item = Get-Item -LiteralPath $path
                $acl = $item.GetAccessControl()
                foreach ($ace in $acl.Access) { $acl.RemoveAccessRuleSpecific($ace) }
                foreach ($s in $owner.Value, 'S-1-5-18', 'S-1-5-32-544') {
                    $sid = [Security.Principal.SecurityIdentifier]::new($s)
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $sid, 'FullControl', 'None', 'None', 'Allow'))
                }
                $acl.SetOwner($owner)
                $item.SetAccessControl($acl)
                if ($item.GetAccessControl().AreAccessRulesProtected) {throw 'protected fixture'}
            }
        "#,
        ])
        .env("STAGING", staging.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, _, setup| {
        read_cache_once(backend, workspace.path(), root);
        assert_ne!(volume_dacl::Snapshot::read(root), original);
        fs::remove_dir_all(&cache).unwrap();
        fs::rename(&private, &cache).unwrap();
        let directory = volume_dacl::Snapshot::read(&cache);
        let replacement = volume_dacl::Snapshot::read(&file);
        let check = || {
            assert_eq!(volume_dacl::Snapshot::read(&cache), directory);
            assert_eq!(volume_dacl::Snapshot::read(&file), replacement);
            assert_eq!(fs::read(&file).unwrap(), b"new");
        };
        let inherited = root.join("late");
        fs::write(&inherited, b"late").unwrap();
        assert_deferred(setup);
        check();
        fs::remove_file(inherited).unwrap();
        assert_recovered(setup);
        assert_eq!(volume_dacl::Snapshot::read(root), original);
        check();
    });
}

#[test]
fn uninstall_revokes_only_copied_reads_on_a_recreated_ntfs_file() {
    let workspace = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let root = resources.path();
    let file = root.join("the-real-index");
    fs::write(&file, b"old").unwrap();
    let sibling = root.join("z-last");
    fs::write(&sibling, b"keep").unwrap();
    let staging = tempfile::tempdir().unwrap();
    let replacement = staging.path().join("new");
    fs::write(&replacement, b"new").unwrap();
    set_cache_owner(&[root, &file, &replacement]);
    let original = volume_dacl::Snapshot::read(&file);
    let parent = volume_dacl::Snapshot::read(root);
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        read_cache_once(backend, workspace.path(), root);
        let WindowsSetupStatus::Ready(details) = setup.status().unwrap() else {
            panic!("the setup should be ready after a successful launch");
        };
        let offline_sid = details.accounts().unwrap().offline_sid();
        assert!(profile_registered(offline_sid));
        let managed = volume_dacl::Snapshot::read(&file);
        assert_ne!(managed, original);
        let backup = temp.join("backup");
        let output = Command::new(POWERSHELL_COMMAND)
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; [IO.File]::Replace($env:SOURCE_FILE,$env:DEST_FILE,$env:BACKUP_FILE)"])
            .env("SOURCE_FILE", &replacement)
            .env("DEST_FILE", &file)
            .env("BACKUP_FILE", &backup)
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        let blocked = || {
            assert_deferred(setup);
            assert_eq!(volume_dacl::Snapshot::read(&file), managed);
            assert_eq!(fs::read(&file).unwrap(), b"new");
        };
        blocked();
        assert_eq!(volume_dacl::Snapshot::read(&backup), managed);
        let alias = temp.join("alias");
        fs::hard_link(&file, &alias).unwrap();
        fs::remove_file(backup).unwrap();
        blocked();
        fs::remove_file(alias).unwrap();

        // Even after deletion, an unrelated file at this path must survive.
        fs::rename(&file, &replacement).unwrap();
        fs::write(&file, b"unrelated").unwrap();
        let unrelated = volume_dacl::Snapshot::read(&file);
        assert_deferred(setup);
        assert_eq!(volume_dacl::Snapshot::read(&file), unrelated);
        assert_eq!(fs::read(&file).unwrap(), b"unrelated");
        fs::remove_file(&file).unwrap();
        fs::rename(&replacement, &file).unwrap();

        // Force a later failure before checkpointing. The completed
        // revocation must replay without adopting or rewriting the new ID.
        let moved = temp.join("moved");
        fs::rename(&sibling, &moved).unwrap();
        assert_deferred(setup);
        let expected = original.into_protected();
        assert_eq!(volume_dacl::Snapshot::read(&file), expected);
        assert!(
            !profile_registered(offline_sid),
            "deferred permissions retained a profile"
        );
        fs::rename(&moved, &sibling).unwrap();
        assert_recovered(setup);
        assert!(!profile_registered(offline_sid));
        assert_eq!(volume_dacl::Snapshot::read(&file), expected);
        assert_eq!(fs::read(sibling).unwrap(), b"keep");
        assert_eq!(volume_dacl::Snapshot::read(root), parent);
        assert_eq!(fs::read(&file).unwrap(), b"new");
    });
}

#[test]
fn existing_read_only_subtrees_preserve_reads_and_nested_denials() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    let inputs = [r"ro\job.log", r".git\job.log", r"ro\hidden\job.log"];
    for path in inputs {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"ready\r\n").unwrap();
    }
    let before = inputs.map(|path| volume_dacl::Snapshot::read(&root.join(path)));
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, _| {
        let run = |script: &str| {
            let filesystem = FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
                    .with_read_only_subpath(PathSelector::workspace("ro").unwrap())
                    .unwrap(),
                FilesystemRule::new(PathSelector::workspace("ro/hidden").unwrap(), Access::Deny),
            ]);
            let cmd = CommandSpec::new(&shell)
                .unwrap()
                .with_args(["/d", "/c", script])
                .unwrap();
            let (command, effective, context) = request_with_filesystem_environment(
                root,
                filesystem,
                NetworkPolicy::disabled()
                    .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
                    .unwrap(),
                cmd,
                EnvironmentSpec::inherit_core(),
            );
            let prepared = backend
                .prepare(BackendRequest::new(&command, &effective), &context)
                .unwrap();
            backend.spawn(prepared).unwrap().wait().unwrap().success()
        };
        // Establish both boundaries before creating the inherited files.
        assert!(run("type ro\\job.log > result.txt"));
        for subdir in [r"ro\deep", r"ro\hidden\deep"] {
            let directory = root.join(subdir);
            fs::create_dir(&directory).unwrap();
            for i in 0..96 {
                fs::write(directory.join(format!("{i:02}.txt")), b"inherited\r\n").unwrap();
            }
        }
        assert!(run(r"type ro\deep\95.txt > result.txt"));
        assert_eq!(fs::read(root.join("result.txt")).unwrap(), b"inherited\r\n");
        assert!(!run(r"echo changed >> ro\deep\95.txt"));
        assert!(!run(r"type ro\hidden\deep\95.txt > result.txt"));
        assert!(fs::read(root.join("result.txt")).unwrap().is_empty());
        for path in inputs {
            fs::write(root.join("result.txt"), b"").unwrap();
            let readable = run(&format!("type {path} > result.txt"));
            assert_eq!(readable, path != inputs[2], "{path}");
            let bytes = fs::read(root.join("result.txt")).unwrap();
            assert_eq!(
                bytes,
                if readable {
                    b"ready\r\n".as_slice()
                } else {
                    b""
                }
            );
            assert!(!run(&format!("echo changed >> {path}")), "{path}");
            assert_eq!(fs::read(root.join(path)).unwrap(), b"ready\r\n");
        }
    });
    assert_eq!(
        inputs.map(|path| volume_dacl::Snapshot::read(&root.join(path))),
        before
    );
}

#[test]
fn repeated_acl_walk_preserves_the_checkpoint_and_child_access() {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessIoCounters, GetProcessTimes, IO_COUNTERS,
    };

    #[allow(unsafe_code)]
    fn process_usage() -> (IO_COUNTERS, u64) {
        let mut counters = IO_COUNTERS::default();
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let process = unsafe { GetCurrentProcess() };
        assert_ne!(
            unsafe { GetProcessIoCounters(process, &raw mut counters) },
            0
        );
        assert_ne!(
            unsafe {
                GetProcessTimes(
                    process,
                    &raw mut created,
                    &raw mut exited,
                    &raw mut kernel,
                    &raw mut user,
                )
            },
            0
        );
        let ticks =
            |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        (counters, (ticks(kernel) + ticks(user)) / 10)
    }

    let workspace = tempfile::tempdir().unwrap();
    let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    let mut originals = Vec::new();
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, _| {
        let checkpoint = backend
            .setup()
            .expect("ACL setup")
            .state_directory()
            .join("capabilities.db");
        for files in [0, 100, 1000] {
            let root = workspace.path().join(format!("tree-{files}"));
            fs::create_dir(&root).unwrap();
            for i in 0..files {
                fs::write(root.join(format!("data-{i:04}.txt")), b"fixture").unwrap();
            }
            let input = root.join("job.log");
            let output = root.join("result.txt");
            fs::write(&input, b"ready\r\n").unwrap();
            fs::write(&output, b"").unwrap();
            originals.push((input.clone(), volume_dacl::Snapshot::read(&input)));
            let launch = |phase: &str, source: &str, expected: &[u8]| {
                let cmd = CommandSpec::new(&shell)
                    .unwrap()
                    .with_args(["/d", "/c", &format!("type {source} > result.txt")])
                    .unwrap();
                let (command, effective, context) = restricted_request_with_environment(
                    &root,
                    cmd,
                    EnvironmentSpec::inherit_core(),
                );
                fs::write(&output, b"empty").unwrap();
                let (before, cpu_before) = process_usage();
                let start = Instant::now();
                let prepared = backend
                    .prepare(BackendRequest::new(&command, &effective), &context)
                    .unwrap();
                let mut child = backend.spawn(prepared).unwrap();
                let elapsed = start.elapsed();
                let (after, cpu_after) = process_usage();
                assert!(child.wait().unwrap().success());
                assert_eq!(fs::read(&output).unwrap(), expected);
                drop(child);
                let snapshot = checkpoint::walk(&checkpoint);
                // Process totals include setup traffic. Checkpoint size is measured separately.
                writeln!(
                    io::stderr().lock(),
                    concat!(
                        "ACL walk files={} phase={} spawn_us={} process_read_bytes={} ",
                        "process_write_bytes={} other_ops={} snapshot_bytes={} managed={} ",
                        "process_write_ops={} cpu_us={}"
                    ),
                    files,
                    phase,
                    elapsed.as_micros(),
                    after.ReadTransferCount - before.ReadTransferCount,
                    after.WriteTransferCount - before.WriteTransferCount,
                    after.OtherOperationCount - before.OtherOperationCount,
                    snapshot.bytes.len(),
                    snapshot.count(),
                    after.WriteOperationCount - before.WriteOperationCount,
                    cpu_after - cpu_before,
                )
                .unwrap();
                snapshot
            };
            // The authority digest includes absence of protected targets. Creating
            // them changes the next plan, even when the declarations are identical.
            let protected = [root.join(".git"), root.join(".cageforge-test-protected")];
            if files == 0 {
                assert!(protected.iter().all(|path| !path.exists()));
                launch("materialize", "job.log", b"ready\r\n");
                assert!(protected.iter().all(|path| path.is_dir()));
            } else {
                for path in protected {
                    fs::create_dir(path).unwrap();
                }
            }
            let mut first = launch("first", "job.log", b"ready\r\n");
            if files == 100 {
                checkpoint::age_activity(&checkpoint);
                let aged = checkpoint::walk(&checkpoint);
                assert!(aged.managed == first.managed);
                first = aged;
            }
            let repeated = launch("repeat", "job.log", b"ready\r\n");
            repeated.assert_unchanged(&first);
            if files == 100 {
                assert!(repeated.last_activity() > first.last_activity());
            }
            if files == 0 {
                // Files created after the boundary inherit its ACL. Exercise the
                // batch and the long-name fallback without timing assertions.
                for i in 0..1024 {
                    fs::write(root.join(format!("later-{i}.txt")), b"inherited\r\n").unwrap();
                }
                fs::write(root.join("long~name.txt"), b"fallback\r\n").unwrap();
                let between = "later-401-Café-Пример.txt";
                fs::write(root.join(between), b"between\r\n").unwrap();
                let inherited = launch("inherited", "later-512.txt", b"inherited\r\n");
                launch("fallback", "long~name.txt", b"fallback\r\n").assert_unchanged(&inherited);

                // A single deeper file precedes the long run of direct
                // children in plan order, including both repairs below.
                let nested = root.join("z");
                fs::create_dir(&nested).unwrap();
                fs::write(nested.join("one.txt"), b"one\r\n").unwrap();
                let with_nested = launch("nested", r"z\one.txt", b"one\r\n");
                launch("after_nested", "later-512.txt", b"inherited\r\n")
                    .assert_unchanged(&with_nested);

                // A separate managed ancestor must supply the inherited
                // permissions for each file in this deeper sibling batch.
                let deep = nested.join("Café-Пример");
                fs::create_dir(&deep).unwrap();
                for i in 0..128 {
                    fs::write(deep.join(format!("leaf-{i:03}.txt")), b"deep\r\n").unwrap();
                }
                let leaf = r"z\Café-Пример\leaf-127.txt";
                let deep_state = launch("nested_batch", leaf, b"deep\r\n");
                launch("repeat_nested_batch", leaf, b"deep\r\n").assert_unchanged(&deep_state);
                // Mix serial and batched subdirectories in the same plan.
                for n in [7, 8, 9] {
                    let group = nested.join(format!("group-{n}"));
                    fs::create_dir(&group).unwrap();
                    for i in 0..n {
                        fs::write(group.join(format!("{i}.txt")), b"short\r\n").unwrap();
                    }
                }
                let short = r"z\group-8\7.txt";
                let short_state = launch("short_groups", short, b"short\r\n");
                launch("repeat_short_groups", short, b"short\r\n").assert_unchanged(&short_state);

                // Interrupt a short nested batch and a long direct group.
                // A retry must preserve all three repairs and their originals.
                let private = [
                    "later-205-private.txt",
                    "later-870-private.txt",
                    r"z\group-9\4-private.txt",
                ];
                for name in private {
                    let file = root.join(name);
                    fs::write(&file, format!("{name}\r\n")).unwrap();
                    let status = Command::new(shell.with_file_name("icacls.exe"))
                        .arg(&file)
                        .args(["/inheritance:r", "/grant:r"])
                        .arg(format!(
                            "*{}:F",
                            backend.setup().expect("ACL setup").owner_sid()
                        ))
                        .arg("*S-1-5-18:F")
                        .status()
                        .unwrap();
                    assert!(status.success());
                    originals.push((file.clone(), volume_dacl::Snapshot::read(&file)));
                }
                let repaired = launch("repair", private[0], b"later-205-private.txt\r\n");
                assert!(repaired.managed != inherited.managed);
                assert!(repaired.managed != with_nested.managed);
                assert!(repaired.managed != short_state.managed);
                launch("resume", private[1], b"later-870-private.txt\r\n")
                    .assert_unchanged(&repaired);
                let expected = format!("{}\r\n", private[2]);
                launch("nested_repair", private[2], expected.as_bytes())
                    .assert_unchanged(&repaired);
                // The interrupted batch also contained an inherited Unicode
                // sibling between repairs. Its read must not rewrite state.
                launch("between", between, b"between\r\n").assert_unchanged(&repaired);
                launch("after_repair", "long~name.txt", b"fallback\r\n")
                    .assert_unchanged(&repaired);
            }
            if files == 1000 {
                for _ in 0..2 {
                    launch("repeat", "job.log", b"ready\r\n").assert_unchanged(&first);
                }
                fs::write(&input, b"changed\r\n").unwrap();
                launch("content", "job.log", b"changed\r\n").assert_unchanged(&first);
                fs::write(root.join("added.log"), b"added\r\n").unwrap();
                let changed = launch("added", "added.log", b"added\r\n");
                launch("after_add", "added.log", b"added\r\n").assert_unchanged(&changed);
            }
        }
    });
    for (path, original) in originals {
        assert_eq!(volume_dacl::Snapshot::read(&path), original);
    }
}

#[test]
fn project_prune_preserves_other_readers_and_excludes_idle_sessions() {
    use cageforge_backend_api::PreparedExecution as _;
    let writer = tempfile::tempdir().unwrap();
    let reader = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    let sample = shared.path().join("shared.txt");
    fs::write(&sample, b"original").unwrap();
    let old = volume_dacl::Snapshot::read(&sample);
    for workspace in [writer.path(), reader.path()] {
        fs::copy(
            env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
            workspace.join("probe.exe"),
        )
        .unwrap();
    }
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, _, setup| {
        let lease = backend.session_instance().unwrap().unwrap();
        let second = backend.session_instance().unwrap().unwrap();
        for dry in [true, false] {
            assert!(matches!(
                setup.prune(None, dry),
                Err(WindowsSetupError::ActiveSandboxes)
            ));
        }
        drop(lease);
        assert!(matches!(
            setup.prune(None, true),
            Err(WindowsSetupError::ActiveSandboxes)
        ));
        drop(second);
        let launch = |workspace: &Path, mode: Access, check: &str| {
            let fs = FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
                FilesystemRule::new(PathSelector::absolute(shared.path()).unwrap(), mode),
            ]);
            let net = NetworkPolicy::disabled()
                .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
                .unwrap();
            let cmd = CommandSpec::new(workspace.join("probe.exe"))
                .unwrap()
                .with_args([
                    std::ffi::OsStr::new("--project-access"),
                    sample.as_os_str(),
                    std::ffi::OsStr::new(check),
                ])
                .unwrap();
            let (command, effective, context) = request_with_filesystem_environment(
                workspace,
                fs,
                net,
                cmd,
                EnvironmentSpec::inherit_core(),
            );
            let prepared = backend
                .prepare(BackendRequest::new(&command, &effective), &context)
                .unwrap();
            let mut child = backend.spawn(prepared).unwrap();
            child.wait().unwrap().success()
        };
        assert!(launch(writer.path(), Access::ReadWrite, "append"));
        assert!(launch(reader.path(), Access::Read, "reader"));
        let stats = setup.stats().unwrap();
        assert_eq!(stats.projects.len(), 2);
        let id = &stats
            .projects
            .iter()
            .find(|p| p.root.file_name() == writer.path().file_name())
            .unwrap()
            .id;
        let checkpoint = backend
            .setup()
            .expect("ACL setup")
            .state_directory()
            .join("capabilities.db");
        let bytes = fs::read(&checkpoint).unwrap();
        let acl = volume_dacl::Snapshot::read(&sample);
        assert!(setup.prune(Some("unknown"), false).is_err());
        let preview = setup.prune(Some(id), true).unwrap();
        assert!(preview.shared > 0);
        assert_eq!(fs::read(&checkpoint).unwrap(), bytes);
        assert_eq!(volume_dacl::Snapshot::read(&sample), acl);
        assert_eq!(setup.prune(Some(id), false).unwrap(), preview);
        assert_eq!(setup.stats().unwrap().projects.len(), 1);
        assert!(launch(reader.path(), Access::Read, "reader"));
        let contents = fs::read(&sample).unwrap();
        setup.prune(None, false).unwrap();
        let stats = setup.stats().unwrap();
        assert!(stats.projects.is_empty());
        assert_eq!(stats.objects, 0);
        assert_eq!(volume_dacl::Snapshot::read(&sample), old);
        assert_eq!(fs::read(&sample).unwrap(), contents);
        assert!(matches!(
            setup.status().unwrap(),
            WindowsSetupStatus::Ready(_)
        ));
    });
}

#[test]
fn session_commands_recheck_files_and_do_not_share_child_controls() {
    use cageforge_backend_api::PreparedExecution as _;
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let probe = root.join("probe.exe");
    fs::copy(env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"), &probe).unwrap();
    let nested = root.join("project").join("src");
    fs::create_dir_all(&nested).unwrap();
    let projects = (0..8)
        .map(|i| nested.join(format!("dir-{i}")))
        .collect::<Vec<_>>();
    for dir in &projects {
        fs::create_dir(dir).unwrap();
    }
    let input = nested.join("job.log");
    fs::write(&input, b"first\r\n").unwrap();
    let original = volume_dacl::Snapshot::read(&input);
    let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, _, setup| {
        let session = backend.session_instance().unwrap().unwrap();
        let filesystem = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        ]);
        let network = NetworkPolicy::disabled()
            .with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy)
            .unwrap();
        let execute = |program: &Path, args: [&str; 3]| {
            let cmd = CommandSpec::new(program).unwrap().with_args(args).unwrap();
            let (command, effective, context) = request_with_filesystem_environment(
                root,
                filesystem.clone(),
                network.clone(),
                cmd,
                EnvironmentSpec::inherit_core(),
            );
            session.launch(BackendRequest::new(&command, &effective), &context)
        };
        let exit = |line: &str| execute(&shell, ["/d", "/c", line]);
        // Check the relative path and exact bytes inside the child. A shell
        // redirection failure cannot prove that Windows denied an append.
        let check_read_only = |path: &str, expected: &[u8]| {
            let mut child = execute(&probe, ["--project-access", path, "read-only"]).unwrap();
            let status = child.wait().unwrap();
            let mut stdout = Vec::new();
            let mut stderr = String::new();
            child.stdout().unwrap().read_to_end(&mut stdout).unwrap();
            child.stderr().unwrap().read_to_string(&mut stderr).unwrap();
            assert!(
                status.success(),
                "read-only probe {path:?}: {status}, {stderr}"
            );
            assert_eq!(stdout, expected, "unexpected bytes from {path:?}");
        };
        let mut old = exit("exit 17").unwrap();
        assert_eq!(old.wait().unwrap().code(), Some(17));
        // These siblings inherit from a directory already in the journal.
        for index in 0..16 {
            fs::write(nested.join(format!("batch-{index:02}.log")), b"data").unwrap();
        }
        // Cross a serial calibration window, then interrupt a later group
        // with a file that does not inherit the directory's permissions.
        for dir in &projects {
            for i in 0..500 {
                fs::write(dir.join(format!("file-{i:03}.txt")), b"data").unwrap();
            }
        }
        let mut current = exit("exit 23").unwrap();
        drop(old);
        assert_eq!(current.wait().unwrap().code(), Some(23));
        drop(current);
        check_read_only(r"project\src\job.log", b"first\r\n");
        check_read_only(r"project\src\batch-15.log", b"data");
        let private = projects[6].join("file-255a.txt");
        fs::write(&private, b"private\r\n").unwrap();
        let status = Command::new(shell.with_file_name("icacls.exe"))
            .arg(&private)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!(
                "*{}:F",
                backend.setup().expect("ACL setup").owner_sid()
            ))
            .arg("*S-1-5-18:F")
            .status()
            .unwrap();
        assert!(status.success());
        check_read_only(r"project\src\dir-6\file-255a.txt", b"private\r\n");
        check_read_only(r"project\src\dir-7\file-499.txt", b"data");
        assert_eq!(fs::read(projects[7].join("file-499.txt")).unwrap(), b"data");
        assert_eq!(fs::read(&input).unwrap(), b"first\r\n");
        let saved = workspace.path().with_extension("previous");
        assert!(!saved.exists());
        fs::rename(&input, &saved).unwrap();
        fs::write(&input, b"replacement").unwrap();
        let rejected = exit("exit 0").is_err();
        fs::remove_file(&input).unwrap();
        fs::rename(&saved, &input).unwrap();
        assert!(rejected);
        assert!(exit("exit 0").unwrap().wait().unwrap().success());
        assert!(matches!(
            setup.prune(None, true),
            Err(WindowsSetupError::ActiveSandboxes)
        ));
        drop(session);
        assert!(setup.prune(None, true).is_ok());
    });
    assert_eq!(volume_dacl::Snapshot::read(&input), original);
}
