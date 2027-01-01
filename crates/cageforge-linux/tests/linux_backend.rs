// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "linux")]

#[path = "support/concurrent_file_grants.rs"]
mod concurrent_file_grants;

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use cageforge_backend_api::{
    BackendCapability, BackendDiagnostic, BackendRequest, ChildCompletion, SandboxBackend,
};
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec, StdioSpec};
use cageforge_config::Config;
use cageforge_linux::{
    BubblewrapFlag, BubblewrapOrigin, FilesystemLoweringError, HardeningHelperSource, LinuxBackend,
    LinuxBackendConfig, LinuxBackendConfigError, LinuxBackendError, LinuxHelperRuntimeFailureKind,
    LinuxHelperSetupFailureKind, NetworkCombinationError, SetupHandshakeError,
};
use cageforge_network_proxy::GatewayConfig;
use cageforge_permissions::PlatformId;
use cageforge_policy::{
    Access, DomainAccess, DomainMode, FilesystemPolicy, FilesystemRule, LocalIpcEndpoint,
    LocalNetworkAccess, NetworkPolicy, PathResolutionContext, PathSelector, SandboxPolicy,
    UnixSocketMode,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use command_fds::CommandFdExt;
use pretty_assertions::assert_eq;
use tempfile::TempDir;

const SYNTHETIC_FIXTURE_WORKSPACE: &str = "CAGEFORGE_SYNTHETIC_FIXTURE_WORKSPACE";
const SYNTHETIC_FIXTURE_READY: &str = "CAGEFORGE_SYNTHETIC_FIXTURE_READY";
const SYNTHETIC_FIXTURE_RELEASE: &str = "CAGEFORGE_SYNTHETIC_FIXTURE_RELEASE";
const COMMON_SECCOMP_FIXTURE: &str = "CAGEFORGE_COMMON_SECCOMP_FIXTURE";
const CORE_LIMIT_FIXTURE: &str = "CAGEFORGE_CORE_LIMIT_FIXTURE";
const FORK_EXEC_FIXTURE: &str = "CAGEFORGE_FORK_EXEC_FIXTURE";
const TRACER_GUARD_FIXTURE: &str = "CAGEFORGE_TRACER_GUARD_FIXTURE";
const TRACER_GUARD_DESCENDANT_FIXTURE: &str = "CAGEFORGE_TRACER_GUARD_DESCENDANT_FIXTURE";
const EXPECTED_TRACER_PID: &str = "CAGEFORGE_EXPECTED_TRACER_PID";
const CLONE_UNTRACED_FIXTURE: &str = "CAGEFORGE_CLONE_UNTRACED_FIXTURE";
const UNIX_SOCKET_BYPASS_TARGET: &str = "CAGEFORGE_UNIX_SOCKET_BYPASS_TARGET";
const DISABLED_NETWORK_UNIX_BYPASS_FIXTURE: &str = "CAGEFORGE_DISABLED_NETWORK_UNIX_BYPASS_FIXTURE";
const SYSV_SHARED_MEMORY_FIXTURE: &str = "CAGEFORGE_SYSV_SHARED_MEMORY_FIXTURE";
const SYSV_SHARED_MEMORY_ID: &str = "CAGEFORGE_SYSV_SHARED_MEMORY_ID";
const NAMESPACE_ROOT_CAPABILITY_FIXTURE: &str = "CAGEFORGE_NAMESPACE_ROOT_CAPABILITY_FIXTURE";
const KEYRING_FIXTURE: &str = "CAGEFORGE_KEYRING_FIXTURE";
const KEYRING_ID: &str = "CAGEFORGE_KEYRING_ID";
const SYSV_SHARED_MEMORY_SECRET: &[u8] = b"host-ipc-secret";
const KEYRING_SECRET: &[u8] = b"host-keyring-secret";
const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_READ: libc::c_long = 11;

struct SysvSharedMemory {
    identifier: libc::c_int,
}

struct SessionKey {
    identifier: libc::c_long,
}

struct SyntheticOwnerProcess(Option<std::process::Child>);

impl SysvSharedMemory {
    fn new() -> Self {
        #[allow(unsafe_code)]
        let identifier = unsafe {
            libc::shmget(
                libc::IPC_PRIVATE,
                SYSV_SHARED_MEMORY_SECRET.len(),
                libc::IPC_CREAT | libc::IPC_EXCL | 0o600,
            )
        };
        assert!(
            identifier >= 0,
            "create SysV shared memory: {}",
            io::Error::last_os_error()
        );
        let segment = Self { identifier };
        segment.write_secret();
        segment
    }

    fn identifier(&self) -> libc::c_int {
        self.identifier
    }

    fn write_secret(&self) {
        #[allow(unsafe_code)]
        let address = unsafe { libc::shmat(self.identifier, std::ptr::null(), 0) };
        assert_ne!(
            address,
            libc::MAP_FAILED,
            "attach host SysV shared memory: {}",
            io::Error::last_os_error()
        );
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::copy_nonoverlapping(
                SYSV_SHARED_MEMORY_SECRET.as_ptr(),
                address.cast(),
                SYSV_SHARED_MEMORY_SECRET.len(),
            );
        }
        #[allow(unsafe_code)]
        let result = unsafe { libc::shmdt(address) };
        assert_eq!(
            result,
            0,
            "detach host SysV shared memory: {}",
            io::Error::last_os_error()
        );
    }
}

impl Drop for SysvSharedMemory {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        unsafe {
            libc::shmctl(self.identifier, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
}

impl SessionKey {
    fn new() -> Self {
        #[allow(unsafe_code)]
        let identifier = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                c"user".as_ptr(),
                c"cageforge-keyring-fixture".as_ptr(),
                KEYRING_SECRET.as_ptr(),
                KEYRING_SECRET.len(),
                KEY_SPEC_SESSION_KEYRING,
            )
        };
        assert!(
            identifier >= 0,
            "create session key: {}",
            io::Error::last_os_error()
        );
        Self { identifier }
    }

    fn identifier(&self) -> libc::c_long {
        self.identifier
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_UNLINK,
                self.identifier,
                KEY_SPEC_SESSION_KEYRING,
            );
        }
    }
}

impl Drop for SyntheticOwnerProcess {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn backend_can_be_shared_through_arc_between_threads() {
    assert_send_sync::<Arc<LinuxBackend>>();
}

fn backend() -> LinuxBackend {
    LinuxBackend::new(test_backend_config())
        .expect("Linux CI requires usable Bubblewrap and hardening helper")
}

fn test_backend_config() -> LinuxBackendConfig {
    let config = LinuxBackendConfig::new()
        .with_hardening_helper_path(env!("CARGO_BIN_EXE_cageforge-linux-helper"));
    #[cfg(feature = "bundled-bubblewrap")]
    let config = config.with_bundled_bubblewrap();
    match std::env::var_os("CAGEFORGE_BWRAP_TEST_RESOURCE_DIR") {
        Some(path) => config
            .with_resource_directory(path)
            .with_bundled_bubblewrap(),
        None => config,
    }
}

fn context(workspace: &Path) -> PathResolutionContext {
    let mut context = PathResolutionContext::new()
        .with_root(PathBuf::from("/"))
        .expect("root")
        .with_workspace_root(workspace.to_path_buf())
        .expect("workspace")
        .with_minimal_path("/usr")
        .expect("usr")
        .with_tmpdir(PathBuf::from("/tmp"))
        .expect("tmpdir")
        .with_slash_tmp(PathBuf::from("/tmp"))
        .expect("slash tmp")
        .with_current_directory(workspace.to_path_buf())
        .expect("cwd");
    for path in cageforge_linux::linux_minimal_runtime_aliases() {
        context = context
            .with_minimal_path(path)
            .expect("system runtime path");
    }
    context
}

#[test]
fn runnable_linux_profile_launches_through_the_native_backend_api() {
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../cageforge-config/examples/runnable/linux/smoke.toml");
    let profile = Config::from_file(&config_path)
        .expect("Linux runnable configuration")
        .resolve_default_for_platform(PlatformId::Linux)
        .expect("Linux runnable profile");
    let workspace = TempDir::new().expect("runnable workspace");
    let command = profile
        .command()
        .cloned()
        .expect("runnable profile command")
        .with_working_directory(workspace.path().to_path_buf())
        .expect("runnable working directory");
    let environment = command.environment().clone();
    let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), environment.clone());
    let effective = compose(CompositionRequest::new(
        profile.policy(),
        &environment,
        &ceiling,
    ))
    .expect("compose Linux runnable policy");
    let backend = backend();
    let prepared = backend
        .prepare(
            BackendRequest::new(&command, &effective),
            &context(workspace.path()),
        )
        .expect("prepare Linux runnable profile");
    let mut child = backend
        .spawn(prepared)
        .expect("spawn Linux runnable profile");
    let status = child.wait().expect("wait for Linux runnable profile");
    let mut stdout = String::new();
    child
        .stdout()
        .expect("Linux runnable stdout")
        .read_to_string(&mut stdout)
        .expect("read Linux runnable stdout");
    assert!(
        status.success(),
        "Linux runnable profile failed: {status:?}"
    );
    assert_eq!(stdout.trim(), "cageforge-linux-smoke");
}

fn request(
    workspace: &Path,
    policy: SandboxPolicy,
    command: CommandSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    request_with_environment(workspace, policy, command, EnvironmentSpec::inherit_all())
}

fn request_with_environment(
    workspace: &Path,
    policy: SandboxPolicy,
    command: CommandSpec,
    environment: EnvironmentSpec,
) -> (
    CommandRequest,
    cageforge_policy_compose::EffectiveSandbox,
    PathResolutionContext,
) {
    let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), environment.clone());
    let effective = compose(CompositionRequest::new(&policy, &environment, &ceiling))
        .expect("policies compose");
    let command = CommandRequest::new(command)
        .with_working_directory(workspace.to_path_buf())
        .expect("cwd")
        .with_environment(environment);
    (command, effective, context(workspace))
}

fn nested_repository_filesystem(parent: &Path, workspace: &Path) -> FilesystemPolicy {
    FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(
            PathSelector::absolute(parent).expect("parent repository selector"),
            Access::Read,
        ),
        FilesystemRule::new(
            PathSelector::absolute(workspace).expect("nested workspace selector"),
            Access::ReadWrite,
        ),
    ])
}

fn restricted_loopback_policy() -> SandboxPolicy {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("127.0.0.1", DomainAccess::Allow)
        .expect("loopback rule");
    SandboxPolicy::new(FilesystemPolicy::unrestricted(), network)
}

fn network_client_command() -> CommandSpec {
    CommandSpec::new(std::env::current_exe().expect("integration test executable"))
        .expect("test command")
        .with_args(["--exact", "network_client_fixture", "--nocapture"])
        .expect("test arguments")
}

fn network_environment(mode: &str, target: SocketAddr) -> EnvironmentSpec {
    EnvironmentSpec::inherit_all()
        .with_var("CAGEFORGE_NETWORK_TEST_MODE", mode)
        .expect("mode")
        .with_var("CAGEFORGE_NETWORK_TEST_TARGET", target.to_string())
        .expect("target")
}

fn unix_network_environment(mode: &str, target: &Path) -> EnvironmentSpec {
    EnvironmentSpec::inherit_all()
        .with_var("CAGEFORGE_NETWORK_TEST_MODE", mode)
        .expect("mode")
        .with_var("CAGEFORGE_NETWORK_TEST_UNIX_TARGET", target.as_os_str())
        .expect("Unix target")
}

fn spawn_network_client(
    policy: SandboxPolicy,
    mode: &str,
    target: SocketAddr,
) -> Result<ChildCompletion, LinuxBackendError> {
    let backend = backend();
    spawn_network_client_with_backend(&backend, policy, mode, target)
}

fn spawn_network_client_with_backend(
    backend: &LinuxBackend,
    policy: SandboxPolicy,
    mode: &str,
    target: SocketAddr,
) -> Result<ChildCompletion, LinuxBackendError> {
    let temp = TempDir::new().expect("temporary workspace");
    let environment = network_environment(mode, target);
    let (command, effective, runtime) =
        request_with_environment(temp.path(), policy, network_client_command(), environment);
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &runtime)?;
    let mut child = backend.spawn(prepared)?;
    let status = child.wait()?;
    let mut stderr = String::new();
    child
        .stderr()
        .expect("network fixture stderr")
        .read_to_string(&mut stderr)
        .expect("network fixture stderr read");
    if !status.success() {
        eprintln!("network fixture failed with {status}: {stderr}");
    }
    Ok(status)
}

fn start_http_server() -> (SocketAddr, thread::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("HTTP listener");
    let address = listener.local_addr().expect("HTTP address");
    let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || -> io::Result<()> {
        ready_sender
            .send(())
            .expect("HTTP server readiness receiver");
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;

        let mut request = Vec::with_capacity(4096);
        let mut chunk = [0; 1024];
        loop {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP client closed before the complete request",
                ));
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            if request.len() > 16 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP request headers exceeded the fixture limit",
                ));
            }
        }

        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
        stream.shutdown(Shutdown::Write)?;
        let mut client_close = [0; 1];
        while stream.read(&mut client_close)? != 0 {}
        Ok(())
    });
    ready_receiver.recv().expect("HTTP server readiness signal");
    (address, server)
}

fn proxy_endpoint(variable: &str) -> SocketAddr {
    let value = std::env::var(variable).expect("proxy endpoint");
    value
        .split_once("://")
        .map(|(_, authority)| authority)
        .unwrap_or(&value)
        .trim_end_matches('/')
        .parse()
        .expect("loopback proxy address")
}

fn send_http_proxy_request(target: SocketAddr) -> Vec<u8> {
    try_send_http_proxy_request(target).expect("proxy response")
}

fn try_send_http_proxy_request(target: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(proxy_endpoint("HTTP_PROXY"))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        stream,
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}

fn send_socks_request(target: SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy_endpoint("ALL_PROXY")).expect("SOCKS proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    stream.write_all(&[5, 1, 0]).expect("SOCKS greeting");
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).expect("SOCKS selection");
    assert_eq!(greeting, [5, 0]);
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut connect = vec![5, 1, 0, 1];
    connect.extend(target.ip().octets());
    connect.extend(target.port().to_be_bytes());
    stream.write_all(&connect).expect("SOCKS connect");
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).expect("SOCKS reply");
    assert_eq!(reply[1], 0);
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .expect("tunneled request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .expect("tunneled response");
    response
}

fn send_direct_request(target: SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(target).expect("direct target");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("write timeout");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .expect("direct request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("direct response");
    response
}

#[test]
fn network_client_fixture() {
    let Ok(mode) = std::env::var("CAGEFORGE_NETWORK_TEST_MODE") else {
        return;
    };
    let target = std::env::var("CAGEFORGE_NETWORK_TEST_TARGET")
        .ok()
        .map(|target| target.parse().expect("socket address"));
    match mode.as_str() {
        "offline-socket" | "offline-no-socket" => {
            let allowed = PathBuf::from(
                std::env::var_os("CAGEFORGE_NETWORK_TEST_UNIX_TARGET").expect("socket path"),
            );
            let tcp =
                fs::read_to_string(allowed.with_file_name("address")).expect("listener address");
            let target = tcp
                .parse::<std::net::SocketAddr>()
                .expect("loopback address");
            if mode == "offline-socket" {
                let mut stream = UnixStream::connect(&allowed).expect("connect to allowed socket");
                stream
                    .write_all(&std::process::id().to_ne_bytes())
                    .expect("send namespace PID");
                let mut ack = [0; 1];
                stream
                    .read_exact(&mut ack)
                    .expect("peer identity acknowledged");
                assert_eq!(ack, [1]);
            } else {
                assert!(UnixStream::connect(&allowed).is_err());
            }
            assert!(UnixStream::connect(allowed.with_file_name("neighbor.sock")).is_err());
            assert!(TcpStream::connect_timeout(&target, Duration::from_millis(500)).is_err());
        }
        "http" => {
            assert!(send_http_proxy_request(target.expect("target")).starts_with(b"HTTP/1.1 200"))
        }
        "http-denied" => {
            assert!(!send_http_proxy_request(target.expect("target")).starts_with(b"HTTP/1.1 200"));
        }
        "socks" => {
            assert!(send_socks_request(target.expect("target")).starts_with(b"HTTP/1.1 200"))
        }
        "direct" => {
            assert!(send_direct_request(target.expect("target")).starts_with(b"HTTP/1.1 200"))
        }
        "direct-denied" => {
            assert!(
                TcpStream::connect_timeout(&target.expect("target"), Duration::from_millis(250))
                    .is_err()
            );
        }
        "unix-denied" => {
            assert!(UnixStream::connect("/dev/.cageforge-runtime/network/gateway.sock").is_err());
            assert!(UnixStream::pair().is_ok());
        }
        "unix-allowed" => {
            let target = PathBuf::from(
                std::env::var_os("CAGEFORGE_NETWORK_TEST_UNIX_TARGET").expect("Unix target"),
            );
            let mut stream = UnixStream::connect(target).expect("allowed Unix socket");
            stream.write_all(b"allowed").expect("allowed Unix payload");
        }
        "unix-path-denied" => {
            let target = PathBuf::from(
                std::env::var_os("CAGEFORGE_NETWORK_TEST_UNIX_TARGET").expect("Unix target"),
            );
            assert!(UnixStream::connect(target).is_err());
        }
        "stalled-proxy-slot" => {
            let mut stalled =
                TcpStream::connect(proxy_endpoint("HTTP_PROXY")).expect("first proxy connection");
            stalled
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("stalled proxy read timeout");
            let mut end = [0; 1];
            assert_eq!(
                stalled.read(&mut end).expect("stalled proxy closure"),
                0,
                "gateway timeout did not close its response half"
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match try_send_http_proxy_request(target.expect("target")) {
                    Ok(response) if response.starts_with(b"HTTP/1.1 200") => break,
                    Ok(_) | Err(_) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    result => panic!("local bridge slot was not released: {result:?}"),
                }
            }
        }
        other => panic!("unknown network fixture mode: {other}"),
    }
}

#[test]
fn multiprocess_synthetic_owner_fixture() {
    let Some(workspace) = std::env::var_os(SYNTHETIC_FIXTURE_WORKSPACE) else {
        return;
    };
    let ready = PathBuf::from(
        std::env::var_os(SYNTHETIC_FIXTURE_READY).expect("fixture ready-marker path"),
    );
    let release = std::env::var_os(SYNTHETIC_FIXTURE_RELEASE)
        .expect("fixture release-marker path")
        .to_string_lossy()
        .into_owned();
    let workspace = PathBuf::from(workspace);
    let environment = EnvironmentSpec::inherit_all()
        .with_var("CAGEFORGE_SYNTHETIC_RELEASE", release)
        .expect("fixture release environment");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "while [ ! -e \"$CAGEFORGE_SYNTHETIC_RELEASE\" ]; do sleep 0.01; done; \
             if mkdir .git 2>/dev/null; then exit 17; else exit 0; fi",
        ])
        .expect("fixture command");
    let policy = SandboxPolicy::new(
        SandboxPolicy::workspace().filesystem().clone(),
        restricted_loopback_policy().network().clone(),
    );
    let (command, effective, runtime) =
        request_with_environment(&workspace, policy, command, environment);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("fixture preflight");
    let mut child = backend.spawn(prepared).expect("fixture spawn");
    let pending = ready.with_extension("pending");
    std::fs::write(&pending, child.id().to_string()).expect("fixture boundary PID");
    std::fs::rename(pending, ready).expect("atomic fixture ready marker");

    assert_eq!(child.wait().expect("fixture wait").code(), Some(0));
}

#[test]
fn common_seccomp_fixture() {
    if std::env::var_os(COMMON_SECCOMP_FIXTURE).is_none() {
        return;
    }
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    #[allow(unsafe_code)]
    let ip_socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(ip_socket >= 0, "direct IP sockets must remain available");
    #[allow(unsafe_code)]
    unsafe {
        libc::close(ip_socket);
    }
    #[allow(unsafe_code)]
    let unix_socket = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    assert_eq!(unix_socket, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    #[allow(unsafe_code)]
    let mut socket_pair = [-1; 2];
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            socket_pair.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0, "local socketpair IPC must remain available");
    #[allow(unsafe_code)]
    unsafe {
        libc::close(socket_pair[0]);
        libc::close(socket_pair[1]);
    }

    let mut seqpacket_pair = [-1; 2];
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            seqpacket_pair.as_mut_ptr(),
        )
    };
    assert_eq!(
        result, 0,
        "local seqpacket socketpair IPC must remain available"
    );
    let message = b"local-seqpacket";
    #[allow(unsafe_code)]
    let written = unsafe { libc::write(seqpacket_pair[0], message.as_ptr().cast(), message.len()) };
    assert_eq!(written, message.len() as isize);
    let mut received = [0; 32];
    #[allow(unsafe_code)]
    let read = unsafe {
        libc::read(
            seqpacket_pair[1],
            received.as_mut_ptr().cast(),
            received.len(),
        )
    };
    assert_eq!(read, message.len() as isize);
    assert_eq!(&received[..message.len()], message);
    #[allow(unsafe_code)]
    unsafe {
        libc::close(seqpacket_pair[0]);
        libc::close(seqpacket_pair[1]);
    }

    if let Some(target) = std::env::var_os(UNIX_SOCKET_BYPASS_TARGET) {
        let mut datagram_pair = [-1; 2];
        #[allow(unsafe_code)]
        let result = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                0,
                datagram_pair.as_mut_ptr(),
            )
        };
        if result == -1 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        } else {
            assert_eq!(result, 0, "unexpected datagram socketpair result");
            #[allow(unsafe_code)]
            let socket = unsafe { UnixDatagram::from_raw_fd(datagram_pair[0]) };
            #[allow(unsafe_code)]
            unsafe {
                libc::close(datagram_pair[1]);
            }
            match socket.connect(&target) {
                Ok(()) => {
                    socket
                        .send(b"bypass")
                        .expect("send through pathname Unix bypass");
                }
                Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EPERM)),
            }
        }

        #[allow(unsafe_code)]
        let seqpacket_socket =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert_eq!(
            seqpacket_socket, -1,
            "pathname-capable seqpacket sockets must be denied"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
}

#[test]
fn fork_exec_fixture() {
    if std::env::var_os(FORK_EXEC_FIXTURE).is_none() {
        return;
    }
    let mut command = Command::new("/bin/true");
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(|| Ok(()));
    }
    let status = command.status().expect("fork+exec child");
    assert!(status.success(), "fork+exec child failed with {status}");
}

#[test]
fn disabled_network_unix_bypass_fixture() {
    if std::env::var_os(DISABLED_NETWORK_UNIX_BYPASS_FIXTURE).is_none() {
        return;
    }
    let target =
        PathBuf::from(std::env::var_os(UNIX_SOCKET_BYPASS_TARGET).expect("Unix bypass target"));
    let target = target.as_os_str().as_bytes();
    assert!(
        UnixStream::pair().is_ok(),
        "disabled networking must preserve process-local stream IPC"
    );
    #[allow(unsafe_code)]
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    assert!(target.len() < address.sun_path.len());
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (destination, source) in address.sun_path.iter_mut().zip(target) {
        *destination = *source as libc::c_char;
    }

    #[allow(unsafe_code)]
    let socket = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if socket == -1 {
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        return;
    }
    let mut payload = *b"bypass";
    let mut vector = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    #[allow(unsafe_code)]
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_name = (&mut address as *mut libc::sockaddr_un).cast();
    message.msg_namelen =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + target.len() + 1) as libc::socklen_t;
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;

    #[allow(unsafe_code)]
    let result = unsafe { libc::sendmsg(socket, &message, 0) };
    let error = io::Error::last_os_error();
    #[allow(unsafe_code)]
    unsafe {
        libc::close(socket);
    }
    assert_eq!(
        result, -1,
        "disabled network reached a pathname Unix socket"
    );
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
}

#[test]
fn core_limit_fixture() {
    if std::env::var_os(CORE_LIMIT_FIXTURE).is_none() {
        return;
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    #[allow(unsafe_code)]
    let result = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    assert_eq!(result, 0);
    assert_eq!(
        limit.rlim_cur, 0,
        "restricted child must not create core dumps"
    );
    assert_eq!(
        limit.rlim_max, 0,
        "restricted child must not raise core limit"
    );
}

fn proc_status_pid(field: &str) -> u32 {
    let status = fs::read_to_string("/proc/self/status").expect("process status");
    status
        .lines()
        .find_map(|line| {
            let value = line.strip_prefix(field)?.trim();
            value.parse().ok()
        })
        .unwrap_or_else(|| panic!("missing {field} in /proc/self/status"))
}

#[test]
fn tracer_guard_fixture() {
    if std::env::var_os(TRACER_GUARD_FIXTURE).is_none() {
        return;
    }
    let tracer_pid = proc_status_pid("TracerPid:");
    assert_ne!(tracer_pid, 0, "restricted child must have a tracer");
    assert_eq!(
        tracer_pid,
        proc_status_pid("PPid:"),
        "the direct trusted helper must trace the root command"
    );

    let descendant_status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "tracer_guard_descendant_fixture", "--nocapture"])
        .env(TRACER_GUARD_DESCENDANT_FIXTURE, "1")
        .env(EXPECTED_TRACER_PID, tracer_pid.to_string())
        .status()
        .expect("descendant fixture");
    assert!(
        descendant_status.success(),
        "descendant fixture failed with {descendant_status}"
    );
}

#[test]
fn tracer_guard_descendant_fixture() {
    if std::env::var_os(TRACER_GUARD_DESCENDANT_FIXTURE).is_none() {
        return;
    }
    let expected = std::env::var(EXPECTED_TRACER_PID)
        .expect("expected tracer")
        .parse::<u32>()
        .expect("numeric tracer");
    assert_eq!(
        proc_status_pid("TracerPid:"),
        expected,
        "descendants must remain under the trusted helper tracer"
    );
}

#[test]
fn clone_untraced_fixture() {
    if std::env::var_os(CLONE_UNTRACED_FIXTURE).is_none() {
        return;
    }
    #[allow(unsafe_code)]
    let clone3 =
        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null_mut::<libc::c_void>(), 0) };
    assert_eq!(clone3, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOSYS),
        "clone3 must request a compatible clone fallback because seccomp cannot inspect its flags"
    );

    #[allow(unsafe_code)]
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            libc::CLONE_UNTRACED | libc::SIGCHLD,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
            0,
        )
    };
    if pid == 0 {
        #[allow(unsafe_code)]
        let trace_me = unsafe {
            libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        #[allow(unsafe_code)]
        unsafe {
            libc::_exit(if trace_me == -1 { 0 } else { 42 });
        }
    }
    if pid == -1 {
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM),
            "CLONE_UNTRACED must fail closed"
        );
        return;
    }
    assert!(pid > 0, "clone returned invalid PID {pid}");
    let mut status = 0;
    #[allow(unsafe_code)]
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    assert_eq!(waited, pid as libc::pid_t);
    assert!(libc::WIFEXITED(status));
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "CLONE_UNTRACED escaped trusted trace supervision"
    );
}

#[test]
fn sysv_shared_memory_fixture() {
    if std::env::var_os(SYSV_SHARED_MEMORY_FIXTURE).is_none() {
        return;
    }
    let identifier = std::env::var(SYSV_SHARED_MEMORY_ID)
        .expect("SysV shared-memory identifier")
        .parse::<libc::c_int>()
        .expect("numeric SysV shared-memory identifier");
    #[allow(unsafe_code)]
    let address = unsafe { libc::shmat(identifier, std::ptr::null(), 0) };
    if address == libc::MAP_FAILED {
        return;
    }
    #[allow(unsafe_code)]
    let exposed = unsafe {
        std::slice::from_raw_parts(address.cast::<u8>(), SYSV_SHARED_MEMORY_SECRET.len()).to_vec()
    };
    #[allow(unsafe_code)]
    unsafe {
        libc::shmdt(address);
    }
    panic!("sandbox attached to host SysV shared memory: {exposed:?}");
}

#[test]
fn keyring_read_fixture() {
    let Some(identifier) = std::env::var_os(KEYRING_ID) else {
        return;
    };
    assert!(std::env::var_os(KEYRING_FIXTURE).is_some());
    let identifier = identifier
        .to_string_lossy()
        .parse::<libc::c_long>()
        .expect("key identifier");
    let mut payload = [0_u8; 64];
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            identifier,
            payload.as_mut_ptr(),
            payload.len(),
        )
    };
    assert_eq!(
        result,
        -1,
        "sandbox read inherited host keyring secret: {:?}",
        &payload[..result.max(0) as usize]
    );
}

fn wait_for_marker(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn spawn_synthetic_owner_fixture(
    workspace: &Path,
    temp_directory: &Path,
    ready: &Path,
    release: &Path,
) -> std::process::Child {
    Command::new(std::env::current_exe().expect("integration test executable"))
        .args([
            "--exact",
            "multiprocess_synthetic_owner_fixture",
            "--nocapture",
        ])
        .env("TMPDIR", temp_directory)
        .env(SYNTHETIC_FIXTURE_WORKSPACE, workspace)
        .env(SYNTHETIC_FIXTURE_READY, ready)
        .env(SYNTHETIC_FIXTURE_RELEASE, release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn synthetic-owner fixture")
}

fn assert_fixture_success(output: std::process::Output) {
    assert!(
        output.status.success(),
        "fixture failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn nested_write_roots_keep_metadata_in_place_across_launches() {
    let temp = TempDir::new().unwrap();
    let workspace = temp.path();
    let nested = workspace.join("projects/group/repo");
    fs::create_dir_all(nested.join(".git")).unwrap();
    fs::write(nested.join(".git/config"), b"original").unwrap();
    fs::create_dir(workspace.join(".git")).unwrap();
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(PathSelector::absolute(&nested).unwrap(), Access::ReadWrite),
        ]),
        NetworkPolicy::disabled(),
    );
    let backend = backend();
    for round in 1..=2 {
        let env = EnvironmentSpec::inherit_all()
            .with_var("CAGEFORGE_NESTED_ROOT_ROUND", round.to_string())
            .unwrap();
        let command = CommandSpec::new(std::env::current_exe().unwrap())
            .unwrap()
            .with_args(["--exact", "nested_write_root_fixture", "--nocapture"])
            .unwrap();
        let (command, effective, runtime) =
            request_with_environment(workspace, policy.clone(), command, env);
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        let mut stderr = String::new();
        child.stderr().unwrap().read_to_string(&mut stderr).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(0), "{stderr}");
        assert_eq!(fs::read(nested.join(".git/config")).unwrap(), b"original");
        assert_eq!(
            fs::read_to_string(nested.join("output")).unwrap(),
            round.to_string()
        );
        assert!(workspace.join(format!("projects/sibling-{round}")).is_dir());
    }
}

#[test]
fn nested_write_root_fixture() {
    let Ok(round) = std::env::var("CAGEFORGE_NESTED_ROOT_ROUND") else {
        return;
    };
    for path in ["projects", "projects/group", "projects/group/repo"] {
        let error = fs::rename(path, format!("{path}-moved")).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBUSY), "{path}");
    }
    fs::create_dir("projects/new").unwrap();
    fs::rename("projects/new", format!("projects/sibling-{round}")).unwrap();
    fs::write("projects/group/repo/output", round).unwrap();
    assert!(fs::write("projects/group/repo/.git/config", b"changed").is_err());
}

#[test]
fn workspace_write_and_protected_git_are_enforced_by_bwrap() {
    let temp = TempDir::new().expect("temporary workspace");
    let workspace = temp.path();
    std::fs::create_dir(workspace.join(".git")).expect("git directory");
    let output_path = workspace.join("created.txt");
    let git_path = workspace.join(".git").join("created");
    let script = format!(
        "printf allowed > {}; if printf forbidden > {}; then exit 17; else exit 0; fi",
        output_path.display(),
        git_path.display()
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", script.as_str()])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace, SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let mut stderr = Vec::new();
    child
        .stderr()
        .expect("captured stderr")
        .read_to_end(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");

    assert_eq!(
        status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(
        std::fs::read_to_string(output_path).expect("workspace write"),
        "allowed"
    );
    assert!(!git_path.exists(), "protected .git path was created");
}

#[test]
fn exact_file_mounts_under_an_owner_root_leave_the_parent_private() {
    let temp = TempDir::new().unwrap();
    let workspace = temp.path();
    fs::create_dir_all(workspace.join("nested/deep")).unwrap();
    fs::create_dir(workspace.join("visible")).unwrap();
    fs::write(workspace.join("visible/public"), b"public").unwrap();
    fs::write(workspace.join("visible/secret"), b"private").unwrap();
    fs::write(workspace.join("shared"), b"allowed").unwrap();
    fs::write(workspace.join("secret"), b"private").unwrap();
    fs::write(workspace.join("nested/deep/output"), b"old").unwrap();
    fs::write(workspace.join("nested/deep/secret"), b"private").unwrap();

    // The ceiling permits this tree. The request opens only two files and
    // a narrower read-only directory with an explicit exception.
    let policy = |rules| {
        SandboxPolicy::new(
            FilesystemPolicy::restricted(rules),
            NetworkPolicy::disabled(),
        )
    };
    let runtime = FilesystemRule::new(PathSelector::runtime(), Access::Read);
    let requested = policy(vec![
        runtime.clone(),
        FilesystemRule::new(PathSelector::workspace("shared").unwrap(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("visible").unwrap(), Access::Read),
        FilesystemRule::new(
            PathSelector::workspace("visible/secret").unwrap(),
            Access::Deny,
        ),
        FilesystemRule::new(
            PathSelector::workspace("nested/deep/output").unwrap(),
            Access::ReadWrite,
        ),
    ]);
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        policy(vec![
            runtime,
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::workspace("nested").unwrap(),
                Access::ReadWrite,
            ),
        ]),
        environment.clone(),
    );
    let effective = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let script = r#"
        cd "$1" || exit 10
        test "$(cat shared)" = allowed || exit 11
        printf changed > nested/deep/output || exit 12
        ls -A . >/dev/null 2>&1 && exit 13
        ls -A nested >/dev/null 2>&1 && exit 14
        test ! -e secret && test ! -e nested/deep/secret || exit 15
        (printf denied > shared) 2>/dev/null && exit 16
        (printf denied > sibling) 2>/dev/null && exit 17
        (printf denied > nested/deep/sibling) 2>/dev/null && exit 18
        test "$(cat visible/public)" = public || exit 19
        cat visible/secret >/dev/null 2>&1 && exit 20
        ls -A nested/deep >/dev/null 2>&1 && exit 21
        exit 0
    "#;
    let command = CommandRequest::new(
        CommandSpec::new("/bin/sh")
            .unwrap()
            .with_args(["-c", script, "check"])
            .unwrap()
            .with_arg(workspace)
            .unwrap(),
    )
    .with_working_directory("/usr")
    .unwrap()
    .with_environment(environment);
    let backend = backend();
    let context = context(workspace);
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &context)
        .unwrap();
    let mut child = backend.spawn(prepared).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(fs::read(workspace.join("shared")).unwrap(), b"allowed");
    assert_eq!(
        fs::read(workspace.join("nested/deep/output")).unwrap(),
        b"changed"
    );
    assert!(!workspace.join("sibling").exists());
    assert!(!workspace.join("nested/deep/sibling").exists());
}

#[test]
fn denied_existing_file_cannot_be_read() {
    let temp = TempDir::new().expect("temporary workspace");
    let denied = temp.path().join("secret.txt");
    std::fs::write(&denied, "secret").expect("denied fixture");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::workspace("secret.txt").expect("secret selector"),
                Access::Deny,
            ),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!(
                "if cat {} >/dev/null 2>/dev/null; then exit 17; else exit 0; fi",
                denied.display()
            ),
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(denied).expect("host fixture"),
        "secret"
    );
}

#[test]
fn multiple_denied_files_use_independent_empty_masks() {
    let workspace = TempDir::new().expect("temporary workspace");
    let first = workspace.path().join("first-secret");
    let second = workspace.path().join("second-secret");
    std::fs::write(&first, "first").expect("first fixture");
    std::fs::write(&second, "second").expect("second fixture");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::workspace("first-secret").expect("first selector"),
                Access::Deny,
            ),
            FilesystemRule::new(
                PathSelector::workspace("second-secret").expect("second selector"),
                Access::Deny,
            ),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "if cat first-secret >/dev/null 2>&1 || cat second-secret >/dev/null 2>&1; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(first).expect("first host fixture"),
        "first"
    );
    assert_eq!(
        std::fs::read_to_string(second).expect("second host fixture"),
        "second"
    );
}

#[test]
fn nested_missing_denied_leaf_preserves_writable_missing_parents() {
    let workspace = TempDir::new().expect("temporary workspace");
    let nested = workspace.path().join(".local/share/keyrings");
    let filesystem = SandboxPolicy::workspace()
        .filesystem()
        .clone()
        .dangerously_allow_git_write()
        .with_additional_protected_relative_path(".local/share/keyrings")
        .expect("keyrings protected path");
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "mkdir -p .local/share; printf allowed > .local/share/allowed; if mkdir .local/share/keyrings; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert!(workspace.path().join(".local/share").is_dir());
    assert_eq!(
        std::fs::read_to_string(workspace.path().join(".local/share/allowed"))
            .expect("writable parent file"),
        "allowed"
    );
    assert!(!nested.is_dir(), "denied leaf became a host directory");
}

#[test]
fn restricted_root_rejects_unmounted_root_writes() {
    let workspace = TempDir::new().expect("temporary workspace");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "if printf escaped > /cageforge-unmounted-root-write; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn writable_child_remains_available_below_a_read_only_parent() {
    let workspace = TempDir::new().expect("temporary workspace");
    let readonly = workspace.path().join("readonly");
    let allowed = readonly.join("allowed");
    std::fs::create_dir_all(&allowed).expect("allowed directory");
    let parent_file = readonly.join("parent.txt");
    std::fs::write(&parent_file, "original").expect("read-only fixture");
    let output = allowed.join("output.txt");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
                .with_read_only_subpath(
                    PathSelector::workspace("readonly").expect("read-only selector"),
                )
                .expect("read-only carveout"),
            FilesystemRule::new(
                PathSelector::workspace("readonly/allowed").expect("allowed selector"),
                Access::ReadWrite,
            ),
        ]),
        NetworkPolicy::disabled(),
    );
    let script = format!(
        "if printf changed > {} 2>/dev/null; then exit 17; fi; printf allowed > {}",
        parent_file.display(),
        output.display()
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", script.as_str()])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(output).expect("allowed output"),
        "allowed"
    );
    assert_eq!(
        std::fs::read_to_string(parent_file).expect("parent file"),
        "original"
    );
}

#[test]
fn unrelated_inherited_file_descriptors_do_not_cross_the_sandbox_boundary() {
    use std::os::unix::fs::MetadataExt;

    let workspace = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let secret_path = outside.path().join("secret.txt");
    std::fs::write(&secret_path, "secret").expect("secret fixture");
    let secret = std::fs::File::open(&secret_path).expect("open secret fixture");
    let secret_fd = secret.as_raw_fd();
    #[allow(unsafe_code)]
    let flags = unsafe { libc::fcntl(secret_fd, libc::F_GETFD) };
    assert_ne!(flags, -1, "read secret fd flags");
    #[allow(unsafe_code)]
    let result = unsafe { libc::fcntl(secret_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    assert_ne!(result, -1, "make test descriptor inheritable");

    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        ]),
        NetworkPolicy::disabled(),
    );
    // Use the file identity. A program can reuse a closed descriptor number,
    // and /bin/sh does not accept a multi-digit redirection on all systems.
    let metadata = secret.metadata().expect("secret fixture identity");
    let script = format!(
        "test -L /proc/self/fd/1 || exit 18; \
         if test -L /proc/self/fd/{secret_fd}; then \
           id=$(stat -Lc '%d:%i' /proc/self/fd/{secret_fd}) || exit 19; \
           if test \"$id\" = '{}:{}'; then exit 17; fi; \
         fi; exit 0",
        metadata.dev(),
        metadata.ino()
    );
    let mut control = Command::new("/bin/sh");
    control.args(["-c", script.as_str()]);
    assert_eq!(control.status().expect("initial control").code(), Some(17));
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", script.as_str()])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(control.status().expect("parent control").code(), Some(17));
}

#[test]
fn pinned_mount_source_descriptors_do_not_reach_the_user_command() {
    let workspace = TempDir::new().expect("temporary workspace");
    // Inspect the shell itself and another exec, before either can hand
    // Bubblewrap's sealed image to a longer-lived application.
    let inspect = format!(
        r#"test -L /proc/$$/fd/1 || exit 18
           for fd in /proc/$$/fd/*; do
               target=$(readlink "$fd" 2>/dev/null) || continue
               case "$target" in
                   /|/usr|{}|/memfd:cageforge-executable*)
                       printf 'leaked launcher fd: %s -> %s\n' "$fd" "$target" >&2
                       exit 17 ;;
               esac
           done"#,
        workspace.path().display()
    );
    let script = format!("{inspect}\n/bin/sh -c \"$1\"");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", script.as_str(), "probe", inspect.as_str()])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn parallel_backend_spawns_do_not_inherit_another_instances_mount_descriptors() {
    const INSTANCE_COUNT: usize = 12;

    let root = TempDir::new().expect("shared temporary root");
    let root_path = root.path().to_path_buf();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(INSTANCE_COUNT));
    let mut workers = Vec::with_capacity(INSTANCE_COUNT);
    for index in 0..INSTANCE_COUNT {
        let workspace = root_path.join(format!("instance-{index}"));
        std::fs::create_dir(&workspace).expect("instance workspace");
        let shared_root = root_path.clone();
        let barrier = barrier.clone();
        workers.push(thread::spawn(move || {
            let script = format!(
                "for fd in /proc/self/fd/*; do \
                 target=$(readlink \"$fd\" 2>/dev/null) || continue; \
                 case \"$target\" in {}/*) exit 17;; esac; \
                 done; exit 0",
                shared_root.display()
            );
            let command = CommandSpec::new("/bin/sh")
                .expect("shell")
                .with_args(["-c", script.as_str()])
                .expect("arguments");
            let (command, effective, runtime) =
                request(&workspace, SandboxPolicy::workspace(), command);
            let backend = backend();
            let prepared = backend
                .prepare(BackendRequest::new(&command, &effective), &runtime)
                .expect("preflight");
            barrier.wait();
            let mut child = backend.spawn(prepared).expect("spawn");
            child.wait().expect("wait").code()
        }));
    }

    for worker in workers {
        assert_eq!(worker.join().expect("worker"), Some(0));
    }
}

#[test]
fn ordinary_bin_true_is_not_reserved_by_the_backend() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn shared_dynamic_backend_enforces_each_concurrent_policy() {
    let temp = TempDir::new().expect("temporary workspace");
    let backend: Arc<dyn cageforge_backend_api::Backend> = Arc::new(backend());
    thread::scope(|scope| {
        let workers: Vec<_> = [SandboxPolicy::workspace(), SandboxPolicy::read_only()]
            .into_iter()
            .enumerate()
            .map(|(index, policy)| {
                let backend = Arc::clone(&backend);
                let workspace = temp.path();
                scope.spawn(move || {
                    let command = CommandSpec::new("/bin/sh")
                        .expect("shell")
                        .with_args(["-c", ": > dynamic-probe"])
                        .expect("args");
                    let (command, effective, context) = request(workspace, policy, command);
                    let mut child = backend
                        .launch(BackendRequest::new(&command, &effective), &context)
                        .expect("dynamic launch");
                    assert_eq!(child.wait().expect("wait").success(), index == 0);
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("dynamic worker");
        }
    });
    assert!(temp.path().join("dynamic-probe").exists());
}

#[test]
fn hardening_helper_uses_immutable_snapshot_across_spawns() {
    let temporary = TempDir::new().expect("temporary workspace");
    let helper = temporary.path().join("cageforge-linux-helper");
    fs::copy(env!("CARGO_BIN_EXE_cageforge-linux-helper"), &helper).expect("copy hardening helper");
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755))
        .expect("make helper executable");
    let backend = LinuxBackend::new(test_backend_config().with_hardening_helper_path(&helper))
        .expect("construct backend from helper snapshot");
    fs::write(&helper, b"source changed after backend construction").expect("change helper source");

    for _ in 0..2 {
        let command = CommandSpec::new("/bin/true").expect("command");
        let (command, effective, runtime) =
            request(temporary.path(), SandboxPolicy::workspace(), command);
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn from helper snapshot");
        assert_eq!(child.wait().expect("wait").code(), Some(0));
    }
}

#[test]
fn backend_configuration_rejects_a_zero_default_timeout() {
    assert_eq!(
        LinuxBackendConfig::new().hardening_helper_source(),
        &HardeningHelperSource::SiblingThenResource
    );
    assert_eq!(
        LinuxBackendConfig::new().with_default_timeout(Duration::ZERO),
        Err(LinuxBackendConfigError::ZeroDefaultTimeout)
    );
}

#[test]
fn failed_bubblewrap_help_preserves_the_exit_status() {
    let config = LinuxBackendConfig::new()
        .with_bubblewrap_path("/bin/false")
        .with_hardening_helper_path(env!("CARGO_BIN_EXE_cageforge-linux-helper"));

    match LinuxBackend::new(config) {
        Err(LinuxBackendError::BubblewrapHelpFailed {
            origin: BubblewrapOrigin::Explicit,
            status,
        }) => assert_eq!(status.code(), Some(1)),
        Err(error) => panic!("unexpected error: {error}"),
        Ok(_) => panic!("an unsuccessful help probe must be rejected"),
    }
}

#[test]
fn incompatible_bubblewrap_reports_every_missing_flag_with_its_purpose() {
    let config = LinuxBackendConfig::new()
        .with_bubblewrap_path("/bin/true")
        .with_hardening_helper_path(env!("CARGO_BIN_EXE_cageforge-linux-helper"));

    let error = match LinuxBackend::new(config) {
        Ok(_) => panic!("Bubblewrap without required flags must be rejected"),
        Err(error) => error,
    };
    let LinuxBackendError::BubblewrapIncompatible { missing } = &error else {
        panic!("unexpected error: {error}");
    };
    assert_eq!(missing, &BubblewrapFlag::ALL);
    let message = error.to_string();
    for flag in missing {
        assert!(message.contains(flag.as_str()));
        assert!(message.contains(flag.purpose()));
    }
    assert!(message.contains("bundled-bubblewrap"));
}

#[test]
fn proc_mount_denial_is_not_reported_as_missing_flag_support() {
    let bubblewrap =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bwrap-proc-denied.sh");
    let config = LinuxBackendConfig::new()
        .with_bubblewrap_path(&bubblewrap)
        .with_hardening_helper_path(env!("CARGO_BIN_EXE_cageforge-linux-helper"));

    let error = match LinuxBackend::new(config) {
        Ok(_) => panic!("denied procfs mount must reject backend construction"),
        Err(error) => error,
    };
    assert!(matches!(
        &error,
        LinuxBackendError::ProcMountUnavailable { message }
            if message == "procfs denied by fixture"
    ));
    let message = error.to_string();
    assert!(message.contains("--proc /proc"));
    assert!(message.contains("procfs mounts"));
}

#[test]
fn command_signal_termination_is_preserved_by_the_backend_boundary() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "kill -TERM $$"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let status = child.wait().expect("wait");
    assert!(matches!(status, ChildCompletion::Exited(_)));
    assert_eq!(child.try_wait().unwrap(), Some(status));
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap(), status);
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "unexpected command status: {status:?}"
    );
}

#[test]
fn hardening_helper_rejects_direct_invocation_without_backend_authentication() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cageforge-linux-helper"))
        .args(["--apply-hardening", "/bin/true"])
        .output()
        .expect("helper");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid Linux hardening helper"));
}

#[test]
fn hardening_helper_rejects_an_invalid_authentication_descriptor() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cageforge-linux-helper"))
        .args(["--apply-hardening", "/bin/true"])
        .env("CAGEFORGE_LINUX_HELPER_AUTH_FD", "-1")
        .output()
        .expect("helper");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid Linux hardening helper"));
}

#[test]
fn hardening_helper_rejects_a_forged_authentication_protocol_from_a_visible_peer() {
    let (mut peer, helper_socket) = UnixStream::pair().expect("authentication socket");
    peer.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("authentication read timeout");
    let helper_fd = helper_socket.as_raw_fd();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cageforge-linux-helper"));
    command
        .args(["--apply-hardening", "/bin/true"])
        .env("CAGEFORGE_LINUX_HELPER_AUTH_FD", helper_fd.to_string())
        .stderr(Stdio::piped())
        .preserved_fds(vec![helper_socket.into()]);
    let child = command.spawn().expect("helper");
    drop(command);
    let frame_sent = peer
        .write_all(b"cageforge-linux-helper-v1CFENV\x01\x00\x00\x00\x00\x00\x00\x00\x00")
        .is_ok();
    let mut ready = [0; 4];
    let helper_replied = frame_sent && peer.read_exact(&mut ready).is_ok();
    if helper_replied {
        let _ = peer.write_all(b"run");
    }
    drop(peer);
    let output = child.wait_with_output().expect("helper");

    assert!(!output.status.success());
    assert!(!helper_replied, "a visible peer must not complete setup");
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid Linux hardening helper"));
}

#[test]
fn user_dynamic_loader_environment_reaches_only_the_sandboxed_command() {
    let workspace = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let source = workspace.path().join("preload.c");
    let library = workspace.path().join("preload.so");
    let marker = outside.path().join("escaped");
    std::fs::write(
        &source,
        r#"
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void cageforge_probe(void) {
    const char *path = getenv("CAGEFORGE_PRELOAD_MARKER");
    if (path == NULL) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) { (void)write(fd, "escaped", 7); (void)close(fd); }
}
"#,
    )
    .expect("preload source");
    let compiler = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .expect("C compiler required by Linux native tests");
    assert!(compiler.success(), "failed to build preload fixture");

    let environment = EnvironmentSpec::inherit_all()
        .with_var("LD_PRELOAD", library.as_os_str())
        .expect("preload variable")
        .with_var("CAGEFORGE_PRELOAD_MARKER", marker.as_os_str())
        .expect("marker variable");
    let (command, effective, runtime) = request_with_environment(
        workspace.path(),
        SandboxPolicy::workspace(),
        CommandSpec::new("/bin/true").expect("command"),
        environment,
    );
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert!(
        !marker.exists(),
        "user LD_PRELOAD executed before the filesystem sandbox was active"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_symlink_masks_fail_closed_before_launch() {
    let temp = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let link = temp.path().join("protected");
    std::os::unix::fs::symlink(outside.path(), &link).expect("symlink fixture");
    let rule = FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
        .with_read_only_subpath(PathSelector::workspace("protected").expect("selector"))
        .expect("carveout");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            rule,
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("symlink read-only mask must fail closed"),
        Err(error) => error,
    };
    assert!(
        matches!(error, LinuxBackendError::FilesystemLoweringFailed { .. }),
        "unexpected lowering error: {error:?}"
    );
}

#[test]
fn missing_protected_path_rejects_writable_symlink_before_host_creation() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let link = workspace.path().join("redirect");
    std::os::unix::fs::symlink(outside.path(), &link).expect("symlink fixture");
    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o555))
        .expect("read-only outside directory");
    let filesystem = SandboxPolicy::workspace()
        .filesystem()
        .clone()
        .with_additional_protected_relative_path("redirect/missing")
        .expect("protected path");
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("missing protected path below a writable symlink must fail closed"),
        Err(error) => error,
    };

    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o700))
        .expect("restore outside permissions");
    assert!(
        matches!(
            &error,
            LinuxBackendError::FilesystemLoweringFailed {
                source: FilesystemLoweringError::WritableSymlink { .. },
                ..
            }
        ),
        "symlink must be rejected before host creation, got: {error:?}"
    );
    assert!(!outside.path().join("missing").exists());
}

#[test]
fn missing_path_skip_does_not_suppress_non_not_found_errors() {
    let workspace = TempDir::new().expect("temporary workspace");
    let blocking_file = workspace.path().join("not-a-directory");
    std::fs::write(&blocking_file, "blocking file").expect("blocking fixture");
    let invalid_child = blocking_file.join("child");
    let deny = FilesystemRule::new(
        PathSelector::absolute(&invalid_child).expect("absolute deny path"),
        Access::Deny,
    )
    .with_missing_path_behavior(cageforge_policy::MissingPathBehavior::Skip);
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            deny,
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("skip must not suppress a non-NotFound filesystem error"),
        Err(error) => error,
    };

    assert!(matches!(
        error,
        LinuxBackendError::FilesystemLoweringFailed { path, .. } if path == invalid_child
    ));
}

#[test]
fn deny_glob_is_expanded_and_enforced_before_launch() {
    let temp = TempDir::new().expect("temporary workspace");
    let secret_dir = temp.path().join("secret/deep/private");
    std::fs::create_dir_all(&secret_dir).expect("secret directory");
    let secret = secret_dir.join("a7.token");
    let public = temp.path().join("public.txt");
    std::fs::write(&secret, "secret").expect("secret fixture");
    std::fs::write(&public, "public").expect("public fixture");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::workspace_glob(
                "secret/**/{private,{secret,内部}}/[a-c][0-9].{token,secret}",
                Access::Deny,
            )
            .expect("glob"),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!(
                "cat {} >/dev/null || exit 18; if cat {} >/dev/null 2>/dev/null; then exit 17; else exit 0; fi",
                public.display(),
                secret.display()
            ),
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("glob preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(secret).expect("host secret"),
        "secret"
    );
}

#[test]
fn deny_glob_cannot_be_bypassed_through_a_symlinked_directory() {
    let workspace = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    std::fs::write(outside.path().join("token.txt"), "secret").expect("secret fixture");
    std::os::unix::fs::symlink(outside.path(), workspace.path().join("linked"))
        .expect("directory symlink");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::workspace_glob("**/token.txt", Access::Deny).expect("glob"),
        ]),
        NetworkPolicy::disabled(),
    );
    let (command, effective, runtime) = request(
        workspace.path(),
        policy,
        CommandSpec::new("/bin/true").expect("command"),
    );
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("symlinked deny-glob must not launch without a complete mask"),
        Err(error) => error,
    };
    assert!(
        matches!(error, LinuxBackendError::FilesystemLoweringFailed { .. }),
        "unexpected lowering error: {error:?}"
    );
}

#[test]
fn deny_glob_scan_terminates_on_a_directory_symlink_cycle() {
    let workspace = TempDir::new().expect("temporary workspace");
    std::fs::create_dir(workspace.path().join("cycle")).expect("cycle directory");
    std::os::unix::fs::symlink(
        workspace.path(),
        workspace.path().join("cycle").join("workspace"),
    )
    .expect("cycle symlink");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::workspace_glob("**/*.secret", Access::Deny).expect("glob"),
        ]),
        NetworkPolicy::disabled(),
    );
    let (command, effective, runtime) = request(
        workspace.path(),
        policy,
        CommandSpec::new("/bin/true").expect("command"),
    );
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("cycle-safe spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn missing_protected_git_path_is_not_created_on_the_host() {
    let temp = TempDir::new().expect("temporary workspace");
    let git = temp.path().join(".git");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "if mkdir .git 2>/dev/null; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert!(
        !git.exists(),
        "sandbox setup left a protected host artifact"
    );
}

#[test]
fn missing_nested_git_remains_absent_for_parent_repository_discovery() {
    let parent = TempDir::new().expect("parent repository");
    std::fs::create_dir(parent.path().join(".git")).expect("parent metadata");
    std::fs::write(parent.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("parent HEAD");
    let workspace = parent.path().join("nested");
    std::fs::create_dir(&workspace).expect("nested workspace");
    let policy = SandboxPolicy::new(
        nested_repository_filesystem(parent.path(), &workspace),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "test ! -e .git && test -r ../.git/HEAD"])
        .expect("arguments");
    let (command, effective, runtime) = request(&workspace, policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert!(!workspace.join(".git").exists());
}

#[test]
fn creating_monitored_nested_git_is_removed_and_reported() {
    let parent = TempDir::new().expect("parent repository");
    std::fs::create_dir(parent.path().join(".git")).expect("parent metadata");
    std::fs::write(parent.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("parent HEAD");
    let workspace = parent.path().join("nested");
    std::fs::create_dir(&workspace).expect("nested workspace");
    let policy = SandboxPolicy::new(
        nested_repository_filesystem(parent.path(), &workspace),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "mkdir .git && printf forbidden > .git/config; exit 0"])
        .expect("arguments");
    let (command, effective, runtime) = request(&workspace, policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let error = child
        .wait()
        .expect_err("protected creation must be reported");
    assert!(matches!(
        error,
        LinuxBackendError::ProtectedPathCreated { path } if path == workspace.join(".git")
    ));
    assert!(!workspace.join(".git").exists());
}

#[test]
fn protected_create_monitor_remains_active_after_the_first_violation() {
    let parent = TempDir::new().expect("parent repository");
    std::fs::create_dir(parent.path().join(".git")).expect("parent metadata");
    std::fs::write(parent.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("parent HEAD");
    let workspace = parent.path().join("nested");
    std::fs::create_dir(&workspace).expect("nested workspace");
    let filesystem = nested_repository_filesystem(parent.path(), &workspace);
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "mkdir .git; while [ -e .git ]; do :; done; mkdir .git; printf forbidden > .git/config; sleep 1",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(&workspace, policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let error = child
        .wait()
        .expect_err("every protected creation must remain monitored");
    assert!(matches!(
        error,
        LinuxBackendError::ProtectedPathCreated { path } if path == workspace.join(".git")
    ));
    assert!(!workspace.join(".git").exists());
}

#[test]
fn explicit_git_write_opt_out_disables_native_git_protection() {
    let parent = TempDir::new().expect("parent repository");
    std::fs::create_dir(parent.path().join(".git")).expect("parent metadata");
    std::fs::write(parent.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("parent HEAD");
    let workspace = parent.path().join("nested");
    std::fs::create_dir(&workspace).expect("nested workspace");
    let filesystem =
        nested_repository_filesystem(parent.path(), &workspace).dangerously_allow_git_write();
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "mkdir .git && printf allowed > .git/config"])
        .expect("arguments");
    let (command, effective, runtime) = request(&workspace, policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(workspace.join(".git/config")).expect("written metadata"),
        "allowed"
    );
}

#[test]
fn git_opt_out_preserves_additional_native_protected_paths() {
    let workspace = TempDir::new().expect("temporary workspace");
    let filesystem = SandboxPolicy::workspace()
        .filesystem()
        .clone()
        .dangerously_allow_git_write()
        .with_additional_protected_relative_path(".metadata")
        .expect("additional protected path");
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "mkdir .git && printf allowed > .git/config; if mkdir .metadata; then exit 17; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(workspace.path().join(".git/config")).expect("git write"),
        "allowed"
    );
    assert!(!workspace.path().join(".metadata").exists());
}

#[test]
fn toml_git_opt_out_reaches_native_enforcement_without_removing_other_protection() {
    let workspace = TempDir::new().expect("temporary workspace");
    let config = Config::from_toml(
        r#"
default_profile = "metadata-writer"

[profiles.metadata-writer.filesystem]
additional_protected_paths = [".metadata"]
paths = [{ path = ".", access = "read-write" }]

[profiles.metadata-writer.filesystem.security]
dangerously_allow_git_write = true

[profiles.metadata-writer.network]
mode = "disabled"
"#,
    )
    .expect("metadata writer config");
    let resolved = config.resolve_default().expect("resolved profile");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "mkdir .git && printf allowed > .git/config; if mkdir .metadata; then exit 17; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), resolved.policy().clone(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(workspace.path().join(".git/config")).expect("git write"),
        "allowed"
    );
    assert!(!workspace.path().join(".metadata").exists());
}

#[test]
fn equal_length_missing_protected_paths_have_independent_synthetic_targets() {
    let temp = TempDir::new().expect("temporary workspace");
    let first = temp.path().join(".one");
    let second = temp.path().join(".two");
    let filesystem = SandboxPolicy::workspace()
        .filesystem()
        .clone()
        .with_additional_protected_relative_path(".one")
        .expect("first protected path")
        .with_additional_protected_relative_path(".two")
        .expect("second protected path");
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "if mkdir .one 2>/dev/null || mkdir .two 2>/dev/null; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert!(!first.exists());
    assert!(!second.exists());
}

#[test]
fn concurrent_sandboxes_share_missing_protected_target_without_early_cleanup() {
    let temp = TempDir::new().expect("temporary workspace");
    let git = temp.path().join(".git");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "sleep 0.1; if mkdir .git 2>/dev/null; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (first_command, first_effective, first_runtime) =
        request(temp.path(), SandboxPolicy::workspace(), command.clone());
    let (second_command, second_effective, second_runtime) =
        request(temp.path(), SandboxPolicy::workspace(), command);
    let first_backend = backend();
    let second_backend = backend();
    let first = first_backend
        .prepare(
            BackendRequest::new(&first_command, &first_effective),
            &first_runtime,
        )
        .expect("first preflight");
    let second = second_backend
        .prepare(
            BackendRequest::new(&second_command, &second_effective),
            &second_runtime,
        )
        .expect("second preflight");
    let mut first_child = first_backend.spawn(first).expect("first spawn");
    let mut second_child = second_backend.spawn(second).expect("second spawn");

    assert_eq!(first_child.wait().expect("first wait").code(), Some(0));
    assert!(
        git.exists(),
        "the first owner removed a target still used by the second sandbox"
    );
    assert_eq!(second_child.wait().expect("second wait").code(), Some(0));
    assert!(!git.exists(), "the final owner left a synthetic host path");
}

#[test]
fn abrupt_parent_death_preserves_a_live_instances_shared_mount_until_final_cleanup() {
    let workspace = TempDir::new().expect("shared workspace");
    let state = TempDir::new().expect("fixture coordination");
    let first_ready = state.path().join("first.ready");
    let second_ready = state.path().join("second.ready");
    let first_release = workspace.path().join("first.release");
    let second_release = workspace.path().join("second.release");
    let mut first = SyntheticOwnerProcess(Some(spawn_synthetic_owner_fixture(
        workspace.path(),
        state.path(),
        &first_ready,
        &first_release,
    )));
    wait_for_marker(&first_ready);
    let pid = fs::read_to_string(&first_ready)
        .expect("boundary PID")
        .parse::<u32>()
        .expect("numeric PID");
    #[allow(unsafe_code)]
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(
        fd >= 0,
        "pin exact boundary process: {}",
        io::Error::last_os_error()
    );
    #[allow(unsafe_code)]
    let pidfd = unsafe { fs::File::from_raw_fd(fd as i32) };

    let mut second = SyntheticOwnerProcess(Some(spawn_synthetic_owner_fixture(
        workspace.path(),
        state.path(),
        &second_ready,
        &second_release,
    )));
    wait_for_marker(&second_ready);
    let first_process = first.0.as_mut().expect("first application");
    let gateway_artifacts = fs::read_dir(state.path())
        .expect("fixture runtime directory")
        .map(|entry| entry.expect("runtime entry").file_name())
        .filter(|name| name.as_bytes().starts_with(b".cageforge-network-"))
        .collect::<Vec<_>>();
    assert!(
        gateway_artifacts.is_empty(),
        "a launched gateway still depends on host cleanup after application death: {gateway_artifacts:?}"
    );
    first_process
        .kill()
        .expect("SIGKILL owning application without Drop");
    first_process
        .wait()
        .expect("confirm owning application death");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut event = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        #[allow(unsafe_code)]
        let result = unsafe { libc::poll(&mut event, 1, 50) };
        if result > 0 && event.revents & libc::POLLIN != 0 {
            break;
        }
        if result < 0 {
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::Interrupted,
                "pidfd poll"
            );
        }
        assert!(
            Instant::now() < deadline,
            "application death left its Bubblewrap boundary running"
        );
    }
    assert!(
        second
            .0
            .as_mut()
            .expect("second application")
            .try_wait()
            .expect("neighbor status")
            .is_none()
    );
    let git = workspace.path().join(".git");
    assert!(
        git.is_dir(),
        "dead owner removed the live instance's mount target"
    );
    fs::write(second_release, b"release").expect("finish live instance");
    assert_fixture_success(
        second
            .0
            .take()
            .expect("second application")
            .wait_with_output()
            .expect("live instance output"),
    );
    assert!(
        !git.exists(),
        "final cleanup retained a dead owner's synthetic target"
    );
}

#[test]
fn separate_processes_with_different_tmpdirs_share_only_the_same_mount_target() {
    let workspace = TempDir::new().expect("temporary workspace");
    let fixture_state = TempDir::new().expect("fixture state");
    let first_tmp = TempDir::new().expect("first process TMPDIR");
    let second_tmp = TempDir::new().expect("second process TMPDIR");
    let first_ready = fixture_state.path().join("first.ready");
    let second_ready = fixture_state.path().join("second.ready");
    let first_release = workspace.path().join("first.release");
    let second_release = workspace.path().join("second.release");
    let git = workspace.path().join(".git");

    let first = spawn_synthetic_owner_fixture(
        workspace.path(),
        first_tmp.path(),
        &first_ready,
        &first_release,
    );
    wait_for_marker(&first_ready);
    let second = spawn_synthetic_owner_fixture(
        workspace.path(),
        second_tmp.path(),
        &second_ready,
        &second_release,
    );
    wait_for_marker(&second_ready);

    assert!(git.is_dir(), "shared synthetic target was not materialized");
    std::fs::write(&first_release, b"release").expect("release first fixture");
    assert_fixture_success(first.wait_with_output().expect("wait for first fixture"));
    assert!(
        git.is_dir(),
        "the first process removed a target still owned by the second process"
    );

    std::fs::write(&second_release, b"release").expect("release second fixture");
    assert_fixture_success(second.wait_with_output().expect("wait for second fixture"));
    assert!(
        !git.exists(),
        "the final process left a synthetic host target"
    );
}

#[test]
fn explicit_dev_shm_scope_remains_usable_without_exposing_backend_runtime() {
    let temp = TempDir::new().expect("temporary workspace");
    let shared = TempDir::new_in("/dev/shm").expect("shared-memory fixture");
    let output = shared.path().join("created.txt");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::absolute(shared.path()).expect("dev shm selector"),
                Access::ReadWrite,
            ),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", &format!("printf allowed > {}", output.display())])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(output).expect("shared output"),
        "allowed"
    );
}

#[test]
fn sandboxed_commands_cannot_attach_to_host_sysv_shared_memory() {
    let segment = SysvSharedMemory::new();
    for policy in [SandboxPolicy::workspace(), SandboxPolicy::full_access()] {
        let workspace = TempDir::new().expect("temporary workspace");
        let environment = EnvironmentSpec::inherit_all()
            .with_var(SYSV_SHARED_MEMORY_FIXTURE, "1")
            .expect("fixture environment")
            .with_var(SYSV_SHARED_MEMORY_ID, segment.identifier().to_string())
            .expect("shared-memory identifier environment");
        let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
            .expect("fixture command")
            .with_args(["--exact", "sysv_shared_memory_fixture", "--nocapture"])
            .expect("fixture arguments");
        let (command, effective, runtime) =
            request_with_environment(workspace.path(), policy, command, environment);
        let backend = backend();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn");

        assert_eq!(
            child.wait().expect("wait").code(),
            Some(0),
            "sandbox must enter an independent IPC namespace"
        );
    }
}

#[test]
fn sandboxed_commands_cannot_read_inherited_host_keyrings() {
    let key = SessionKey::new();
    for policy in [SandboxPolicy::workspace(), SandboxPolicy::full_access()] {
        let workspace = TempDir::new().expect("temporary workspace");
        let environment = EnvironmentSpec::inherit_all()
            .with_var(KEYRING_FIXTURE, "1")
            .expect("fixture environment")
            .with_var(KEYRING_ID, key.identifier().to_string())
            .expect("key identifier environment");
        let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
            .expect("fixture command")
            .with_args(["--exact", "keyring_read_fixture", "--nocapture"])
            .expect("fixture arguments");
        let (command, effective, runtime) =
            request_with_environment(workspace.path(), policy, command, environment);
        let backend = backend();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn");

        assert_eq!(
            child.wait().expect("wait").code(),
            Some(0),
            "sandbox must not read a host session keyring secret"
        );
    }
}

#[test]
fn unrestricted_filesystem_restores_host_shared_memory() {
    let workspace = TempDir::new().expect("temporary workspace");
    let shared = TempDir::new_in("/dev/shm").expect("shared-memory fixture");
    let output = shared.path().join("created.txt");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", &format!("printf allowed > {}", output.display())])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::full_access(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(output).expect("shared output"),
        "allowed"
    );
}

#[test]
fn post_handshake_command_start_failure_is_not_an_exit_status() {
    let workspace = TempDir::new().expect("temporary workspace");
    let missing_program = workspace.path().join("missing-command");
    let command = CommandSpec::new(&missing_program).expect("missing command path");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::full_access(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("setup handshake");

    let error = child
        .wait()
        .expect_err("helper command-start failure must be typed");
    let report = error.diagnostic_report();
    assert_eq!(report.operation.as_deref(), Some("create_process"));
    assert_eq!(report.causes.len(), 1);
    assert_eq!(report.causes[0].code, "linux_helper_command_start_failed");
    let LinuxBackendError::HardeningHelperRuntimeFailed { failure } = error else {
        panic!("unexpected error: {error}");
    };
    assert_eq!(failure.kind(), LinuxHelperRuntimeFailureKind::CommandStart);
    assert_eq!(failure.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn pre_release_command_start_failure_remains_a_setup_error() {
    let workspace = TempDir::new().expect("temporary workspace");
    let missing_program = workspace.path().join("missing-command");
    let command = CommandSpec::new(&missing_program).expect("missing command path");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("command start must fail before release"),
        Err(error) => error,
    };

    let LinuxBackendError::SetupHandshakeFailed {
        source: SetupHandshakeError::HelperRejected { failure },
        ..
    } = error
    else {
        panic!("unexpected error: {error}");
    };
    assert_eq!(failure.kind(), LinuxHelperSetupFailureKind::CommandStart);
    assert_eq!(failure.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn real_command_exit_126_remains_a_command_status() {
    let workspace = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "exit 126"])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::full_access(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("setup handshake");

    assert_eq!(child.wait().expect("command status").code(), Some(126));
}

#[test]
fn backend_coordination_state_is_hidden_from_restricted_and_unrestricted_commands() {
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    let state_root = PathBuf::from(format!("/tmp/.cageforge-linux-{uid}"));
    let attack = state_root.join(format!("sandbox-attack-{}", std::process::id()));
    let _ = std::fs::remove_dir(&attack);

    for policy in [SandboxPolicy::workspace(), SandboxPolicy::full_access()] {
        let workspace = TempDir::new().expect("temporary workspace");
        let command = CommandSpec::new("/bin/sh")
            .expect("shell")
            .with_args([
                "-c",
                &format!(
                    "if mkdir {} 2>/dev/null; then exit 17; else exit 0; fi",
                    attack.display()
                ),
            ])
            .expect("arguments");
        let (command, effective, runtime) = request(workspace.path(), policy, command);
        let backend = backend();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn");

        assert_eq!(child.wait().expect("wait").code(), Some(0));
        assert!(
            !attack.exists(),
            "sandbox modified backend coordination state"
        );
    }
}

#[test]
fn reserved_proc_mounts_fail_closed_before_launch() {
    let temp = TempDir::new().expect("temporary workspace");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::absolute("/proc").expect("proc selector"),
                Access::Deny,
            ),
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let error = match backend.spawn(prepared) {
        Ok(_) => panic!("reserved proc path must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        LinuxBackendError::FilesystemLoweringFailed { path, .. }
            if path == Path::new("/proc")
    ));
}

#[test]
fn disabling_proc_mount_masks_host_procfs() {
    let workspace = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "if test -e /proc/1/status; then exit 17; else exit 0; fi",
        ])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::workspace(), command);
    let backend = LinuxBackend::new(
        test_backend_config().with_proc_mount(cageforge_linux::ProcMountPolicy::Disabled),
    )
    .expect("backend without procfs");
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn restricted_network_capabilities_are_advertised_for_exact_gateway_enforcement() {
    let backend = backend();
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkEnabled)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkResolvedTargets)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkDomainRules)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkLocalAddressRestrictions)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkLocalIpcIsolation)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkLocalIpcRules)
    );
    assert!(
        backend
            .capabilities()
            .supports(BackendCapability::NetworkLocalIpcDenyRules)
    );
}

#[test]
fn http_proxy_reaches_only_an_exactly_authorized_loopback_target() {
    let (target, server) = start_http_server();
    let status = spawn_network_client(restricted_loopback_policy(), "http", target)
        .expect("restricted HTTP execution");
    let server_result = server.join().expect("HTTP server");
    assert_eq!(status.code(), Some(0));
    server_result.expect("HTTP server I/O");
}

#[test]
fn socks_proxy_reaches_only_an_exactly_authorized_loopback_target() {
    let (target, server) = start_http_server();
    let status = spawn_network_client(restricted_loopback_policy(), "socks", target)
        .expect("restricted SOCKS execution");
    let server_result = server.join().expect("HTTP server");
    assert_eq!(status.code(), Some(0));
    server_result.expect("HTTP server I/O");
}

#[test]
fn localhost_port_rule_applies_to_http_and_socks5() {
    let workspace = TempDir::new().expect("port-scope workspace");
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("live unlisted port");
    denied.set_nonblocking(true).expect("nonblocking listener");
    let denied_port = denied
        .local_addr()
        .expect("unlisted address")
        .port()
        .to_string();
    let backend = backend();
    for protocol in ["http", "socks5"] {
        let (allowed, server) = start_http_server();
        let template = include_str!("../../cageforge-config/examples/network-gateway.toml");
        let source = template.replace("localhost:8080", &format!("localhost:{}", allowed.port()));
        let profile = Config::from_toml(&source)
            .expect("gateway example")
            .resolve_for_platform("local-tools", PlatformId::Linux)
            .expect("local-tools profile");
        let network = profile.policy().network().clone();
        let command = CommandSpec::new("/bin/sh").expect("shell").with_args([
            "-c",
            r#"
                set -eu
                case "$1" in
                    http) proxy=$HTTP_PROXY ;;
                    socks5) proxy=$ALL_PROXY ;;
                esac
                fetch() {
                    /usr/bin/curl -q --noproxy '' --proxy "$proxy" --silent --show-error --max-time 5 "$@"
                }
                allowed=$(fetch -w '/%{http_code}' "http://localhost:$2/")
                [ "$allowed" = 'ok/200' ]
                if [ "$1" = http ]; then
                    status=$(fetch -o /dev/null -w '%{http_code}' "http://localhost:$3/")
                    [ "$status" = 403 ]
                else
                    status=0
                    fetch "http://localhost:$3/" || status=$?
                    [ "$status" = 97 ]
                fi
            "#,
            "port-scope", protocol, &allowed.port().to_string(), &denied_port,
        ]).expect("curl arguments");
        let (command, policy, context) = request(
            workspace.path(),
            SandboxPolicy::new(FilesystemPolicy::unrestricted(), network),
            command,
        );
        let prepared = backend
            .prepare(BackendRequest::new(&command, &policy), &context)
            .expect("prepare proxy client");
        let mut child = backend.spawn(prepared).expect("launch proxy client");
        let status = child.wait().expect("client exit");
        let mut stderr = String::new();
        child
            .stderr()
            .expect("client stderr")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        assert!(status.success(), "{protocol} client: {status}: {stderr}");
        server
            .join()
            .expect("allowed server")
            .expect("allowed request");
        assert_eq!(
            denied
                .accept()
                .expect_err("unlisted port received a connection")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn timed_out_protocol_handshake_releases_the_local_bridge_slot() {
    let (target, server) = start_http_server();
    let gateway = GatewayConfig::new()
        .with_handshake_timeout(Duration::from_millis(20))
        .expect("handshake timeout")
        .with_relay_idle_timeout(Duration::from_millis(20))
        .expect("relay idle timeout")
        .with_max_concurrent_connections(NonZeroUsize::new(1).expect("non-zero"))
        .expect("connection limit");
    let backend = LinuxBackend::new(test_backend_config().with_network_gateway(gateway))
        .expect("limited Linux backend");
    let status = spawn_network_client_with_backend(
        &backend,
        restricted_loopback_policy(),
        "stalled-proxy-slot",
        target,
    )
    .expect("restricted execution");
    if !status.success() {
        let _ = send_direct_request(target);
    }
    let server_result = server.join().expect("HTTP server");

    assert_eq!(status.code(), Some(0));
    server_result.expect("HTTP server I/O");
}

#[test]
fn concurrent_backend_instances_own_independent_gateway_lifecycles() {
    let (first_target, first_server) = start_http_server();
    let (second_target, second_server) = start_http_server();
    let first = thread::spawn(move || {
        spawn_network_client(restricted_loopback_policy(), "http", first_target)
            .expect("first restricted execution")
    });
    let second = thread::spawn(move || {
        spawn_network_client(restricted_loopback_policy(), "http", second_target)
            .expect("second restricted execution")
    });

    let first_status = first.join().expect("first backend thread");
    let second_status = second.join().expect("second backend thread");
    let first_server_result = first_server.join().expect("first HTTP server");
    let second_server_result = second_server.join().expect("second HTTP server");
    assert!(first_status.success());
    assert!(second_status.success());
    first_server_result.expect("first HTTP server I/O");
    second_server_result.expect("second HTTP server I/O");
}

#[test]
fn denied_domain_cannot_reach_a_live_host_target_through_the_gateway() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("target listener");
    let target = listener.local_addr().expect("target address");
    let network = NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted);
    let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
    let status =
        spawn_network_client(policy, "http-denied", target).expect("denied HTTP execution");
    assert_eq!(status.code(), Some(0));
    listener
        .set_nonblocking(true)
        .expect("non-blocking target listener");
    assert!(
        listener.accept().is_err(),
        "denied target received a connection"
    );
}

#[test]
fn disabled_network_blocks_direct_loopback_connections() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("target listener");
    let target = listener.local_addr().expect("target address");
    let status = spawn_network_client(SandboxPolicy::workspace(), "direct-denied", target)
        .expect("disabled-network execution");

    assert_eq!(status.code(), Some(0));
    listener
        .set_nonblocking(true)
        .expect("non-blocking target listener");
    assert!(listener.accept().is_err());
}

#[test]
fn disabled_network_blocks_pathname_unix_datagrams_sent_with_sendmsg() {
    let workspace = TempDir::new().expect("temporary workspace");
    let unix_target = workspace.path().join("disabled-network.sock");
    let unix_listener = UnixDatagram::bind(&unix_target).expect("Unix datagram target");
    let environment = EnvironmentSpec::inherit_all()
        .with_var(DISABLED_NETWORK_UNIX_BYPASS_FIXTURE, "1")
        .expect("fixture environment")
        .with_var(UNIX_SOCKET_BYPASS_TARGET, unix_target.as_os_str())
        .expect("Unix target environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args([
            "--exact",
            "disabled_network_unix_bypass_fixture",
            "--nocapture",
        ])
        .expect("fixture arguments");
    let (command, effective, runtime) = request_with_environment(
        workspace.path(),
        SandboxPolicy::workspace(),
        command,
        environment,
    );
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_no_unix_datagram(&unix_listener, "disabled network");
}

#[test]
fn unrestricted_network_preserves_direct_loopback_connections() {
    let (target, server) = start_http_server();
    let status = spawn_network_client(SandboxPolicy::full_access(), "direct", target)
        .expect("unrestricted-network execution");
    let server_result = server.join().expect("HTTP server");

    assert_eq!(status.code(), Some(0));
    server_result.expect("HTTP server I/O");
}

#[test]
fn proxy_routed_process_cannot_connect_directly_or_open_the_gateway_unix_socket() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("target listener");
    let target = listener.local_addr().expect("target address");
    let direct = spawn_network_client(restricted_loopback_policy(), "direct-denied", target)
        .expect("direct bypass test");
    assert_eq!(direct.code(), Some(0));

    let unix = spawn_network_client(restricted_loopback_policy(), "unix-denied", target)
        .expect("Unix bypass test");
    assert_eq!(unix.code(), Some(0));
}

fn verify_offline_client_identity(listener: &UnixListener) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => panic!("offline client failed to connect: {result:?}"),
        }
    };
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("bound IPC read");
    let mut reported = [0; 4];
    client
        .read_exact(&mut reported)
        .expect("namespace PID from client");
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::getsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut length,
        )
    };
    assert_eq!(
        result,
        0,
        "peer credentials: {}",
        io::Error::last_os_error()
    );
    let status =
        fs::read_to_string(format!("/proc/{}/status", credentials.pid)).expect("live native peer");
    let guest_pid: u32 = status
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))
        .and_then(|ids| ids.split_whitespace().last())
        .expect("innermost namespace PID")
        .parse()
        .expect("PID");
    assert_eq!(
        guest_pid,
        u32::from_ne_bytes(reported),
        "service must see the command as its peer"
    );
    client.write_all(&[1]).expect("acknowledge the client");
}

// Probe the specific right independently of the backend. An ABI number
// cannot predict which operations the running kernel permits.
#[allow(unsafe_code)]
fn kernel_accepts_resolve_unix() -> bool {
    let right = 1_u64 << 16;
    // SAFETY: the ruleset starts with the handled_access_fs field. The
    // buffer lives through the call and a successful call returns a new fd.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &right,
            size_of_val(&right),
            0,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        assert!(
            matches!(
                error.raw_os_error(),
                Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
            ),
            "unexpected Landlock probe failure: {error}"
        );
        return false;
    }
    // SAFETY: this test owns the returned descriptor.
    drop(unsafe { fs::File::from_raw_fd(fd as i32) });
    true
}

#[test]
fn offline_only_connects_to_an_explicit_unix_socket() {
    let backend = backend();
    let workspace = TempDir::new().expect("workspace");
    let directory = workspace
        .path()
        .canonicalize()
        .expect("canonical socket directory");
    let path = directory.join("allowed.sock");
    let allowed = UnixListener::bind(&path).expect("allowed listener");
    let neighbor = UnixListener::bind(directory.join("neighbor.sock")).expect("neighbor listener");
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("live TCP listener");
    fs::write(
        directory.join("address"),
        tcp.local_addr().expect("listener address").to_string(),
    )
    .expect("publish address");
    allowed.set_nonblocking(true).expect("nonblocking listener");
    neighbor
        .set_nonblocking(true)
        .expect("nonblocking listener");
    tcp.set_nonblocking(true).expect("nonblocking listener");
    for mode in ["offline-socket", "offline-no-socket"] {
        let mut network = NetworkPolicy::disabled();
        if mode == "offline-socket" {
            let source = include_str!("../../cageforge-config/examples/local-ipc-platforms.toml")
                .replace(
                    "/run/tool/service.sock",
                    path.to_str().expect("fixture socket path"),
                );
            network = Config::from_toml(&source)
                .expect("local IPC example")
                .resolve_default_for_platform(PlatformId::Linux)
                .expect("host IPC profile")
                .policy()
                .network()
                .clone();
        }
        assert_eq!(network.mode(), cageforge_policy::NetworkMode::Disabled);
        let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
        let (command, effective, context) = request_with_environment(
            workspace.path(),
            policy,
            network_client_command(),
            unix_network_environment(mode, &path),
        );
        let prepared = backend.prepare(BackendRequest::new(&command, &effective), &context);
        if mode == "offline-socket" && !kernel_accepts_resolve_unix() {
            assert!(
                std::env::var_os("CAGEFORGE_REQUIRE_OFFLINE_UNIX").is_none(),
                "positive CI lane requires Landlock RESOLVE_UNIX"
            );
            assert!(matches!(
                prepared,
                Err(LinuxBackendError::OfflineUnixSocketUnavailable { .. })
            ));
            continue;
        }
        let prepared = prepared.expect("offline preparation");
        let mut child = backend.spawn(prepared).expect("offline launch");
        if mode == "offline-socket" {
            verify_offline_client_identity(&allowed);
        }
        let status = child.wait().expect("child exit");
        if !status.success() {
            let mut diagnostics = String::new();
            if let Some(stderr) = child.stderr() {
                stderr
                    .read_to_string(&mut diagnostics)
                    .expect("child diagnostics");
            }
            panic!("offline fixture {mode} exited {status}: {diagnostics}");
        }
        assert_eq!(
            allowed.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            neighbor.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            tcp.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn restricted_unix_socket_policy_allows_only_the_exact_path() {
    let temp = TempDir::new().expect("temporary workspace");
    let allowed_path = temp.path().join("allowed.sock");
    let denied_path = temp.path().join("denied.sock");
    let allowed_listener = UnixListener::bind(&allowed_path).expect("allowed listener");
    let denied_listener = UnixListener::bind(&denied_path).expect("denied listener");
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("example.com", DomainAccess::Allow)
        .expect("domain policy")
        .with_local_ipc(
            LocalIpcEndpoint::unix_socket(allowed_path.clone()).expect("absolute socket"),
            DomainAccess::Allow,
        )
        .expect("Unix socket policy");
    let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
    let backend = backend();
    let command = network_client_command();
    let (command, effective, runtime) = request_with_environment(
        temp.path(),
        policy.clone(),
        command,
        unix_network_environment("unix-allowed", &allowed_path),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("local IPC preflight");
    let mut child = backend.spawn(prepared).expect("local IPC spawn");
    let status = child.wait().expect("allowed wait");
    if !status.success() {
        let mut stderr = String::new();
        child
            .stderr()
            .expect("allowed stderr")
            .read_to_string(&mut stderr)
            .expect("allowed stderr read");
        panic!("allowed local IPC fixture failed with {status}: {stderr}");
    }
    let (mut stream, _) = allowed_listener.accept().expect("allowed accept");
    let mut payload = [0; 7];
    stream.read_exact(&mut payload).expect("allowed payload");
    assert_eq!(&payload, b"allowed");

    let (command, effective, runtime) = request_with_environment(
        temp.path(),
        policy,
        network_client_command(),
        unix_network_environment("unix-path-denied", &denied_path),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("denied local IPC preflight");
    let mut child = backend.spawn(prepared).expect("denied local IPC spawn");
    assert_eq!(child.wait().expect("denied wait").code(), Some(0));
    denied_listener
        .set_nonblocking(true)
        .expect("nonblocking denied listener");
    assert!(
        denied_listener.accept().is_err(),
        "denied socket accepted a client"
    );
}

#[test]
fn restricted_unix_socket_policy_survives_direct_network_access() {
    let temp = TempDir::new().expect("temporary workspace");
    let allowed_path = temp.path().join("allowed.sock");
    let denied_path = temp.path().join("denied.sock");
    let denied_listener = UnixListener::bind(&denied_path).expect("denied listener");
    let network = NetworkPolicy::enabled()
        .with_local_network_access(LocalNetworkAccess::Allow)
        .with_unix_socket_mode(UnixSocketMode::Restricted)
        .with_unix_socket(&allowed_path, DomainAccess::Allow)
        .expect("Unix socket policy");
    let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
    let backend = backend();
    let (command, effective, runtime) = request_with_environment(
        temp.path(),
        policy,
        network_client_command(),
        unix_network_environment("unix-path-denied", &denied_path),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("denied local IPC preflight");
    let mut child = backend.spawn(prepared).expect("denied local IPC spawn");
    assert_eq!(child.wait().expect("denied wait").code(), Some(0));
    denied_listener
        .set_nonblocking(true)
        .expect("nonblocking denied listener");
    assert!(
        denied_listener.accept().is_err(),
        "direct network access bypassed the Unix-socket allowlist"
    );
}

#[test]
fn enabled_unix_socket_policy_rejects_only_the_explicit_deny_path() {
    let temp = TempDir::new().expect("temporary workspace");
    let allowed_path = temp.path().join("allowed.sock");
    let denied_path = temp.path().join("denied.sock");
    let allowed_listener = UnixListener::bind(&allowed_path).expect("allowed listener");
    let denied_listener = UnixListener::bind(&denied_path).expect("denied listener");
    let network = NetworkPolicy::enabled()
        .with_unix_socket_mode(UnixSocketMode::Enabled)
        .with_unix_socket(&denied_path, DomainAccess::Deny)
        .expect("Unix socket deny policy");
    let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
    let backend = backend();

    let (command, effective, runtime) = request_with_environment(
        temp.path(),
        policy.clone(),
        network_client_command(),
        unix_network_environment("unix-allowed", &allowed_path),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("local IPC deny preflight");
    let mut child = backend.spawn(prepared).expect("local IPC deny spawn");
    assert_eq!(child.wait().expect("allowed wait").code(), Some(0));
    let (mut stream, _) = allowed_listener.accept().expect("allowed accept");
    let mut payload = [0; 7];
    stream.read_exact(&mut payload).expect("allowed payload");
    assert_eq!(&payload, b"allowed");

    let (command, effective, runtime) = request_with_environment(
        temp.path(),
        policy,
        network_client_command(),
        unix_network_environment("unix-path-denied", &denied_path),
    );
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("denied local IPC preflight");
    let mut child = backend.spawn(prepared).expect("denied local IPC spawn");
    assert_eq!(child.wait().expect("denied wait").code(), Some(0));
    denied_listener
        .set_nonblocking(true)
        .expect("nonblocking denied listener");
    assert!(
        denied_listener.accept().is_err(),
        "denied socket accepted a client"
    );
}

#[test]
fn proxy_routing_rejects_unrestricted_pathname_unix_socket_access() {
    let workspace = TempDir::new().expect("temporary workspace");
    let network = NetworkPolicy::unrestricted()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("example.com", DomainAccess::Allow)
        .expect("domain rule");
    let policy = SandboxPolicy::new(FilesystemPolicy::unrestricted(), network);
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) = request(workspace.path(), policy, command);
    let backend = backend();
    let error = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect_err("proxy routing cannot preserve unrestricted Unix sockets");

    assert!(matches!(
        error,
        LinuxBackendError::UnsupportedNetworkCombination(
            NetworkCombinationError::ProxyRequiresUnixSocketIsolation
        )
    ));
}

#[test]
fn restricted_filesystem_keeps_common_seccomp_with_direct_network() {
    assert_common_seccomp_policy(
        NetworkPolicy::enabled().with_local_network_access(LocalNetworkAccess::Allow),
    );
}

#[test]
fn proxy_routed_network_rejects_socketpair_pathname_reconnect() {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("example.com", DomainAccess::Allow)
        .expect("domain rule");
    assert_common_seccomp_policy(network);
}

fn assert_common_seccomp_policy(network: NetworkPolicy) {
    let workspace = TempDir::new().expect("temporary workspace");
    let unix_target = workspace.path().join("target.sock");
    let unix_listener = UnixDatagram::bind(&unix_target).expect("Unix datagram target");
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
    ]);
    let policy = SandboxPolicy::new(filesystem, network);
    let environment = EnvironmentSpec::inherit_all()
        .with_var(COMMON_SECCOMP_FIXTURE, "1")
        .expect("fixture environment")
        .with_var(UNIX_SOCKET_BYPASS_TARGET, unix_target.as_os_str())
        .expect("Unix target environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args(["--exact", "common_seccomp_fixture", "--nocapture"])
        .expect("fixture arguments");
    let (command, effective, runtime) =
        request_with_environment(workspace.path(), policy, command, environment);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_no_unix_datagram(&unix_listener, "socketpair endpoint");
}

fn assert_no_unix_datagram(listener: &UnixDatagram, source: &str) {
    listener
        .set_nonblocking(true)
        .expect("set Unix datagram listener non-blocking");
    let mut datagram = [0; 16];
    loop {
        match listener.recv(&mut datagram) {
            Ok(size) => panic!(
                "{source} reached pathname Unix target: {:?}",
                &datagram[..size]
            ),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
            Err(error) => panic!("unexpected Unix datagram receive error: {error:?}"),
        }
    }
}

#[test]
fn restricted_child_has_no_new_privs() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            "while IFS= read line; do case \"$line\" in NoNewPrivs:*) set -- $line; printf \"%s\\n\" \"$2\";; esac; done < /proc/self/status",
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let command = command.with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout()
        .expect("captured stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(
        status.code(),
        Some(0),
        "stdout: {stdout:?}, stderr: {stderr:?}"
    );
    assert_eq!(stdout.trim(), "1");
}

#[test]
fn sandboxed_commands_drop_capabilities_for_namespace_root() {
    if std::env::var_os(NAMESPACE_ROOT_CAPABILITY_FIXTURE).is_none() {
        let output = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--"])
            .arg(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "sandboxed_commands_drop_capabilities_for_namespace_root",
                "--nocapture",
            ])
            .env(NAMESPACE_ROOT_CAPABILITY_FIXTURE, "1")
            .output()
            .expect("run namespace-root fixture");
        assert_fixture_success(output);
        return;
    }

    #[allow(unsafe_code)]
    let effective_user = unsafe { libc::geteuid() };
    assert_eq!(effective_user, 0, "fixture must run as namespace root");

    for policy in [SandboxPolicy::workspace(), SandboxPolicy::full_access()] {
        let workspace = TempDir::new().expect("temporary workspace");
        let command = CommandSpec::new("/bin/sh")
            .expect("shell")
            .with_args([
                "-c",
                "grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb):' /proc/self/status",
            ])
            .expect("arguments");
        let (command, effective, runtime) = request(workspace.path(), policy, command);
        // This fixture runs inside a separate user namespace. Give its
        // symbolic temporary scopes the unique workspace root so it cannot
        // observe or race a synthetic `/tmp/.git` owned by a host-uid test.
        let runtime = runtime
            .with_tmpdir(workspace.path())
            .expect("fixture temporary directory")
            .with_slash_tmp(workspace.path())
            .expect("fixture conventional temporary directory");
        let command = command.with_stdio(StdioSpec::captured());
        let backend = backend();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn");
        let mut stdout = String::new();
        let mut stderr = String::new();
        child
            .stdout()
            .expect("captured stdout")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        child
            .stderr()
            .expect("captured stderr")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        let status = child.wait().expect("wait");
        assert_eq!(status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");

        let capability_values = stdout
            .lines()
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name, value.trim()))
            .collect::<Vec<_>>();
        assert_eq!(capability_values.len(), 5, "unexpected status: {stdout:?}");
        for (name, value) in capability_values {
            assert_eq!(
                value, "0000000000000000",
                "sandbox retained {name}: {value}"
            );
        }
    }
}

#[test]
fn sandboxed_commands_cannot_create_nested_user_namespaces() {
    assert!(
        Path::new("/usr/bin/unshare").is_file(),
        "native test requires util-linux unshare"
    );
    for policy in [SandboxPolicy::workspace(), SandboxPolicy::full_access()] {
        let workspace = TempDir::new().expect("temporary workspace");
        let command = CommandSpec::new("/usr/bin/unshare")
            .expect("unshare command")
            .with_args(["--user", "/bin/true"])
            .expect("fixture arguments");
        let (command, effective, runtime) = request(workspace.path(), policy, command);
        let backend = backend();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .expect("preflight");
        let mut child = backend.spawn(prepared).expect("spawn");

        assert_ne!(
            child.wait().expect("wait").code(),
            Some(0),
            "sandbox must deny unmodelled nested user namespaces"
        );
    }
}

#[test]
fn restricted_child_cannot_create_core_dumps() {
    let workspace = TempDir::new().expect("temporary workspace");
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
    ]);
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let environment = EnvironmentSpec::inherit_all()
        .with_var(CORE_LIMIT_FIXTURE, "1")
        .expect("fixture environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args(["--exact", "core_limit_fixture", "--nocapture"])
        .expect("fixture arguments");
    let (command, effective, runtime) =
        request_with_environment(workspace.path(), policy, command, environment);
    let command = command.with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout()
        .expect("captured stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
}

#[test]
fn restricted_child_has_trusted_ptrace_guard_after_exec() {
    let workspace = TempDir::new().expect("temporary workspace");
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
    ]);
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let environment = EnvironmentSpec::inherit_all()
        .with_var(TRACER_GUARD_FIXTURE, "1")
        .expect("fixture environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args(["--exact", "tracer_guard_fixture", "--nocapture"])
        .expect("fixture arguments");
    let (command, effective, runtime) =
        request_with_environment(workspace.path(), policy, command, environment);
    let command = command.with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout()
        .expect("captured stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
}

#[test]
fn restricted_child_allows_generic_fork_exec_descendant() {
    let workspace = TempDir::new().expect("temporary workspace");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
        ]),
        NetworkPolicy::disabled(),
    );
    let environment = EnvironmentSpec::inherit_all()
        .with_var(FORK_EXEC_FIXTURE, "1")
        .expect("fixture environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args(["--exact", "fork_exec_fixture", "--nocapture"])
        .expect("fixture arguments");
    let (command, effective, runtime) =
        request_with_environment(workspace.path(), policy, command, environment);
    let command = command.with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout()
        .expect("captured stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
}

#[test]
fn restricted_child_cannot_escape_tracer_with_clone_untraced() {
    let workspace = TempDir::new().expect("temporary workspace");
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
    ]);
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let environment = EnvironmentSpec::inherit_all()
        .with_var(CLONE_UNTRACED_FIXTURE, "1")
        .expect("fixture environment");
    let command = CommandSpec::new(std::env::current_exe().expect("test executable"))
        .expect("fixture command")
        .with_args(["--exact", "clone_untraced_fixture", "--nocapture"])
        .expect("fixture arguments");
    let (command, effective, runtime) =
        request_with_environment(workspace.path(), policy, command, environment);
    let command = command.with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout()
        .expect("captured stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
}

#[test]
fn late_first_poll_preserves_exit_before_timeout() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "exit 37"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let command = command.with_timeout(Duration::from_millis(500));
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    thread::sleep(Duration::from_millis(750));
    let status = child
        .try_wait()
        .expect("exit before deadline")
        .expect("already exited");
    assert_eq!(status.code(), Some(37));
    assert_eq!(child.wait().unwrap(), status);
    assert_eq!(child.try_wait().unwrap(), Some(status));
}

#[test]
fn timeout_kills_the_bubblewrap_boundary_and_reports_typed_error() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "sleep 2"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let command = command.with_timeout(Duration::from_millis(50));
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let error = child
        .wait()
        .expect_err("sleep must exceed the configured timeout");
    assert!(matches!(error, LinuxBackendError::ProcessTimedOut));
    assert!(matches!(
        child.try_wait(),
        Err(LinuxBackendError::ProcessTimedOut)
    ));
    child.kill().expect("timeout already reaped the boundary");
}

#[test]
fn polling_cannot_bypass_the_prepared_timeout_policy() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "sleep 2"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let command = command.with_timeout(Duration::from_millis(20));
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    std::thread::sleep(Duration::from_millis(40));

    assert!(matches!(
        child.try_wait(),
        Err(LinuxBackendError::ProcessTimedOut)
    ));
    assert!(matches!(
        child.wait(),
        Err(LinuxBackendError::ProcessTimedOut)
    ));
    child.kill().expect("timeout already reaped the boundary");
}

#[test]
fn blocking_stdio_cannot_bypass_the_prepared_timeout_policy() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "sleep 2"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let command = command
        .with_timeout(Duration::from_millis(50))
        .with_stdio(StdioSpec::captured());
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let started = Instant::now();
    let mut output = Vec::new();

    child
        .stdout()
        .expect("captured stdout")
        .read_to_end(&mut output)
        .expect("watchdog closes stdout");

    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(matches!(
        child.wait(),
        Err(LinuxBackendError::ProcessTimedOut)
    ));
}

#[test]
fn timeout_terminates_the_complete_pid_namespace_process_tree() {
    let workspace = TempDir::new().expect("temporary workspace");
    let marker = workspace.path().join("late-write");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!("(sleep 0.25; printf escaped > {}) & wait", marker.display()),
        ])
        .expect("arguments");
    let (command, effective, runtime) =
        request(workspace.path(), SandboxPolicy::workspace(), command);
    let command = command.with_timeout(Duration::from_millis(50));
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    assert!(matches!(
        child.wait(),
        Err(LinuxBackendError::ProcessTimedOut)
    ));
    thread::sleep(Duration::from_millis(350));
    assert!(
        !marker.exists(),
        "timed-out descendant survived the boundary"
    );
}

#[test]
fn dropping_a_running_child_terminates_the_boundary() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "sleep 30"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let child = backend.spawn(prepared).expect("spawn");
    let pid = child.id();
    drop(child);

    for _ in 0..100 {
        #[allow(unsafe_code)]
        let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("dropped sandbox boundary is still alive: {pid}");
}

#[test]
fn explicit_kill_confirms_and_cleans_the_boundary() {
    let temp = TempDir::new().expect("temporary workspace");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args(["-c", "sleep 30"])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");

    child.kill().expect("kill confirms the boundary");

    assert_eq!(child.try_wait().unwrap(), Some(ChildCompletion::Terminated));
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap(), ChildCompletion::Terminated);
}

#[test]
fn read_only_carveout_remains_read_only_under_workspace_write() {
    let temp = TempDir::new().expect("temporary workspace");
    let readonly = temp.path().join("readonly.txt");
    std::fs::write(&readonly, "original").expect("readonly fixture");
    let rule = FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
        .with_read_only_subpath(PathSelector::workspace("readonly.txt").expect("selector"))
        .expect("carveout");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::root(), Access::Read),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            rule,
        ]),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!(
                "if printf changed > {}; then exit 17; else exit 0; fi",
                readonly.display()
            ),
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let mut stderr = String::new();
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stderr: {stderr:?}");
    assert_eq!(
        std::fs::read_to_string(readonly).expect("read fixture"),
        "original"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn symlink_inside_workspace_cannot_escape_the_mounted_root() {
    let temp = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let link = temp.path().join("escape");
    std::os::unix::fs::symlink(outside.path(), &link).expect("symlink");
    let escaped = outside.path().join("escaped.txt");
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!(
                "if printf escaped > {}; then exit 17; else exit 0; fi",
                temp.path().join("escape/escaped.txt").display()
            ),
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    let mut child = backend.spawn(prepared).expect("spawn");
    let mut stderr = String::new();
    child
        .stderr()
        .expect("captured stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0), "stderr: {stderr:?}");
    assert!(!escaped.exists(), "symlink escaped the workspace mount");
}

#[test]
fn explicit_workspace_symlink_scope_cannot_bind_an_external_directory() {
    let temp = TempDir::new().expect("temporary workspace");
    let outside = TempDir::new_in("/var/tmp").expect("outside directory");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "outside-secret").expect("secret");
    let link = temp.path().join("expose");
    std::os::unix::fs::symlink(outside.path(), &link).expect("symlink");
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
            FilesystemRule::new(
                PathSelector::workspace("expose").expect("workspace symlink selector"),
                Access::ReadWrite,
            ),
        ])
        .dangerously_allow_git_write(),
        NetworkPolicy::disabled(),
    );
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            &format!(
                "if cat {} >/dev/null; then exit 17; else exit 0; fi",
                link.join("secret.txt").display()
            ),
        ])
        .expect("arguments");
    let (command, effective, runtime) = request(temp.path(), policy, command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");
    assert!(matches!(
        backend.spawn(prepared),
        Err(LinuxBackendError::FilesystemLoweringFailed {
            source: FilesystemLoweringError::WritableSymlinkMount { .. },
            ..
        })
    ));
    assert_eq!(
        std::fs::read_to_string(secret).expect("host secret"),
        "outside-secret"
    );
}

#[test]
fn symlinked_workspace_root_is_rejected_before_bubblewrap() {
    let temp = TempDir::new().expect("temporary workspace");
    let real_workspace = temp.path().join("real");
    std::fs::create_dir(&real_workspace).expect("real workspace");
    let workspace_alias = temp.path().join("alias");
    std::os::unix::fs::symlink(&real_workspace, &workspace_alias).expect("workspace symlink");
    let command = CommandSpec::new("/bin/true").expect("command");
    let (command, effective, runtime) =
        request(&workspace_alias, SandboxPolicy::workspace(), command);
    let backend = backend();
    let prepared = backend
        .prepare(BackendRequest::new(&command, &effective), &runtime)
        .expect("preflight");

    assert!(matches!(
        backend.spawn(prepared),
        Err(LinuxBackendError::FilesystemLoweringFailed {
            source: FilesystemLoweringError::WritableSymlinkMount { .. },
            ..
        })
    ));
}

#[test]
fn grouped_globs_cover_new_denies_on_repeated_launches() {
    let temp = TempDir::new().unwrap();
    let tree = temp.path().join("project/deep");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("file.key"), "key").unwrap();
    let backend = backend();
    for name in ["first.pem", "new.pem"] {
        std::fs::write(tree.join(name), "secret").unwrap();
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite),
                FilesystemRule::workspace_glob("project/**/*.key", Access::Deny).unwrap(),
                FilesystemRule::workspace_glob("project/**/*.pem", Access::Deny).unwrap(),
            ]),
            NetworkPolicy::disabled(),
        );
        let command=CommandSpec::new("/bin/sh").unwrap().with_args(["-c",&format!(
            "cd '{}' || exit 10; echo ok > public && cat public || exit 11; for f in file.key {name}; do if cat \"$f\" || echo changed > \"$f\"; then exit 12; fi; done; exit 0",tree.display()
        )]).unwrap();
        let (command, effective, runtime) = request(temp.path(), policy, command);
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &runtime)
            .unwrap();
        assert_eq!(
            backend.spawn(prepared).unwrap().wait().unwrap().code(),
            Some(0)
        );
        assert_eq!(std::fs::read(tree.join(name)).unwrap(), b"secret");
        assert_eq!(std::fs::read(tree.join("file.key")).unwrap(), b"key");
    }
}
