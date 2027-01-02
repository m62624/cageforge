// SPDX-License-Identifier: Apache-2.0

//! Run the published Windows network profiles with the facade and native backend.

use cageforge::{Cageforge, Config, PlatformId, Sandbox};
use cageforge_windows::{
    WindowsBackend, WindowsBackendConfig, WindowsBackendMode, windows_runtime_roots,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

#[test]
#[ignore = "requires Windows 11 with both ACL and MXC proxy receivers"]
fn cidr_routes() {
    for backend in [WindowsBackendMode::Acl, WindowsBackendMode::Mxc] {
        eprintln!("Checking CIDR routes on {backend:?}");
        super::cidr::check(backend);
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC proxy setup"]
fn mxc_parallel_sessions_and_one_shot_keep_distinct_routes_and_private_temp() {
    super::cidr::check_parallel_mxc();
}

#[test]
#[ignore = "requires Windows 11 with MXC proxy setup"]
fn mxc_proxy_reaps_descendants_on_timeout_and_shutdown() {
    super::windows_mxc::check_proxy_tree_completion();
}

#[test]
#[ignore = "requires Windows with completed ACL setup"]
fn private_temp_is_local_to_one_acl_session() {
    super::windows_mxc::check_private_temp(WindowsBackendMode::Acl);
}

#[test]
#[ignore = "requires Windows with completed ACL setup and the Windows test fixture"]
fn bare_cmd_preserves_parenthesized_paths() {
    super::windows_mxc::check_cmd_paths(WindowsBackendMode::Acl);
}

#[test]
#[ignore = "requires Windows with completed ACL setup"]
fn private_temp_requires_explicit_cmd_for_batch_files() {
    super::windows_mxc::check_private_temp_batch_files(WindowsBackendMode::Acl);
}

// The origin accepts one request per API and backend. Keep the wait bounded
// so a failed launch cannot strand the test in accept().
fn serve(listener: TcpListener, expected: usize) {
    listener.set_nonblocking(true).unwrap();
    for _ in 0..expected {
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "missing HTTP request");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut lines = BufReader::new((&stream).take(8192)).lines();
        assert!(
            lines
                .next()
                .unwrap()
                .unwrap()
                .starts_with("GET /probe HTTP/")
        );
        while !lines.next().unwrap().unwrap().is_empty() {}
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified")
            .unwrap();
    }
}

#[test]
#[ignore = "requires Windows 11 with MXC, network support and completed ACL setup"]
fn online_profiles_reach_the_origin_from_both_rust_apis() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/probe");
    let args = ["-q", "-fsS", "--max-time", "10", &url];
    let curl = windows_runtime_roots()[0].join("curl.exe");
    let source = include_str!("../../../cageforge-config/examples/runnable/windows/network.toml")
        .replace("127.0.0.1:8080", &address.to_string());
    let config = Config::from_toml(&source).unwrap();
    let helpers = Cageforge::helpers().embedded().unwrap();
    let cases = [
        ("proxy", WindowsBackendMode::Mxc),
        ("mxc-proxy", WindowsBackendMode::Mxc),
        ("acl-proxy", WindowsBackendMode::Acl),
        ("direct", WindowsBackendMode::Mxc),
    ];
    let server = std::thread::spawn(move || serve(listener, cases.len() * 2));
    for (name, mode) in cases {
        let workspace = tempfile::tempdir().unwrap();
        let profile = config
            .resolve_for_platform(name, PlatformId::Windows)
            .unwrap();
        let sandbox = Sandbox::from_profile(&profile, workspace.path(), None).unwrap();
        let session = sandbox.start().unwrap();
        let output = session.command(&curl).args(args).output().unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert_eq!(output.stdout, b"verified");
        session.shutdown().unwrap();

        let plan = sandbox.one_shot().command(&curl).args(args).plan().unwrap();
        let launch = plan.into_authorized().unwrap();
        let native = WindowsBackendConfig::new()
            .with_helpers(&helpers)
            .unwrap()
            .with_backend(launch.windows_backend())
            .with_network_gateway(launch.gateway().clone());
        let backend = WindowsBackend::new(native).unwrap();
        assert_eq!(backend.mode(), mode);
        let prepared = backend.prepare(launch.request(), launch.context()).unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        let mut body = Vec::new();
        child.take_stdout().unwrap().read_to_end(&mut body).unwrap();
        assert!(child.wait().unwrap().success(), "{name}");
        assert_eq!(body, b"verified");
    }
    server.join().unwrap();
}
