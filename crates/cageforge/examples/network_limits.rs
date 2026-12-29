// SPDX-License-Identifier: Apache-2.0

//! Share a download budget between commands. Each transfer spends eight bytes.
//! Run with `acl` or `mxc` on Windows after preparing Proxy.

use cageforge::{
    DomainAccess, GrantAuthority, NetworkLimits, PermissionMode, PermissionScope, PolicyCeiling,
    RunError, Sandbox,
};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn limits(bytes: u64, connections: u32) -> NetworkLimits {
    NetworkLimits {
        bytes: Some(NonZeroU64::new(bytes).unwrap()),
        connections: Some(NonZeroU32::new(connections).unwrap()),
    }
}

fn main() -> Result {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let address = server.local_addr()?.to_string();
    let started = serve(server);
    let owner = PolicyCeiling::builder()
        .network_limits(limits(24, 2))
        .build()?;
    let builder = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .ceiling(&owner)
        .network_limits(limits(16, 1))
        .net(&address, DomainAccess::Allow);
    #[cfg(target_os = "windows")]
    let (builder, curl) = {
        use cageforge::WindowsBackendMode;
        let engine = match std::env::args().nth(1).as_deref() {
            Some("acl") => WindowsBackendMode::Acl,
            Some("mxc") => WindowsBackendMode::Mxc,
            None => WindowsBackendMode::Auto,
            _ => return Err("choose acl or mxc, or omit the backend".into()),
        };
        (
            builder
                .windows_backend(engine)
                .windows_os_pipes()
                .windows_os_sockets(),
            cageforge::windows_runtime_roots()[0].join("curl.exe"),
        )
    };
    #[cfg(not(target_os = "windows"))]
    let curl = std::path::PathBuf::from("/usr/bin/curl");

    let sandbox = builder.build()?;
    let host = GrantAuthority::new();
    let session = sandbox.start()?;
    let download = |path: &str| {
        session
            .command(&curl)
            .args(["-q", "-fsS", "--max-time", "45"])
            .arg(format!("http://{address}/{path}"))
    };
    let get = || download("data").output();
    // Cancel a transfer halfway through its response. The next command
    // gets the free slot, but the eight bytes already read stay charged.
    let mut client = download("hold").arg("--no-buffer").spawn()?;
    let mut partial = started.recv_timeout(Duration::from_secs(30))?;
    partial.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nverified")?;
    let mut bytes = [0; 8];
    client
        .stdout()
        .ok_or("missing curl stdout")?
        .read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"verified");
    assert_eq!(session.network_usage()?.connections, 1);
    client.kill()?;
    client.wait()?;
    drop(partial);
    assert_eq!(session.network_usage()?.connections, 0);
    assert_eq!(session.network_usage()?.bytes, 8);

    // One transfer is waiting for its response. Other commands must wait
    // for a free slot or ask the host for a larger budget.
    let mut pending = download("hold").spawn()?;
    let delayed = started.recv_timeout(Duration::from_secs(30))?;
    assert_eq!(session.network_usage()?.connections, 1);
    assert!(!get()?.status.success());
    assert!(matches!(
        session.request().network_limits(limits(25, 2)).build(),
        Err(RunError::CeilingExceeded { .. })
    ));

    let request = session.request().network_limits(limits(24, 2)).build()?;
    request.check()?;
    assert_eq!(request.current_network_limits(), limits(16, 1));
    assert_eq!(request.proposed_network_limits(), limits(24, 2));
    let grant = host.approve(&request, PermissionScope::Session)?;
    assert_eq!(session.network_limits()?, limits(16, 1));
    session.apply(grant)?;
    assert_eq!(session.network_usage()?.bytes, 8);
    assert_eq!(session.network_usage()?.connections, 1);
    // The second slot now works while the first transfer is still open.
    assert!(download("ping").status()?.success());
    respond(delayed)?;
    assert!(pending.wait()?.success());
    assert_eq!(session.network_usage()?.bytes, 16);
    assert_eq!(get()?.stdout, b"verified");
    assert_eq!(session.network_usage()?.bytes, 24);
    assert!(!get()?.status.success());

    // Closing and reopening the destination cannot reset usage.
    let close = session.request().offline().build()?;
    session.apply(host.approve(&close, PermissionScope::Session)?)?;
    let once = download("data")
        .request()
        .net(&address, DomainAccess::Allow)
        .build()?;
    assert!(
        !once
            .run(host.approve(&once, PermissionScope::Launch)?)?
            .status
            .success()
    );
    let reopen = session
        .request()
        .net(&address, DomainAccess::Allow)
        .build()?;
    session.apply(host.approve(&reopen, PermissionScope::Session)?)?;
    assert!(!get()?.status.success());
    assert_eq!(session.network_usage()?.bytes, 24);

    let other = sandbox.start()?;
    let url = format!("http://{address}/data");
    let args = ["-q", "-fsS", "--max-time", "15", &url];
    assert_eq!(
        other.command(&curl).args(args).output()?.stdout,
        b"verified"
    );
    assert_eq!(
        sandbox
            .one_shot()
            .command(&curl)
            .args(args)
            .output()?
            .stdout,
        b"verified"
    );
    assert_eq!(other.network_usage()?.bytes, 8);
    assert_eq!(session.network_usage()?.bytes, 24);
    other.shutdown()?;
    session.shutdown()?;
    println!("Session used 24 bytes. A second session used 8.");
    Ok(())
}

// Signal when a client holds a connection. No timing assumptions
// about how quickly the next command starts.
fn serve(listener: TcpListener) -> mpsc::Receiver<TcpStream> {
    let (started, received) = mpsc::channel();
    thread::spawn(move || -> std::io::Result<()> {
        for stream in listener.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut lines = BufReader::new(&mut stream).lines();
            let Some(Ok(request)) = lines.next() else {
                continue;
            };
            for line in lines {
                if line?.is_empty() {
                    break;
                }
            }
            if request.starts_with("GET /hold ") {
                if started.send(stream).is_err() {
                    break;
                }
            } else if request.starts_with("GET /ping ") {
                stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
            } else {
                respond(stream)?;
            }
        }
        Ok(())
    });
    received
}

fn respond(mut stream: TcpStream) -> std::io::Result<()> {
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified")
}
