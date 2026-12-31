// SPDX-License-Identifier: Apache-2.0

//! The same loopback origins and client exercise each native route. Every
//! listener receives a host control before the sandbox can use it.

#[path = "cidr/client.rs"]
mod client;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cageforge::{
    Command, Config, DomainAccess, GrantAuthority, NetworkDecision, NetworkRoute, Output,
    PermissionScope, PlatformId, Sandbox, StdioMode,
};

struct Origin {
    address: SocketAddr,
    worker: JoinHandle<usize>,
}

impl Origin {
    fn start(listener: TcpListener) -> Self {
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            for (hits, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut lines = BufReader::new((&stream).take(8192)).lines();
                let request = lines.next().unwrap().unwrap();
                if request == "stop" {
                    return hits;
                }
                if request == "before" {
                    // Keep this CONNECT alive until another command has
                    // observed the new policy. No timer orders the probes.
                    stream
                        .set_read_timeout(Some(Duration::from_secs(65)))
                        .unwrap();
                    (&stream).write_all(b"1").unwrap();
                    assert_eq!(lines.next().unwrap().unwrap(), "after");
                    stream.write_all(b"2").unwrap();
                    continue;
                }
                assert_eq!(request, "GET /probe HTTP/1.1");
                while !lines.next().unwrap().unwrap().is_empty() {}
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified").unwrap();
            }
            unreachable!()
        });
        client::origin(TcpStream::connect(address).unwrap(), address);
        Self { address, worker }
    }

    fn finish(self) -> usize {
        client::origin(TcpStream::connect(self.address).unwrap(), self.address);
        TcpStream::connect(self.address)
            .unwrap()
            .write_all(b"stop\n")
            .unwrap();
        self.worker.join().unwrap() - 2 // Exclude both host controls.
    }
}

fn dual_stack_origins() -> [Origin; 2] {
    for _ in 0..32 {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, v4.local_addr().unwrap().port())) {
            Ok(v6) => return [Origin::start(v4), Origin::start(v6)],
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("IPv6 loopback is required: {error}"),
        }
    }
    panic!("no port was available on both loopback addresses");
}

fn verified(output: Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(client::VERIFIED),
        "{:?}\n{stdout}\n{stderr}",
        output.status
    );
}

pub(super) fn check(#[cfg(target_os = "windows")] backend: cageforge::WindowsBackendMode) {
    let mut origins = std::array::from_fn::<_, 6, _>(|_| dual_stack_origins());
    origins.sort_by_key(|pair| pair[0].address.port());
    let ports = origins.each_ref().map(|pair| pair[0].address.port());
    let [low, excluded, high, adjacent, _, mixed] = ports;
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let probe = root.join(format!("probe{}", std::env::consts::EXE_SUFFIX));
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    let source = format!(
        r#"
        [profiles.base]
        filesystem.system = "standard"
        filesystem.paths = [{{ path = ".", access = "read" }}]
        network.local_network_access = "allow"
        platforms.windows.network.unix_socket_mode = "enabled"
        platforms.windows.local_ipc.windows_named_pipe_mode = "os_policy"

        [profiles.matrix]
        inherits = ["base"]
        [profiles.matrix.network]
        mode = "enabled"
        domain_mode = "restricted"
        domains = [
            {{ pattern = "127.0.0.0/24:{low}-{high}", access = "allow" }},
            {{ pattern = "127.0.0.1/32:{excluded}", access = "deny" }},
            {{ pattern = "[::/127]:{low}-{high}", access = "allow" }},
            {{ pattern = "[::1/128]:{excluded}", access = "deny" }},
            {{ pattern = "127.0.1.0/24:{adjacent}", access = "allow" }},
            {{ pattern = "[::2/127]:{adjacent}", access = "allow" }},
            {{ pattern = "localhost:{low}-{mixed}", access = "allow" }},
            {{ pattern = "127.0.0.1/32:{mixed}", access = "deny" }},
            {{ pattern = "[::/127]:{mixed}", access = "allow" }},
        ]

        [ceilings.owner.network]
        mode = "enabled"
        domain_mode = "restricted"
        local_network_access = "allow"
        domains = [{{ pattern = "127.0.0.0/24:{low}", access = "allow" }}]
        [ceilings.owner.platforms.windows.network]
        unix_socket_mode = "enabled"
        [ceilings.owner.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"

        [profiles.session]
        inherits = ["base"]
        ceiling = "owner"
        approval.mode = "on-demand"
        network.mode = "disabled"
        network_limits.bytes = 256
    "#
    );
    let config = Config::from_toml(&source).unwrap();
    let build = |name| {
        let profile = config
            .resolve_for_platform(name, PlatformId::current().unwrap())
            .unwrap();
        #[cfg(target_os = "windows")]
        let profile = profile.with_windows_backend(backend);
        let sandbox = Sandbox::from_profile(&profile, &root, None).unwrap();
        #[cfg(target_os = "windows")]
        assert_eq!(
            sandbox.command(&probe).plan().unwrap().windows_backend(),
            backend
        );
        sandbox
    };
    #[cfg(target_os = "windows")]
    let mxc = backend == cageforge::WindowsBackendMode::Mxc;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mxc = false;
    let client = |command: Command, mode: &str| {
        let command = command
            .args(client::ARGS)
            .current_dir(&root)
            .timeout(Duration::from_secs(60))
            .env("CIDR_PROBE", mode)
            .env("CIDR_PORTS", serde_json::to_string(&ports).unwrap());
        if mxc {
            command.env("CIDR_MXC", "1")
        } else {
            command
        }
    };

    let matrix = build("matrix");
    assert_eq!(matrix.network_route(), NetworkRoute::Proxy);
    let plan = matrix.command(&probe).plan().unwrap();
    let policy = plan.effective_policy().unwrap();
    for pair in &origins {
        for origin in pair {
            let destination = origin.address.to_string();
            let decision = policy.network().decision_for_domain(&destination).unwrap();
            let expected = if [low, high].contains(&origin.address.port())
                || origin.address.is_ipv6() && origin.address.port() == mixed
            {
                NetworkDecision::Allow
            } else {
                NetworkDecision::Deny
            };
            assert_eq!(decision, expected, "{destination}");
        }
    }
    let name = format!("localhost:{mixed}");
    let resolved = |ips| {
        policy
            .network()
            .decision_for_domain_with_resolved_ips(&name, ips)
            .unwrap()
    };
    let loopback = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
    assert_eq!(resolved(&loopback[..1]), NetworkDecision::Allow);
    assert_eq!(resolved(&loopback), NetworkDecision::Deny);
    verified(
        client(matrix.one_shot().command(&probe), "matrix")
            .output()
            .unwrap(),
    );

    let sandbox = build("session");
    let session = sandbox.start().unwrap();
    let sibling = sandbox.start().unwrap();
    let command = |mode: &str| client(session.command(&probe), mode);
    let run = |mode: &str| verified(command(mode).output().unwrap());
    let owner = GrantAuthority::new();
    let subnet = format!("127.0.0.0/28:{low}");
    let change = |access| session.request().net(&subnet, access).build().unwrap();
    let approve = |access| {
        owner
            .approve(&change(access), PermissionScope::Session)
            .unwrap()
    };

    assert_eq!(session.network_route().unwrap(), NetworkRoute::Offline);
    assert!(matches!(
        session
            .request()
            .net(format!("127.0.0.0/16:{low}"), DomainAccess::Allow)
            .build(),
        Err(cageforge::RunError::CeilingExceeded {
            field: "network.domains"
        })
    ));
    let once = command("allowed")
        .request()
        .net(&subnet, DomainAccess::Allow)
        .build()
        .unwrap();
    run("offline");
    verified(
        once.run(owner.approve(&once, PermissionScope::Launch).unwrap())
            .unwrap(),
    );
    assert_eq!(session.network_usage().unwrap().bytes, 8);
    let grant = approve(DomainAccess::Allow);
    run("offline");
    session.apply(grant).unwrap();
    assert_eq!(session.network_route().unwrap(), NetworkRoute::Proxy);

    // Publish the denial only once the old process has used its proxy and
    // established a tunnel. Both stay bound to the previous generation.
    let mut old = command("waiting")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Pipe)
        .stderr(StdioMode::Pipe)
        .spawn()
        .unwrap();
    let ready = BufReader::new(old.stdout().unwrap())
        .lines()
        .any(|line| line.unwrap().contains(client::READY));
    assert!(ready, "the old client did not reach the service");
    session.apply(approve(DomainAccess::Deny)).unwrap();
    run("denied");
    old.stdin().unwrap().write_all(&[1]).unwrap();
    verified(Output::capture(old).unwrap());
    // CONNECT relays "before\n" and "after\n" plus two one-byte replies.
    let historical_bytes = 15 + 32;
    assert_eq!(session.network_usage().unwrap().bytes, historical_bytes);

    let reopen = approve(DomainAccess::Allow);
    run("denied");
    session.apply(reopen).unwrap();
    run("allowed");
    verified(client(sibling.command(&probe), "offline").output().unwrap());
    assert_eq!(sibling.network_usage().unwrap().bytes, 0);
    assert_eq!(session.network_usage().unwrap().bytes, historical_bytes + 8);
    assert_eq!(session.network_limits().unwrap(), sandbox.network_limits());
    sibling.shutdown().unwrap();
    session.shutdown().unwrap();

    // Each allowed address receives one HTTP, CONNECT and SOCKS request.
    // localhost can select either IP family. Session requests all use IPv4.
    let session_hits = 6;
    let [[v4, v6], blocked, upper, neighbor, wrong_port, mixed] =
        origins.map(|pair| pair.map(Origin::finish));
    assert_eq!(v4 + v6, 7 + session_hits);
    assert_eq!(upper, [3, 3]);
    assert_eq!(mixed, [0, 1]);
    for denied in [blocked, neighbor, wrong_port] {
        assert_eq!(denied, [0, 0]);
    }
}

#[cfg(target_os = "windows")]
pub(super) fn check_parallel_mxc() {
    use cageforge::{Access, Temp, WindowsBackendMode};
    use std::path::PathBuf;

    let origins = std::array::from_fn::<_, 3, _>(|_| {
        Origin::start(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
    });
    let ports = origins.each_ref().map(|origin| origin.address.port());
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let probe = root.join("probe.exe");
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    let [a, b, c] = ports.map(|port| {
        Sandbox::builder()
            .windows_backend(WindowsBackendMode::Mxc)
            .windows_os_sockets()
            .windows_os_pipes()
            .current_dir(&root)
            .path(&root, Access::Read)
            .temp(Temp::Private)
            .net(format!("127.0.0.1:{port}"), DomainAccess::Allow)
            .build()
            .unwrap()
    });
    let first = a.start().unwrap();
    let second = b.start().unwrap();
    let commands = [
        (first.command(&probe), 0),
        (second.command(&probe), 1),
        (c.one_shot().command(&probe), 2),
    ];

    // Hold all three routes open until each client has reached its own origin.
    // The other two live origins must be inaccessible through that route.
    let children = thread::scope(|scope| {
        let tasks = commands.map(|(command, index)| {
            let mut targets = ports;
            targets.rotate_left(index);
            scope.spawn(move || {
                let mut child = command
                    .args(client::ARGS)
                    .timeout(Duration::from_secs(60))
                    .env("CIDR_PROBE", "private")
                    .env("CIDR_PORTS", serde_json::to_string(&targets).unwrap())
                    .stdin(StdioMode::Pipe)
                    .stdout(StdioMode::Pipe)
                    .stderr(StdioMode::Pipe)
                    .spawn()
                    .unwrap();
                let path = BufReader::new(child.stdout().unwrap())
                    .lines()
                    .find_map(|line| {
                        line.unwrap()
                            .split_once(client::READY)
                            .map(|(_, path)| PathBuf::from(path))
                    });
                let Some(path) = path else {
                    panic!("MXC client {index} failed: {:?}", Output::capture(child));
                };
                (child, path)
            })
        });
        tasks.map(|task| task.join().unwrap())
    });
    for ((_, path), port) in children.iter().zip(ports) {
        assert!(path.is_absolute());
        assert_eq!(
            fs::read_to_string(path.join("port")).unwrap(),
            port.to_string()
        );
    }
    // Shut down a session, then finish the OneShot. The second session
    // must still be able to start a descendant through its original route.
    let [a, b, c] = children;
    for ((mut child, path), session) in [(a, Some(first)), (c, None), (b, Some(second))] {
        child.stdin().unwrap().write_all(&[1]).unwrap();
        verified(Output::capture(child).unwrap());
        if let Some(session) = session {
            session.shutdown().unwrap();
        }
        assert!(!path.exists(), "leaked temporary directory {path:?}");
    }
    assert_eq!(origins.map(Origin::finish), [2, 2, 2]);
}
