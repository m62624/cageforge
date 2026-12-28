// SPDX-License-Identifier: Apache-2.0

//! Approve one local HTTP destination, verify the response and revoke access.
//! The system curl must reach only the approved service through the proxy.
//! On Windows, prepare the selected backend for Proxy first.

use cageforge::{
    DomainAccess, GatewayConfig, GrantAuthority, NativeSandboxConfig, NetworkDecision,
    NetworkRoute, PermissionChange, PermissionMode, PermissionScope, Sandbox, SandboxBuilder,
};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::Duration;

const CLIENT: [&str; 7] = ["-q", "-4", "-fsS", "--max-time", "6", "-w", "%{http_code}"];

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result {
    let service = TcpListener::bind("127.0.0.1:0")?;
    let admin = TcpListener::bind("127.0.0.1:0")?;
    inspect_ports(&service, &admin)?;

    let address = service.local_addr()?.to_string();
    let other = admin.local_addr()?.to_string();
    let alias = format!("localhost:{}", service.local_addr()?.port());
    let service = thread::spawn(move || serve(service));
    let admin = thread::spawn(move || serve(admin));
    #[cfg(windows)]
    let curl = cageforge::windows_runtime_roots()[0].join("curl.exe");
    #[cfg(not(windows))]
    let curl = std::path::PathBuf::from("/usr/bin/curl");

    // The host checks both listeners, including the second name for the first.
    let control = |destination: &str, path: &str| -> Result {
        let output = Command::new(&curl)
            .args(CLIENT)
            .args(["--noproxy", "*", &format!("http://{destination}/{path}")])
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"verified200");
        Ok(())
    };
    for destination in [&address, &alias, &other] {
        control(destination, "probe")?;
    }

    // Set limits once. Approving a destination only changes who curl can reach.
    let gateway = GatewayConfig::new().with_connect_timeout(Duration::from_secs(3))?;
    let native = NativeSandboxConfig::new().with_network_gateway(gateway.clone());
    let session = builder().offline().build_with(native)?.start()?;
    let host = GrantAuthority::new();
    let probe = |destination: &str, direct: bool, expected: &[u8]| -> Result {
        assert_eq!(session.gateway()?, &gateway);
        let mut client = session.command(&curl).args(CLIENT);
        if direct {
            client = client.args(["--noproxy", "*"]);
        }
        let output = client.arg(format!("http://{destination}/probe")).output()?;
        assert_eq!(
            output.status.success(),
            expected == b"verified200",
            "{output:?}"
        );
        assert_eq!(output.stdout, expected, "{output:?}");
        Ok(())
    };

    // curl reports 000 when there is no HTTP connection. The proxy returns 403
    // for a rejected destination. Both must leave the service untouched.
    probe(&address, true, b"000")?;
    let allow = session
        .request()
        .net(&address, DomainAccess::Allow)
        .build()?;
    assert_eq!(allow.current_route(), NetworkRoute::Offline);
    assert_eq!(allow.proposed_route(), NetworkRoute::Proxy);
    assert_eq!(allow.additional().network().len(), 1);
    assert_eq!(allow.additional().network()[0].endpoint(), address);
    assert!(allow.revoked().network().is_empty());
    session.apply(host.approve(&allow, PermissionScope::Session)?)?;
    probe(&address, false, b"verified200")?;
    probe(&other, false, b"403")?;
    probe(&alias, false, b"403")?;
    probe(&address, true, b"000")?;

    let deny = session
        .request()
        .net(&address, DomainAccess::Deny)
        .build()?;
    assert_eq!(deny.current_route(), NetworkRoute::Proxy);
    assert_eq!(deny.proposed_route(), NetworkRoute::Proxy);
    assert!(deny.additional().network().is_empty());
    assert_eq!(deny.revoked().network().len(), 1);
    assert_eq!(deny.revoked().network()[0].endpoint(), address);
    session.apply(host.approve(&deny, PermissionScope::Session)?)?;
    probe(&address, false, b"403")?;

    let offline = session.request().offline().build()?;
    assert_eq!(offline.current_route(), NetworkRoute::Proxy);
    assert_eq!(offline.proposed_route(), NetworkRoute::Offline);
    assert_eq!(offline.changes(), &[PermissionChange::Offline]);
    session.apply(host.approve(&offline, PermissionScope::Session)?)?;
    probe(&address, false, b"000")?;
    session.shutdown()?;

    // Both servers must still work. Exactly one sandbox request reached either.
    control(&address, "finish")?;
    control(&other, "finish")?;
    assert_eq!(service.join().unwrap()?, 3);
    assert_eq!(admin.join().unwrap()?, 1);
    Ok(())
}

fn builder() -> SandboxBuilder {
    let builder = Sandbox::builder().approval(PermissionMode::OnDemand);
    #[cfg(windows)]
    let builder = builder.windows_os_pipes().windows_os_sockets();
    builder
}

// A host-wide allow can also be narrowed to exclude an administrative port.
fn inspect_ports(service: &TcpListener, admin: &TcpListener) -> Result {
    let web_port = format!("service.test:{}", service.local_addr()?.port());
    let admin_port = format!("service.test:{}", admin.local_addr()?.port());
    let sandbox = builder().net("service.test", DomainAccess::Allow).build()?;
    let request = sandbox
        .command("client")
        .request()
        .net(&admin_port, DomainAccess::Deny)
        .build()?;
    let proposed = request.proposed_policy().network();
    assert_eq!(
        proposed.decision_for_domain(&web_port)?,
        NetworkDecision::Allow
    );
    assert_eq!(
        proposed.decision_for_domain(&admin_port)?,
        NetworkDecision::Deny
    );

    let offline = sandbox.command("client").request().offline().build()?;
    assert_eq!(offline.proposed_route(), NetworkRoute::Offline);
    assert_eq!(
        offline
            .proposed_policy()
            .network()
            .decision_for_domain(&web_port)?,
        NetworkDecision::Deny
    );
    Ok(())
}

// A local fixture reports its own request count, independently of curl.
fn serve(listener: TcpListener) -> io::Result<usize> {
    let mut requests = 0;
    loop {
        let (mut connection, _) = listener.accept()?;
        connection.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut lines = BufReader::new(&connection).lines();
        let request = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
        for line in lines {
            if line?.is_empty() {
                break;
            }
        }
        connection.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified",
        )?;
        if request.starts_with("GET /finish HTTP/") {
            return Ok(requests);
        }
        assert!(request.starts_with("GET /probe HTTP/"), "{request}");
        requests += 1;
    }
}
