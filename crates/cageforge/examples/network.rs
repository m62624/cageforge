// SPDX-License-Identifier: Apache-2.0

//! Approve local HTTP access for one command or for a session, then revoke it.
//! Preview [CIDR rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
//! without contacting a private network. See [IPv4 prefixes](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1)
//! and [IPv6 prefixes](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).
//! On Windows, prepare Proxy first. Pass `acl` or `mxc` to select a backend
//! or omit the argument for Auto. Enable the config feature to also narrow
//! a Direct TOML profile to Proxy by denying the second service.

use cageforge::{
    DomainAccess, GatewayConfig, GrantAuthority, NativeSandboxConfig, NetworkDecision,
    NetworkRoute, PermissionChange, PermissionMode, PermissionScope, PolicyCeiling, RunError,
    Sandbox, SandboxBuilder,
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
    review_subnet()?;
    let service = TcpListener::bind("127.0.0.1:0")?;
    let admin = TcpListener::bind("127.0.0.1:0")?;
    inspect_ports(&service, &admin)?;

    let address = service.local_addr()?.to_string();
    let other = admin.local_addr()?.to_string();
    let alias = format!("localhost:{}", service.local_addr()?.port());
    let service = thread::spawn(move || serve(service));
    let admin = thread::spawn(move || serve(admin));
    #[cfg(target_os = "windows")]
    let curl = cageforge::windows_runtime_roots()[0].join("curl.exe");
    #[cfg(not(target_os = "windows"))]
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
    let host = GrantAuthority::new();
    let check = |session: &cageforge::Session,
                 destination: &str,
                 direct: bool,
                 expected: &[u8]|
     -> Result {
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
    #[cfg(feature = "config")]
    {
        let session = direct_profile()?.start()?;
        check(&session, &other, true, b"verified200")?;
        let deny = session.request().net(&other, DomainAccess::Deny).build()?;
        assert_eq!(deny.current_route(), NetworkRoute::Direct);
        assert_eq!(deny.proposed_route(), NetworkRoute::Proxy);
        session.apply(host.approve(&deny, PermissionScope::Session)?)?;
        assert_eq!(session.network_route()?, NetworkRoute::Proxy);
        check(&session, &other, false, b"403")?;
        check(&session, &address, false, b"verified200")?;
        check(&session, &address, true, b"000")?;
        session.shutdown()?;
    }

    let session = builder()?.offline().build_with(native)?.start()?;
    let probe =
        |destination: &str, direct, expected: &[u8]| check(&session, destination, direct, expected);
    probe(&address, true, b"000")?;

    // A launch grant leaves the next command offline.
    let once = session
        .command(&curl)
        .args(CLIENT)
        .arg(format!("http://{address}/probe"))
        .request()
        .net(&address, DomainAccess::Allow)
        .build()?;
    let output = once.run(host.approve(&once, PermissionScope::Launch)?)?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"verified200");
    assert_eq!(session.network_route()?, NetworkRoute::Offline);
    probe(&address, false, b"000")?;

    // A session grant applies to later commands, only on the approved port.
    let allow = |destination: &str| -> Result {
        let request = session
            .request()
            .net(destination, DomainAccess::Allow)
            .build()?;
        assert_eq!(request.current_route(), NetworkRoute::Offline);
        assert_eq!(request.proposed_route(), NetworkRoute::Proxy);
        assert_eq!(request.additional().network().len(), 1);
        assert_eq!(request.additional().network()[0].endpoint(), destination);
        assert!(request.revoked().network().is_empty());
        session.apply(host.approve(&request, PermissionScope::Session)?)?;
        assert_eq!(session.network_route()?, NetworkRoute::Proxy);
        Ok(())
    };
    allow(&address)?;
    probe(&address, false, b"verified200")?;
    probe(&other, false, b"403")?;
    probe(&alias, false, b"403")?;
    probe(&address, true, b"000")?;

    // Going offline forgets the first port. Approving the second cannot reopen it.
    let offline = session.request().offline().build()?;
    assert_eq!(offline.current_route(), NetworkRoute::Proxy);
    assert_eq!(offline.proposed_route(), NetworkRoute::Offline);
    assert_eq!(offline.changes(), &[PermissionChange::Offline]);
    session.apply(host.approve(&offline, PermissionScope::Session)?)?;
    assert_eq!(session.network_route()?, NetworkRoute::Offline);
    probe(&address, false, b"000")?;
    allow(&other)?;
    probe(&other, false, b"verified200")?;
    probe(&address, false, b"403")?;

    let deny = session.request().net(&other, DomainAccess::Deny).build()?;
    assert_eq!(deny.current_route(), NetworkRoute::Proxy);
    assert_eq!(deny.proposed_route(), NetworkRoute::Proxy);
    assert!(deny.additional().network().is_empty());
    assert_eq!(deny.revoked().network().len(), 1);
    assert_eq!(deny.revoked().network()[0].endpoint(), other);
    session.apply(host.approve(&deny, PermissionScope::Session)?)?;
    probe(&other, false, b"403")?;

    // A session denial can be reversed. An initial deny would reject build().
    let reopen = session.request().net(&other, DomainAccess::Allow).build()?;
    let grant = host.approve(&reopen, PermissionScope::Session)?;
    probe(&other, false, b"403")?;
    session.apply(grant)?;
    probe(&other, false, b"verified200")?;
    probe(&address, false, b"403")?;
    session.shutdown()?;

    // Count host controls and successful sandbox requests at each listener.
    control(&address, "finish")?;
    control(&other, "finish")?;
    // The TOML session makes one successful request to each server.
    let from_profile = usize::from(cfg!(feature = "config"));
    assert_eq!(service.join().unwrap()?, 4 + from_profile);
    assert_eq!(admin.join().unwrap()?, 3 + from_profile);
    Ok(())
}

fn builder() -> Result<SandboxBuilder> {
    let builder = Sandbox::builder().approval(PermissionMode::OnDemand);
    #[cfg(target_os = "windows")]
    let builder = builder
        .windows_backend(backend()?)
        .windows_os_pipes()
        .windows_os_sockets();
    Ok(builder)
}

#[cfg(target_os = "windows")]
fn backend() -> Result<cageforge::WindowsBackendMode> {
    use cageforge::WindowsBackendMode;
    match std::env::args_os().nth(1).as_deref() {
        None => Ok(WindowsBackendMode::Auto),
        Some(name) if name == "acl" => Ok(WindowsBackendMode::Acl),
        Some(name) if name == "mxc" => Ok(WindowsBackendMode::Mxc),
        _ => Err("choose acl or mxc, or omit the backend for Auto".into()),
    }
}

#[cfg(feature = "config")]
fn direct_profile() -> Result<Sandbox> {
    let config = cageforge::Config::from_toml(
        r#"
        default_profile = "client"
        [profiles.base.approval]
        mode = "on-demand"
        [profiles.base.network]
        mode = "enabled"
        domain_mode = "enabled"
        local_network_access = "allow"
        gateway.connect_timeout_ms = 3000

        [profiles.client]
        inherits = ["base"]
        # Seatbelt routes IP through Proxy when Unix sockets are restricted.
        [profiles.client.platforms.macos.network]
        unix_socket_mode = "enabled"
        [profiles.client.platforms.windows.network]
        unix_socket_mode = "enabled"
        [profiles.client.platforms.windows.local_ipc]
        windows_named_pipe_mode = "os_policy"
    "#,
    )?;
    let profile = config.resolve_default_for_platform(cageforge::PlatformId::current()?)?;
    #[cfg(target_os = "windows")]
    let profile = profile.with_windows_backend(backend()?);
    Ok(Sandbox::from_profile(
        &profile,
        &std::env::current_dir()?,
        None,
    )?)
}

// Preview a subnet without sending a packet. The /24 is the maximum.
// The session starts offline and requests port 443 on .16 through .31.
fn review_subnet() -> Result {
    let ceiling = PolicyCeiling::builder().net("192.168.0.0/24:443", DomainAccess::Allow);
    #[cfg(target_os = "windows")]
    let ceiling = ceiling.windows_os_pipes().windows_os_sockets();
    let sandbox = builder()?.offline().ceiling(&ceiling.build()?).build()?;
    let session = sandbox.start()?;
    let host = GrantAuthority::new();
    let access = |address| -> Result<NetworkDecision> {
        let policy = session.command("client").plan()?.effective_policy()?;
        Ok(policy.network().decision_for_domain(address)?)
    };
    let subnet = "192.168.0.16/28:443";
    let target = "192.168.0.20:443";
    let request = session.request().net(subnet, DomainAccess::Allow).build()?;
    let grant = host.approve(&request, PermissionScope::Session)?;
    assert_eq!(access(target)?, NetworkDecision::Deny);
    session.apply(grant)?;
    assert_eq!(access(target)?, NetworkDecision::Allow);
    assert_eq!(access("192.168.0.32:443")?, NetworkDecision::Deny);

    let close = session.request().net(subnet, DomainAccess::Deny).build()?;
    session.apply(host.approve(&close, PermissionScope::Session)?)?;
    assert_eq!(access(target)?, NetworkDecision::Deny);
    let reopen = session.request().net(subnet, DomainAccess::Allow).build()?;
    session.apply(host.approve(&reopen, PermissionScope::Session)?)?;
    assert_eq!(access(target)?, NetworkDecision::Allow);

    // Requests beyond the ceiling never reach the approver.
    assert!(matches!(
        session
            .request()
            .net("192.168.0.0/16:443", DomainAccess::Allow)
            .build(),
        Err(RunError::CeilingExceeded {
            field: "network.domains"
        })
    ));
    session.shutdown()?;
    Ok(())
}

// A host-wide allow can also be narrowed to exclude an administrative port.
fn inspect_ports(service: &TcpListener, admin: &TcpListener) -> Result {
    let web_port = format!("service.test:{}", service.local_addr()?.port());
    let admin_port = format!("service.test:{}", admin.local_addr()?.port());
    let sandbox = builder()?
        .net("service.test", DomainAccess::Allow)
        .build()?;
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
