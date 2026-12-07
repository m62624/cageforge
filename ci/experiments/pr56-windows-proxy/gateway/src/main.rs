use cageforge_network_proxy::{GatewayConfig, NetworkGateway, NetworkResolver};
use cageforge_policy::{DomainAccess, DomainMode, LocalNetworkAccess, NetworkPolicy};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[path = "../../src/crates/cageforge-network-proxy/tests/support/mod.rs"]
mod support;



const ALLOWED: &str = "allowed.test";
const DENIED: &str = "denied.test";
type Check<T> = Result<T, u8>;

struct LocalResolver(Arc<AtomicUsize>, u16);

impl NetworkResolver for LocalResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if host != ALLOWED || port != self.1 {
            return Err(io::Error::other("unexpected DNS request in fixed fixture"));
        }
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], self.1))])
    }
}

async fn serve(nonce: &str, ingress: SocketAddr) -> Check<()> {
    let origin_port=ingress.port()+1;
    let calls = Arc::new(AtomicUsize::new(0));
    let policy = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_local_network_access(LocalNetworkAccess::Allow)
        .with_domain(ALLOWED, DomainAccess::Allow)
        .map_err(|_| 11u8)?;
    let gateway = NetworkGateway::new(
        support::effective_network(policy, NetworkPolicy::unrestricted()),
        LocalResolver(calls.clone(),origin_port),
        GatewayConfig::new(),
    )
    .map_err(|_| 12u8)?;
    let origin = TcpListener::bind(("127.0.0.1", origin_port))
        .await
        .map_err(|_| 13u8)?;
    let listener = TcpListener::bind(ingress).await.map_err(|_| 14u8)?;
    let marker = nonce.to_owned();
    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut conn, _) = origin.accept().await.map_err(|_| 15u8)?;
            let mut request = [0u8; 32];
            conn.read_exact(&mut request).await.map_err(|_| 16u8)?;
            if request != marker.as_bytes() {
                return Err(16);
            }
            conn.write_all(format!("origin-{marker}").as_bytes())
                .await
                .map_err(|_| 17u8)?;
            conn.shutdown().await.map_err(|_| 17u8)?;
        }
        Ok(())
    });
    for (index, expected_resolutions) in [0, 0, 1, 2].into_iter().enumerate() {
        let (mut socket, _) = listener.accept().await.map_err(|_| 18u8)?;
        let mut ingress_nonce = [0u8; 32];
        socket
            .read_exact(&mut ingress_nonce)
            .await
            .map_err(|_| 19u8)?;
        if ingress_nonce != nonce.as_bytes() {
            return Err(20);
        }
        let (mut bridge, trusted_stream) = tokio::io::duplex(8192);
        gateway
            .ingress_key()
            .authenticate(&mut bridge)
            .await
            .map_err(|_| 21u8)?;
        let active_gateway = gateway.clone();
        let task =
            tokio::spawn(async move { active_gateway.serve_connection(trusted_stream).await });
        tokio::io::copy_bidirectional(&mut socket, &mut bridge)
            .await
            .map_err(|_| 22u8)?;
        let dispatch = task.await.map_err(|_| 23u8)?;
        match (index, dispatch) {
            (1, Err(cageforge_network_proxy::GatewayError::PolicyDenied { .. })) => {}
            (1, _) => return Err(24),
            (_, Ok(())) => {}
            (_, Err(_)) => return Err(24),
        }

        if calls.load(Ordering::SeqCst) != expected_resolutions {
            return Err(25);
        }
    }
    origin_task.await.map_err(|_| 26u8)?
}

async fn fetch(nonce: &str, ingress: SocketAddr) -> Check<()> {
    let origin_port=ingress.port()+1;
    for host in [DENIED, ALLOWED] {
        for protocol in ["CONNECT", "SOCKS5"] {
            let allowed = host == ALLOWED;
            eprintln!("connecting {protocol} host={host} peer={ingress}");
            let mut stream = tokio::time::timeout(Duration::from_secs(6),TcpStream::connect(ingress))
                .await.map_err(|_| { eprintln!("connect timed out"); 30u8 })?
                .map_err(|e| {eprintln!("connect failed: {e}"); 31u8})?;
            eprintln!("connected {protocol} host={host}");
            stream.write_all(nonce.as_bytes()).await.map_err(|_| 32u8)?;
            if protocol == "CONNECT" {
                let request = format!(
                    "CONNECT {host}:{origin_port} HTTP/1.1\r\nHost: {host}:{origin_port}\r\n\r\n"
                );
                stream
                    .write_all(request.as_bytes())
                    .await
                    .map_err(|_| 33u8)?;
                let head = support::read_header(&mut stream).await;
                let expected = if allowed {
                    b"HTTP/1.1 200 "
                } else {
                    b"HTTP/1.1 403 "
                };
                if !head.starts_with(expected) {
                    return Err(if allowed { 35 } else { 34 });
                }
            } else {
                stream.write_all(&[5, 1, 0]).await.map_err(|_| 38u8)?;
                let mut greeting = [0; 2];
                stream.read_exact(&mut greeting).await.map_err(|_| 39u8)?;
                if greeting != [5, 0] {
                    return Err(40);
                }
                let mut req = vec![5, 1, 0, 3, host.len() as u8];
                req.extend_from_slice(host.as_bytes());
                req.extend_from_slice(&origin_port.to_be_bytes());
                stream.write_all(&req).await.map_err(|_| 41u8)?;
                let mut reply = [0; 10];
                stream.read_exact(&mut reply).await.map_err(|_| 42u8)?;
                if reply[..4] != [5, if allowed { 0 } else { 2 }, 0, 1] {
                    return Err(if allowed { 44 } else { 43 });
                }
            }
            if allowed {
                stream.write_all(nonce.as_bytes()).await.map_err(|_| 45u8)?;
                let mut response = [0; 39];
                stream.read_exact(&mut response).await.map_err(|_| 46u8)?;
                if response != format!("origin-{nonce}").as_bytes() {
                    return Err(47);
                }
            }
            eprintln!("verified {protocol} host={host} allowed={allowed}");
            stream.shutdown().await.map_err(|_| 48u8)?;
            // Drain the HTTP denial body as well as EOF before starting the next case.
            let mut trailing = Vec::new();
            stream
                .take(8192)
                .read_to_end(&mut trailing)
                .await
                .map_err(|_| 49u8)?;
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 || args[2].len() != 32 || !args[2].bytes().all(|c| c.is_ascii_hexdigit()) {
        return 99.into();
    }
    let Some(port) = args[3].parse::<u16>().ok().filter(|p| (40000..49152).contains(p)) else { return 99.into(); };
    let ingress = SocketAddr::from(([127,0,0,1], port));
    let deadline = if args[1] == "serve" { 45 } else { 15 };
    let result = tokio::time::timeout(Duration::from_secs(deadline), async {
        match args[1].as_str() {
            "serve" => serve(&args[2], ingress).await,
            "fetch" => fetch(&args[2], ingress).await,
            _ => Err(98),
        }
    })
    .await
    .unwrap_or(Err(97));
    if args[1]=="fetch" && result.is_ok() { println!("four-proxy-cases-verified"); }
    std::process::ExitCode::from(result.err().unwrap_or(0))
}
