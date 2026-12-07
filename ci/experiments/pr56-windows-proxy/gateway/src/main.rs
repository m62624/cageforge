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
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};

#[path = "../../src/crates/cageforge-network-proxy/tests/support/mod.rs"]
mod support;



const ALLOWED: &str = "allowed.test";
const DENIED: &str = "denied.test";
type Check<T> = Result<T, u8>;

// Record only the first twelve successfully written response bytes. This lets the
// SOCKS denial assertion distinguish an explicit refusal from a dead listener.
struct ObservedReply {
    socket: tokio::net::tcp::OwnedWriteHalf,
    prefix: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl AsyncWrite for ObservedReply {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<io::Result<usize>> {
        let written = std::task::ready!(std::pin::Pin::new(&mut self.socket).poll_write(cx, data))?;
        let mut prefix = self.prefix.lock().map_err(|_| io::Error::other("test capture poisoned"))?;
        let keep = written.min(12 - prefix.len());
        prefix.extend_from_slice(&data[..keep]);
        std::task::Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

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

async fn serve(nonce: &str, ingress: SocketAddr, mut requests: std::fs::File, mut replies: std::fs::File) -> Check<()> {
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
            let request = support::read_header(&mut conn).await;
            if !request.starts_with(format!("GET /{marker} HTTP/1.1\r\n").as_bytes()) {
                return Err(16);
            }
            let body = format!("origin-{marker}");
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            conn.write_all(response.as_bytes())
                .await
                .map_err(|_| 17u8)?;
            conn.shutdown().await.map_err(|_| 17u8)?;
        }
        Ok(())
    });
    for (index, expected_resolutions) in [0, 0, 0, 1, 2].into_iter().enumerate() {
        let (socket, remote) = listener.accept().await.map_err(|_| 18u8)?;
        let local = socket.local_addr().map_err(|_| 19u8)?;
        let ticket = [index as u16 + 1, local.port(), remote.port()];
        let packet = ticket.map(u16::to_be_bytes).concat();
        std::io::Write::write_all(&mut requests, &packet).map_err(|_| 60u8)?;
        let mut answer = [0u8; 7];
        std::io::Read::read_exact(&mut replies, &mut answer).map_err(|_| 60u8)?;
        if answer[..6] != packet { return Err(61); }
        if answer[6] == 0 {
            if index != 0 || calls.load(Ordering::SeqCst) != 0 { return Err(62); }
            drop(socket);
            continue;
        }
        if answer[6] != 1 || index == 0 { return Err(63); }
        // The authentication frame is private to the gateway. The ensuing bytes
        // come directly from the accepted client only after the parent approves it.
        let (mut proof_writer, proof_reader) = tokio::io::duplex(256);
        gateway.ingress_key().authenticate(&mut proof_writer).await.map_err(|_| 21u8)?;
        drop(proof_writer);
        let (rx, tx) = socket.into_split();
        let prefix = Arc::new(std::sync::Mutex::new(Vec::with_capacity(12)));
        let output = ObservedReply { socket: tx, prefix: Arc::clone(&prefix) };
        let stream = tokio::io::join(proof_reader.chain(rx), output);
        let dispatch = gateway.serve_connection(stream).await;
        if index == 2 && prefix.lock().map_err(|_| 51u8)?.as_slice() != [5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0] {
            return Err(51);
        }
        match (index, dispatch) {
            (2, Err(cageforge_network_proxy::GatewayError::PolicyDenied { .. })) => {}
            (2, _) => return Err(24),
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
    let curl = std::path::Path::new(r"C:\Windows\System32\curl.exe");
    let origin_port = ingress.port()+1;
    // Even the allowed origin must be unreachable when this socket fails route attribution.
    let wrong_route = std::process::Command::new(curl)
        .args(["--disable", "--silent", "--show-error", "--noproxy", "", "--max-time", "4",
               "--proxy", &format!("http://{ingress}"), "--proxytunnel",
               &format!("http://{ALLOWED}:{origin_port}/{nonce}")])
        .output().map_err(|_| 63u8)?;
    eprintln!("allowed domain with other route: curl exit={:?}", wrong_route.status.code());
    if wrong_route.status.success() || !wrong_route.stdout.is_empty() { return Err(64); }
    for host in [DENIED, ALLOWED] {
        for protocol in ["http", "socks5h"] {
            let mut cmd = std::process::Command::new(curl);
            cmd.args(["--disable", "--silent", "--show-error", "--http1.1", "--noproxy", "", "--connect-timeout", "3", "--max-time", "5"]);
            cmd.args(["--proxy", &format!("{protocol}://{ingress}")]);
            if protocol == "http" { cmd.arg("--proxytunnel"); }
            let output = cmd.arg(format!("http://{host}:{origin_port}/{nonce}")).output().map_err(|e| { eprintln!("curl launch: {e}"); 30u8 })?;
            eprintln!("curl {protocol} {host}: exit={:?} stderr={}", output.status.code(), String::from_utf8_lossy(&output.stderr));
            if host == ALLOWED {
                if !output.status.success() || output.stdout != format!("origin-{nonce}").as_bytes() { return Err(31); }
            } else {
                // The server also requires the full SOCKS5 denial frame on this attributed socket.
                let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                let refused = if protocol == "http" { stderr.contains("403") } else { matches!(output.status.code(), Some(7 | 97)) };
                if output.status.success() || !refused || !output.stdout.is_empty() { return Err(32); }
            }
        }
    }
    Ok(())
}

// These handles belong to the pinned fixture and are inherited only by its server process.
fn control_file(arg: &str) -> Check<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    let value = arg.parse::<usize>().map_err(|_| 98u8)?;
    if value == 0 || value == usize::MAX { return Err(98); }
    Ok(unsafe { std::fs::File::from_raw_handle(value as _) })
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().collect();
    if !(4..=6).contains(&args.len()) || args[2].len() != 32 || !args[2].bytes().all(|c| c.is_ascii_hexdigit()) {
        return 99.into();
    }
    let Some(port) = args[3].parse::<u16>().ok().filter(|p| (40000..49152).contains(p)) else { return 99.into(); };
    let ingress = SocketAddr::from(([127,0,0,1], port));
    let deadline = if args[1] == "serve" { 45 } else { 15 };
    let result = tokio::time::timeout(Duration::from_secs(deadline), async {
        match args[1].as_str() {
            "serve" if args.len() == 6 && args[4] != args[5] => serve(&args[2], ingress, control_file(&args[4])?, control_file(&args[5])?).await,
            "fetch" if args.len() == 4 => fetch(&args[2], ingress).await,
            _ => Err(98),
        }
    })
    .await
    .unwrap_or(Err(97));
    if args[1]=="fetch" && result.is_ok() { println!("route-mismatch-and-four-curl-cases-verified"); }
    std::process::ExitCode::from(result.err().unwrap_or(0))
}
