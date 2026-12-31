// SPDX-License-Identifier: Apache-2.0

//! Check final addresses at the protocol boundary with deterministic DNS.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cageforge_network_proxy::{GatewayConfig, GatewayError, NetworkGateway, NetworkResolver};
use cageforge_policy::{DomainAccess, NetworkPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::local_policy;
use super::support::{StaticResolver, effective_network, http_server, read_header};

struct ChangingResolver {
    origin: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl NetworkResolver for ChangingResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        assert_eq!((host, port), ("service.test", self.origin.port()));
        match self.calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(vec![self.origin]),
            1 => Ok(vec![self.origin, (Ipv6Addr::LOCALHOST, port).into()]),
            _ => panic!("a request resolved twice"),
        }
    }
}

async fn ingress<R: NetworkResolver>(
    gateway: NetworkGateway<R>,
) -> (DuplexStream, JoinHandle<Result<(), GatewayError>>) {
    let key = gateway.ingress_key();
    let (mut client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move { gateway.serve_connection(server).await });
    key.authenticate(&mut client).await.unwrap();
    (client, task)
}

// Both candidates are reachable on the same port. Leave the sockets open and
// inspect their accept queues after the gateway has finished every request.
fn origins() -> [TcpListener; 2] {
    for _ in 0..32 {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, v4.local_addr().unwrap().port())) {
            Ok(v6) => {
                for origin in [&v4, &v6] {
                    let control = TcpStream::connect(origin.local_addr().unwrap()).unwrap();
                    drop(origin.accept().unwrap());
                    drop(control);
                    origin.set_nonblocking(true).unwrap();
                }
                return [v4, v6];
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("IPv6 control failed: {error}"),
        }
    }
    panic!("could not reserve a loopback port for both families");
}

#[tokio::test]
async fn mixed_dns_is_denied_before_connect_in_either_order_and_either_layer() {
    let listeners = origins();
    let [v4, v6] = listeners.each_ref().map(|s| s.local_addr().unwrap());
    let port = v4.port();
    let host = "service.test";
    // For each answer family, apply a narrow exclusion to an allowed name.
    for (cidr, denied) in [("127.0.0.1/32", v4), ("[::1/128]", v6)] {
        let exclusion = local_policy(host)
            .with_domain(format!("{cidr}:{port}"), DomainAccess::Deny)
            .unwrap();
        for (request, owner) in [
            (exclusion.clone(), NetworkPolicy::unrestricted()),
            (local_policy(host), exclusion),
        ] {
            let policy = effective_network(request, owner);
            for addresses in [vec![v4, v6], vec![v6, v4], vec![denied]] {
                let resolver = StaticResolver::with_answers(host, addresses);
                let gateway =
                    NetworkGateway::new(policy.clone(), resolver.clone(), GatewayConfig::new())
                        .unwrap();
                timeout(Duration::from_secs(5), async {
                    for first in [
                        format!("GET http://{host}:{port}/ HTTP/1.1"),
                        format!("CONNECT {host}:{port} HTTP/1.1"),
                    ] {
                        let (mut client, task) = ingress(gateway.clone()).await;
                        let request = format!("{first}\r\nHost: {host}:{port}\r\n\r\n");
                        client.write_all(request.as_bytes()).await.unwrap();
                        assert!(read_header(&mut client).await.starts_with(b"HTTP/1.1 403"));
                        client.shutdown().await.unwrap();
                        task.await.unwrap().unwrap();
                    }
                    let (mut client, task) = ingress(gateway).await;
                    client.write_all(&[5, 1, 0]).await.unwrap();
                    let mut hello = [0; 2];
                    client.read_exact(&mut hello).await.unwrap();
                    assert_eq!(hello, [5, 0]);
                    let mut packet = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
                    packet.extend_from_slice(host.as_bytes());
                    packet.extend_from_slice(&port.to_be_bytes());
                    client.write_all(&packet).await.unwrap();
                    let mut reply = [0; 10];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply[..2], &[5, 2]);
                    assert!(matches!(
                        task.await.unwrap(),
                        Err(GatewayError::PolicyDenied { .. })
                    ));
                })
                .await
                .expect("policy refusal before any connection to the silent listeners");
                assert_eq!(resolver.calls(), 3);
                for origin in &listeners {
                    assert_eq!(
                        origin.accept().unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn mapped_literal_cannot_borrow_an_ipv4_grant_or_skip_an_ipv4_exclusion() {
    let listeners = origins();
    let port = listeners[0].local_addr().unwrap().port();
    let resolver = StaticResolver::default();
    for request in [
        local_policy("127.0.0.0/24"),
        local_policy("::ffff:127.0.0.0/120")
            .with_domain("127.0.0.1/32", DomainAccess::Deny)
            .unwrap(),
    ] {
        let policy = effective_network(request, NetworkPolicy::unrestricted());
        let gateway = NetworkGateway::new(policy, resolver.clone(), GatewayConfig::new()).unwrap();
        let response = timeout(
            Duration::from_secs(5),
            super::raw_http_status(gateway, "[::ffff:127.0.0.1]", port),
        )
        .await
        .expect("literal denied before connect");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(resolver.calls(), 0);
        for origin in &listeners {
            assert_eq!(
                origin.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}

#[tokio::test]
async fn persistent_http_rechecks_changed_answers_once_per_request() {
    let (origin, server) = http_server(1).await;
    let port = origin.port();
    let host = format!("service.test:{port}");
    let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = ChangingResolver {
        origin,
        calls: calls.clone(),
    };
    let policy = effective_network(
        local_policy(&host)
            .with_domain("::1/128", DomainAccess::Deny)
            .unwrap(),
        NetworkPolicy::unrestricted(),
    );
    let gateway = NetworkGateway::new(policy, resolver, GatewayConfig::new()).unwrap();
    let (mut client, task) = ingress(gateway).await;
    client.write_all(request.as_bytes()).await.unwrap();
    assert!(read_header(&mut client).await.starts_with(b"HTTP/1.1 200"));
    let mut body = [0; 10];
    client.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"response-0");
    client.write_all(request.as_bytes()).await.unwrap();
    assert!(read_header(&mut client).await.starts_with(b"HTTP/1.1 403"));
    client.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(server.await.unwrap().len(), 1);
}

#[tokio::test]
async fn refused_first_address_reuses_the_snapshot_and_respects_the_deny_port() {
    // Keep a bound, non-listening socket so another process cannot take the
    // first candidate's port while the gateway tries it.
    let unavailable = tokio::net::TcpSocket::new_v6().unwrap();
    let mut retries = 0;
    let (origin, server, first) = loop {
        let (origin, server) = http_server(1).await;
        let first = SocketAddr::from((Ipv6Addr::LOCALHOST, origin.port()));
        match unavailable.bind(first) {
            Ok(()) => break (origin, server, first),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && retries < 32 => {
                server.abort();
                retries += 1;
            }
            Err(error) => panic!("IPv6 test socket: {error}"),
        }
    };
    let port = origin.port();
    let resolver = StaticResolver::with_answers("service.test", vec![first, origin]);
    let policy = effective_network(
        local_policy("service.test")
            .with_domain(format!("127.0.0.0/8:{}", port - 1), DomainAccess::Deny)
            .unwrap(),
        NetworkPolicy::unrestricted(),
    );
    let gateway = NetworkGateway::new(policy, resolver.clone(), GatewayConfig::new()).unwrap();
    let response = super::raw_http_status(gateway, "service.test", port).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(resolver.calls(), 1);
    assert_eq!(server.await.unwrap().len(), 1);
}
