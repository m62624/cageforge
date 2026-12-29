// SPDX-License-Identifier: Apache-2.0

//! Independent gateways sharing the same session across policy changes.

use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64};

use cageforge_command::EnvironmentSpec;
use cageforge_network_proxy::{GatewayConfig, GatewayError, NetworkGateway};
use cageforge_policy::{FilesystemPolicy, NetworkLimits, SandboxPolicy};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, SessionBudget, compose};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::local_policy;
use super::support::{StaticResolver, echo_server, http_server, read_header};

type Gateway = NetworkGateway<StaticResolver>;
type Handler = JoinHandle<Result<(), GatewayError>>;

fn limits(bytes: u64, connections: u32) -> NetworkLimits {
    NetworkLimits {
        bytes: NonZeroU64::new(bytes),
        connections: NonZeroU32::new(connections),
    }
}

fn gateway(address: SocketAddr, limits: NetworkLimits, session: Option<&SessionBudget>) -> Gateway {
    let request = SandboxPolicy::new(
        FilesystemPolicy::unrestricted(),
        local_policy("proxy.test").with_network_limits(limits),
    );
    let env = EnvironmentSpec::empty();
    let owner = PolicyCeiling::new(SandboxPolicy::full_access(), env.clone());
    let mut sandbox = compose(CompositionRequest::new(&request, &env, &owner)).unwrap();
    if let Some(session) = session {
        sandbox = sandbox.with_network_meter(session.meter());
    }
    NetworkGateway::new(
        sandbox.network().clone(),
        StaticResolver::one("proxy.test", address),
        GatewayConfig::new().without_relay_byte_limit(),
    )
    .unwrap()
}

async fn ingress(gateway: Gateway) -> (DuplexStream, Handler) {
    let key = gateway.ingress_key();
    let (mut client, stream) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move { gateway.serve_connection(stream).await });
    key.authenticate(&mut client).await.unwrap();
    (client, task)
}

async fn socks_greeting(gateway: Gateway) -> (DuplexStream, Handler) {
    let (mut client, task) = ingress(gateway).await;
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut hello = [0; 2];
    client.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello, [5, 0]);
    (client, task)
}

#[test]
fn attaching_a_fresh_meter_cannot_replace_usage_or_bypass_the_owner() {
    let request = SandboxPolicy::new(FilesystemPolicy::unrestricted(), local_policy("proxy.test"));
    let env = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::builder()
        .network_limits(limits(4, 1))
        .build()
        .unwrap();
    let first = SessionBudget::new(NetworkLimits::UNLIMITED);
    let other = SessionBudget::new(NetworkLimits::UNLIMITED);
    let effective = compose(CompositionRequest::new(&request, &env, &ceiling))
        .unwrap()
        .with_network_meter(first.meter());
    let meter = effective.network().meter().unwrap();
    let _permit = meter.try_connect().unwrap();
    meter.try_charge(4).unwrap();
    let rebound = effective.with_network_meter(other.meter());
    let still_bound = rebound.network().meter().unwrap();
    assert_eq!(meter, still_bound);
    assert!(still_bound.try_connect().is_none());
    assert_eq!(still_bound.try_charge(1), Err(NonZeroU64::new(4).unwrap()));
    assert_eq!(first.meter().transferred_bytes(), 4);
    assert_eq!(other.meter().transferred_bytes(), 0);
}

#[tokio::test]
async fn gateways_share_admission_and_release_on_failure_and_cancellation() {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
    let limits = limits(128, 1);
    let session = SessionBudget::new(limits);
    let meter = session.meter();
    let first = gateway(address, limits, Some(&session));
    let second = gateway(address, limits, Some(&session));
    // Await the greeting rather than guessing when the slot was acquired.
    let (_client, running) = socks_greeting(first).await;
    assert_eq!(meter.active_connections(), 1);
    let (_blocked, stream) = tokio::io::duplex(64);
    assert!(matches!(
        second.serve_connection(stream).await,
        Err(GatewayError::SessionConnectionLimitReached)
    ));

    let other = SessionBudget::new(limits);
    let (client, independent) = socks_greeting(gateway(address, limits, Some(&other))).await;
    assert_eq!(other.meter().active_connections(), 1);
    drop(client);
    assert!(independent.await.unwrap().is_err());
    assert_eq!(other.meter().active_connections(), 0);
    assert_eq!(meter.active_connections(), 1);

    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert_eq!(meter.active_connections(), 0);
    let (client, admitted) = socks_greeting(second).await;
    assert_eq!(meter.active_connections(), 1);
    drop(client);
    assert!(admitted.await.unwrap().is_err());
    assert_eq!(meter.active_connections(), 0);
}

#[tokio::test]
async fn disconnect_mid_reply_releases_the_session_slot_for_the_next_client() {
    let limits = limits(8, 1);
    let session = SessionBudget::new(limits);
    let gateway = gateway(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 80)),
        limits,
        Some(&session),
    );
    let key = gateway.ingress_key();
    let proxy = gateway.clone();
    // Hold the input open while the client stops reading in the middle
    // of a two-byte SOCKS response. One byte fits in the pipe at a time.
    let (mut sender, input) = tokio::io::duplex(64);
    let (output, mut receiver) = tokio::io::duplex(1);
    let stream = tokio::io::join(input, output);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let handler = tokio::spawn(async move { proxy.serve_connection(stream).await });
        key.authenticate(&mut sender).await.unwrap();
        sender.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(receiver.read_u8().await.unwrap(), 5);
        assert_eq!(session.meter().active_connections(), 1);
        drop(receiver);
        assert!(handler.await.unwrap().is_err());
        assert_eq!(session.meter().active_connections(), 0);
        let (next, handler) = socks_greeting(gateway).await;
        assert_eq!(session.meter().active_connections(), 1);
        drop(next);
        assert!(handler.await.unwrap().is_err());
        assert_eq!(session.meter().active_connections(), 0);
    })
    .await
    .expect("a broken reply must not wait for the request side to close");
}

#[tokio::test]
async fn http_connect_and_socks_charge_both_directions_across_generations() {
    let initial = limits(7, 1);
    let session = SessionBudget::new(initial);
    let meter = session.meter();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_header(&mut stream).await;
        let mut request = [0; 2];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ab");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz")
            .await
            .unwrap();
    });
    let (mut client, task) = ingress(gateway(address, initial, Some(&session))).await;
    let target = format!("proxy.test:{}", address.port());
    let request =
        format!("POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nContent-Length: 2\r\n\r\nab");
    client.write_all(request.as_bytes()).await.unwrap();
    assert!(read_header(&mut client).await.starts_with(b"HTTP/1.1 200"));
    let mut bytes = [0; 3];
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"xyz");
    client.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    server.await.unwrap();
    assert_eq!(meter.transferred_bytes(), 5);

    let (address, echo) = echo_server().await;
    let (mut client, task) = ingress(gateway(address, initial, Some(&session))).await;
    let target = format!("proxy.test:{}", address.port());
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    assert!(read_header(&mut client).await.starts_with(b"HTTP/1.1 200"));
    client.write_u8(42).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), 42);
    assert_eq!(meter.transferred_bytes(), 7);

    // The new allowance belongs to later launches. The open tunnel cannot use it.
    let raised = limits(12, 1);
    session.set_limits(raised);
    client.write_u8(1).await.unwrap();
    assert!(matches!(
        task.await.unwrap(),
        Err(GatewayError::SessionByteLimitExceeded { limit: 7 })
    ));
    echo.await.unwrap();
    assert_eq!(meter.active_connections(), 0);
    assert_eq!(meter.transferred_bytes(), 7);

    let (address, echo) = echo_server().await;
    let (mut client, task) = socks_greeting(gateway(address, raised, Some(&session))).await;
    client
        .write_all(b"\x05\x01\x00\x03\x0aproxy.test")
        .await
        .unwrap();
    client.write_u16(address.port()).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    client.write_u8(42).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), 42);
    assert_eq!(meter.transferred_bytes(), 9);
    // Lowering the shared ceiling takes effect on the next chunk of the same tunnel.
    session.set_limits(limits(8, 1));
    client.write_u8(1).await.unwrap();
    assert!(matches!(
        task.await.unwrap(),
        Err(GatewayError::SessionByteLimitExceeded { limit: 8 })
    ));
    echo.await.unwrap();
    assert_eq!(meter.transferred_bytes(), 9);
    assert_eq!(meter.active_connections(), 0);
}

#[tokio::test]
async fn a_standalone_gateway_shares_usage_across_connections_but_not_other_launches() {
    let (address, server) = http_server(3).await;
    let allowance = limits(10, 1);
    let first = gateway(address, allowance, None);
    let other = gateway(address, allowance, None);
    let target = format!("proxy.test:{}", address.port());
    let request =
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    for (index, gateway) in [first.clone(), first, other].into_iter().enumerate() {
        let (mut client, task) = ingress(gateway).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let result = task.await.unwrap();
        if index == 1 {
            assert!(result.is_err());
            assert!(!response.windows(8).any(|part| part == b"response"));
        } else {
            result.unwrap();
            assert!(response.ends_with(format!("response-{index}").as_bytes()));
        }
    }
    assert_eq!(server.await.unwrap().len(), 3);
}
