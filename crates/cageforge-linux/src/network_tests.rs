// SPDX-License-Identifier: Apache-2.0

//! Private gateway startup and shutdown paths require direct access to the bridge token.

use std::io::{Read, Write};
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use cageforge_command::EnvironmentSpec;
use cageforge_network_proxy::{GatewayConfig, NetworkGateway};
use cageforge_policy::{FilesystemPolicy, NetworkLimits, NetworkPolicy, SandboxPolicy};
use cageforge_policy_compose::{
    CompositionRequest, EffectiveSandbox, PolicyCeiling, SessionBudget, compose,
};
use tempfile::TempDir;
use tokio::sync::{Semaphore, oneshot};

use super::{BridgeIngressToken, GatewayRuntime};
use crate::error::{LinuxBackendError, NetworkGatewayRuntimeError, NetworkGatewaySetupError};

fn effective_sandbox() -> EffectiveSandbox {
    let environment = EnvironmentSpec::inherit_all();
    let requested = SandboxPolicy::new(FilesystemPolicy::unrestricted(), NetworkPolicy::enabled());
    let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), environment.clone());
    compose(CompositionRequest::new(&requested, &environment, &ceiling)).expect("effective sandbox")
}

fn effective_network() -> cageforge_policy_compose::EffectiveNetworkPolicy {
    effective_sandbox().network().clone()
}

#[tokio::test]
async fn client_disconnect_during_gateway_reply_releases_both_permits() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, join};

    let budget = SessionBudget::new(NetworkLimits {
        connections: Some(NonZeroU32::MIN),
        ..NetworkLimits::UNLIMITED
    });
    let sandbox = effective_sandbox().with_network_meter(budget.meter());
    let config = GatewayConfig::new()
        .with_max_concurrent_connections(NonZeroUsize::MIN)
        .unwrap();
    let gateway = NetworkGateway::with_system_resolver(sandbox.network().clone(), config).unwrap();
    let admission = Arc::new(Semaphore::new(1));
    let token = BridgeIngressToken::generate().unwrap();

    // The second handshake needs the same gateway and session slots as the first.
    for _ in 0..2 {
        let (mut sender, input) = duplex(64);
        let (output, mut receiver) = duplex(1);
        let handler = tokio::spawn(super::serve_private_stream(
            gateway.clone(),
            gateway.ingress_key(),
            token.clone(),
            Duration::from_secs(10),
            Duration::from_secs(10),
            admission.clone().try_acquire_owned().unwrap(),
            join(input, output),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            sender.write_all(token.0.as_slice()).await.unwrap();
            sender.write_all(&[5, 1, 0]).await.unwrap();
            // Only the first byte of the SOCKS reply fits. Drop the reader
            // while the writer remains open and the gateway awaits a request.
            assert_eq!(receiver.read_u8().await.unwrap(), 5);
            assert_eq!(admission.available_permits(), 1);
            assert_eq!(budget.meter().active_connections(), 1);
            drop(receiver);
            handler
                .await
                .expect("the relay must complete without a second poll");
        })
        .await
        .expect("the bridge must stop before the SOCKS request timeout");
        assert_eq!(budget.meter().active_connections(), 0);
    }
}

#[test]
fn private_socket_rejects_a_same_user_client_without_the_bridge_token() {
    let mut runtime =
        GatewayRuntime::start(effective_network(), GatewayConfig::new()).expect("gateway runtime");
    let socket = runtime.socket_directory.join("gateway.sock");
    let mut client = UnixStream::connect(socket).expect("private socket");
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");
    client
        .write_all(b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n")
        .expect("unauthenticated request");
    let mut response = Vec::new();
    match client.read_to_end(&mut response) {
        Ok(_) => assert!(response.is_empty()),
        Err(error) => assert!(matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
        )),
    }
    runtime.shutdown().expect("gateway shutdown");
}

#[test]
fn dropping_the_runtime_removes_its_private_socket_directory() {
    let runtime =
        GatewayRuntime::start(effective_network(), GatewayConfig::new()).expect("gateway runtime");
    let directory = runtime.socket_directory.clone();
    assert!(directory.join("gateway.sock").exists());
    drop(runtime);
    assert!(!directory.exists());
}

#[test]
fn detaching_gateway_names_is_idempotent_without_stopping_the_runtime() {
    let mut runtime =
        GatewayRuntime::start(effective_network(), GatewayConfig::new()).expect("gateway runtime");
    let directory = runtime.socket_directory.clone();
    runtime.detach_host_names().expect("detach owned names");
    runtime
        .detach_host_names()
        .expect("repeat completed detachment");
    assert!(!directory.exists());
    assert!(
        runtime.thread.is_some(),
        "detachment must not stop enforcement"
    );
    runtime.shutdown().expect("gateway shutdown");
}

#[test]
fn detaching_gateway_names_preserves_a_replaced_socket_entry() {
    let mut runtime =
        GatewayRuntime::start(effective_network(), GatewayConfig::new()).expect("gateway runtime");
    let directory = runtime.socket_directory.clone();
    let socket = directory.join(super::HOST_GATEWAY_SOCKET);
    std::fs::remove_file(&socket).expect("remove original socket name");
    std::fs::write(&socket, b"unrelated replacement").expect("replacement entry");
    assert!(matches!(
        runtime.detach_host_names(),
        Err(LinuxBackendError::NetworkGatewaySetup {
            source: NetworkGatewaySetupError::SocketChanged { .. }
        })
    ));
    drop(runtime);
    assert_eq!(
        std::fs::read(&socket).expect("preserved replacement"),
        b"unrelated replacement"
    );
    std::fs::remove_file(socket).expect("remove test replacement");
    std::fs::remove_dir(directory).expect("remove empty test directory");
}

#[test]
fn detaching_gateway_names_does_not_recursively_remove_unknown_entries() {
    let mut runtime =
        GatewayRuntime::start(effective_network(), GatewayConfig::new()).expect("gateway runtime");
    let directory = runtime.socket_directory.clone();
    let unknown = directory.join("unrelated");
    std::fs::write(&unknown, b"preserve").expect("unknown entry");
    assert!(matches!(
        runtime.detach_host_names(),
        Err(LinuxBackendError::NetworkGatewaySetup {
            source: NetworkGatewaySetupError::DirectoryDetach { .. }
        })
    ));
    drop(runtime);
    assert_eq!(
        std::fs::read(&unknown).expect("preserved entry"),
        b"preserve"
    );
    std::fs::remove_file(unknown).expect("remove test entry");
    std::fs::remove_dir(directory).expect("remove empty test directory");
}

#[test]
fn gateway_shutdown_has_a_bounded_join_and_retains_the_runtime() {
    let (release_sender, release_receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        release_receiver
            .recv()
            .expect("test gateway release signal");
        Ok(())
    });
    let (shutdown, _receiver) = oneshot::channel();
    let directory = TempDir::new().expect("gateway directory");
    let mut runtime = GatewayRuntime {
        directory: Some(directory),
        socket_file: std::fs::File::open("/dev/null").expect("unused fixture socket pin"),
        socket_directory: std::path::PathBuf::new(),
        bridge_token: BridgeIngressToken::generate().expect("bridge token"),
        shutdown: Some(shutdown),
        thread: Some(thread),
    };

    let error = runtime
        .shutdown_with_timeout(Duration::from_millis(20))
        .expect_err("a blocked gateway join must be bounded");
    assert!(matches!(
        error,
        LinuxBackendError::NetworkGatewayRuntimeFailed(
            NetworkGatewayRuntimeError::ShutdownTimeout { timeout_ms: 20 }
        )
    ));
    assert!(
        runtime.thread.is_some(),
        "the live thread must remain owned"
    );
    assert!(
        runtime.directory.is_some(),
        "the socket directory must remain owned"
    );

    release_sender.send(()).expect("release test gateway");
    runtime
        .shutdown_with_timeout(Duration::from_secs(1))
        .expect("released gateway shutdown");
    assert!(runtime.thread.is_none());
}

#[test]
fn stalled_bridge_authentication_is_bounded_by_the_handshake_timeout() {
    let config = GatewayConfig::new()
        .with_handshake_timeout(Duration::from_millis(20))
        .expect("handshake timeout");
    let mut runtime = GatewayRuntime::start(effective_network(), config).expect("gateway runtime");
    let socket = runtime.socket_directory.join("gateway.sock");
    let mut client = UnixStream::connect(socket).expect("private socket");
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");

    assert_private_stream_closed(&mut client);
    runtime.shutdown().expect("gateway shutdown");
}

#[test]
fn unauthenticated_bridge_connections_share_the_instance_connection_limit() {
    let config = GatewayConfig::new()
        .with_handshake_timeout(Duration::from_secs(1))
        .expect("handshake timeout")
        .with_max_concurrent_connections(NonZeroUsize::new(1).expect("non-zero"))
        .expect("connection limit");
    let mut runtime = GatewayRuntime::start(effective_network(), config).expect("gateway runtime");
    let socket = runtime.socket_directory.join("gateway.sock");
    let _stalled = UnixStream::connect(&socket).expect("first private socket");
    thread::sleep(Duration::from_millis(20));
    let mut rejected = UnixStream::connect(socket).expect("second private socket");
    rejected
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");

    assert_private_stream_closed(&mut rejected);
    runtime.shutdown().expect("gateway shutdown");
}

fn assert_private_stream_closed(stream: &mut UnixStream) {
    let mut byte = [0; 1];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Ok(count) => panic!("private stream returned {count} unexpected bytes"),
        Err(error) => assert!(matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
        )),
    }
}
