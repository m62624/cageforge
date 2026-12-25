// SPDX-License-Identifier: Apache-2.0

//! Owner side of the private receiver transport. Only the pinned receiver
//! supplies socket tuples and private pipe handles. Network clients supply
//! neither the tuple used for attribution nor the gateway authentication key.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use super::{
    INGRESS_STARTUP_WAIT_TIMEOUT, MAX_PRE_ATTRIBUTION_CONNECTIONS, RouteRegistry, RouteServices,
    WindowsNetworkRuntimeFailure, serve_authenticated_route, wait_for_protocol_while_admitted,
};
use super::{owner_peer, route_for_connection};
use crate::runner::{
    launch::RunnerLaunch,
    protocol::{RunnerAccount, RunnerMessage, read_frame, write_frame},
    session::{RunnerHandshakePhase, read_frame_until},
};
use crate::setup::{WindowsSetupDetails, verification::PinnedRunnerResources};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinSet;

pub(super) struct Session {
    launch: Launch,
    receiver: Receiver,
}

enum Launch {
    Offline(RunnerLaunch),
    Owner(owner_peer::Launch),
}

struct Receiver {
    commands: File,
    events: File,
    process: OwnedHandle,
    port: u16,
}

struct Connection {
    input: File,
    output: File,
    route: Arc<RouteServices>,
    permit: OwnedSemaphorePermit,
}

impl Session {
    pub(super) fn start_mxc(
        setup: &WindowsSetupDetails,
        resources: &PinnedRunnerResources,
        port: u16,
    ) -> io::Result<Self> {
        let (rx, commands) = std::io::pipe()?;
        let (events, tx) = std::io::pipe()?;
        let (launch, process) = owner_peer::start(setup, resources, port, rx, tx)?;
        let mut events = File::from(OwnedHandle::from(events));
        let deadline = Instant::now() + INGRESS_STARTUP_WAIT_TIMEOUT;
        let ready = read_frame_until(&mut events, deadline, RunnerHandshakePhase::Spawn)
            .map_err(io::Error::other)?;
        if !matches!(ready, RunnerMessage::ProxyPeerListening { port: bound } if bound == port) {
            return Err(unexpected(ready));
        }
        Ok(Self {
            launch: Launch::Owner(launch),
            receiver: Receiver {
                process,
                events,
                commands: File::from(OwnedHandle::from(commands)),
                port,
            },
        })
    }

    pub(super) fn start(
        setup: &WindowsSetupDetails,
        resources: &PinnedRunnerResources,
        port: u16,
    ) -> io::Result<Self> {
        let bin = resources
            .command_runner_path()
            .parent()
            .ok_or_else(|| io::Error::other("missing installed runner directory"))?;
        let mut launch = RunnerLaunch::start(resources, setup, bin, RunnerAccount::Offline)
            .map_err(io::Error::other)?;
        let mut request = launch.take_request().map_err(io::Error::other)?;
        let mut response = launch.take_response().map_err(io::Error::other)?;
        let deadline = Instant::now() + INGRESS_STARTUP_WAIT_TIMEOUT;
        match read_frame_until(&mut response, deadline, RunnerHandshakePhase::Readiness)
            .map_err(io::Error::other)?
        {
            RunnerMessage::Ready => {}
            other => return Err(unexpected(other)),
        }
        let (rx, commands) = std::io::pipe()?;
        let (events, tx) = std::io::pipe()?;
        let boundary = launch.boundary();
        let cmd_handle = boundary
            .duplicate_inheritable_handle(rx.as_raw_handle())
            .map_err(io::Error::other)?;
        let event_handle = boundary
            .duplicate_inheritable_handle(tx.as_raw_handle())
            .map_err(io::Error::other)?;
        drop((rx, tx));
        write_frame(
            &mut request,
            RunnerMessage::StartProxyPeer {
                port,
                job: launch.job_handle,
                commands: cmd_handle,
                events: event_handle,
            },
        )
        .map_err(io::Error::other)?;
        let suspended = read_frame_until(&mut response, deadline, RunnerHandshakePhase::Spawn)
            .map_err(io::Error::other)?;
        let RunnerMessage::ProxyPeerSuspended {
            process_id,
            process_handle,
        } = suspended
        else {
            return Err(unexpected(suspended));
        };
        let process = boundary.peer_process_handle(process_handle, process_id)?;
        write_frame(&mut request, RunnerMessage::ResumeVerified { process_id })
            .map_err(io::Error::other)?;
        let mut events = File::from(OwnedHandle::from(events));
        match read_frame_until(&mut events, deadline, RunnerHandshakePhase::Spawn) {
            Ok(RunnerMessage::ProxyPeerListening { port: bound }) if bound == port => {}
            Ok(other) => return Err(unexpected(other)),
            Err(pipe_error) => {
                // The loader can fail before the receiver reaches main. Its supervisor
                // reports the native exit status on the independent runner channel.
                if let Ok(RunnerMessage::Failed { failure }) = read_frame_until(
                    &mut response,
                    Instant::now() + std::time::Duration::from_secs(2),
                    RunnerHandshakePhase::Spawn,
                ) {
                    return Err(unexpected(RunnerMessage::Failed { failure }));
                }
                return Err(io::Error::other(pipe_error));
            }
        }
        Ok(Self {
            launch: Launch::Offline(launch),
            receiver: Receiver {
                process,
                events,
                commands: File::from(OwnedHandle::from(commands)),
                port,
            },
        })
    }

    pub(super) fn run(
        self,
        routes: RouteRegistry,
        ready: mpsc::SyncSender<Result<(), WindowsNetworkRuntimeFailure>>,
        mut shutdown: oneshot::Receiver<()>,
    ) -> Result<(), WindowsNetworkRuntimeFailure> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(MAX_PRE_ATTRIBUTION_CONNECTIONS * 2 + 4)
            .enable_all()
            .build()
            .map_err(|source| WindowsNetworkRuntimeFailure::RuntimeConstruction { source })?;
        let Self { launch, receiver } = self;
        runtime.block_on(async move {
            let (sender, mut pending)=tokio::sync::mpsc::channel(1);
            let mut admission=tokio::task::spawn_blocking(move||receiver.admit(routes,sender));
            let mut connections=JoinSet::new();
            let reported=ready.send(Ok(())).is_ok();
            let result=if reported {loop {
                tokio::select! {
                    _=&mut shutdown => break Ok(()),
                    connection=pending.recv()=>match connection {
                        Some(connection)=>{connections.spawn(connection.serve());},
                        None=>break Err(()),
                    },
                    Some(done)=connections.join_next(), if !connections.is_empty()=>{if done.is_err(){break Err(());}}
                }
            }} else {Err(())};
            // Closing the peer Job releases the other ends of every private pipe,
            // including the one on which the admission worker may be blocked.
            drop(pending);
            let boundary = match &launch {
                Launch::Offline(runner) => runner.boundary(),
                Launch::Owner(owner) => Arc::clone(&owner.boundary),
            };
            let _=boundary.terminate_job(0);
            let _=boundary.wait_runner(std::time::Duration::from_secs(2));
            drop(boundary);
            drop(launch);
            connections.abort_all();
            while connections.join_next().await.is_some() {}
            let stopped=(&mut admission).await.map_err(|_|WindowsNetworkRuntimeFailure::ConnectionTaskPanicked)?;
            if result.is_err() {
                let source=stopped.err().unwrap_or_else(||io::Error::other("proxy admission stopped"));
                return Err(WindowsNetworkRuntimeFailure::PeerChannel{source});
            }
            Ok(())
        })
    }
}

impl Receiver {
    fn admit(
        mut self,
        routes: RouteRegistry,
        sender: tokio::sync::mpsc::Sender<Connection>,
    ) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_PRE_ATTRIBUTION_CONNECTIONS));
        loop {
            let message = read_frame(&mut self.events).map_err(io::Error::other)?;
            let RunnerMessage::ProxyPeerConnection {
                remote_port,
                input,
                output,
            } = message
            else {
                return Err(unexpected(message));
            };
            if remote_port == 0 || input == output {
                return Err(io::Error::other("invalid receiver connection"));
            }
            let addr = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let admitted = slots.clone().try_acquire_owned().ok().and_then(|permit| {
                let route =
                    route_for_connection(&routes, addr(self.port), addr(remote_port)).ok()?;
                Some((permit, route))
            });
            let allowed = admitted.is_some();
            if let Some((permit, route)) = admitted {
                let input = self.copy_pipe(input)?;
                let output = self.copy_pipe(output)?;
                sender
                    .blocking_send(Connection {
                        input,
                        output,
                        permit,
                        route,
                    })
                    .map_err(|_| io::Error::other("proxy ingress stopped"))?;
            }
            write_frame(
                &mut self.commands,
                RunnerMessage::ProxyPeerVerdict {
                    remote_port,
                    allowed,
                },
            )
            .map_err(io::Error::other)?;
        }
    }

    #[allow(unsafe_code)]
    fn copy_pipe(&self, value: u64) -> io::Result<File> {
        use windows_sys::Win32::{
            Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
            Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
            System::Threading::GetCurrentProcess,
        };
        let value = usize::try_from(value).map_err(io::Error::other)?;
        if value == 0 || value == usize::MAX {
            return Err(io::Error::other("invalid peer handle"));
        }
        let mut duplicate = std::ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                self.process.as_raw_handle(),
                value as _,
                GetCurrentProcess(),
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let pipe = unsafe { OwnedHandle::from_raw_handle(duplicate) };
        if unsafe { GetFileType(pipe.as_raw_handle()) } != FILE_TYPE_PIPE {
            return Err(io::Error::other("unexpected receiver handle type"));
        }
        Ok(File::from(pipe))
    }
}

impl Connection {
    async fn serve(self) {
        let Self {
            mut input,
            mut output,
            route,
            permit,
        } = self;
        let (gateway, bridge) = tokio::io::duplex(16 * 1024);
        let (mut downstream, mut upstream) = tokio::io::split(bridge);
        let ingress = tokio::runtime::Handle::current();
        let egress = ingress.clone();
        let receive = tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut buf = [0; 8192];
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    return ingress.block_on(upstream.shutdown());
                }
                ingress.block_on(upstream.write_all(&buf[..n]))?;
            }
        });
        let send = tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut buf = [0; 8192];
            loop {
                let n = egress.block_on(downstream.read(&mut buf))?;
                if n == 0 {
                    return Ok(());
                }
                output.write_all(&buf[..n])?;
            }
        });
        let mut stream = tokio::io::BufReader::with_capacity(1, gateway);
        // Keep the slot until both pipe workers exit. The protocol deadline also
        // applies to a client that connects without sending its first byte.
        if wait_for_protocol_while_admitted(&mut stream, route.handshake_timeout, &permit)
            .await
            .is_ok()
        {
            let _ = serve_authenticated_route(stream, route).await;
        } else {
            drop(stream);
        }
        let _ = tokio::join!(receive, send);
        drop(permit);
    }
}

fn unexpected(message: RunnerMessage) -> io::Error {
    match message {
        RunnerMessage::Failed { failure } => io::Error::other(format!(
            "{:?}/{:?} ({:?}): {}",
            failure.stage(),
            failure.code(),
            failure.native_code(),
            failure.detail()
        )),
        other => io::Error::other(format!("unexpected proxy message {}", other.kind())),
    }
}
