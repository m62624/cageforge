// SPDX-License-Identifier: Apache-2.0

//! Process-wide Windows proxy ingress and per-launch route isolation.

pub(crate) mod attribution;
mod peer;

use std::collections::{HashMap, HashSet};
use std::io;
#[cfg(test)]
use std::mem::size_of;
#[cfg(test)]
use std::net::TcpListener as StdTcpListener;
use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(test)]
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, Weak, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cageforge_network_proxy::{
    GatewayConfig, GatewayError, GatewayIngressKey, NetworkGateway, SystemResolver,
};
use cageforge_policy_compose::EffectiveNetworkPolicy;
use thiserror::Error;
use tokio::io::AsyncReadExt;
#[cfg(test)]
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
#[cfg(test)]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
#[cfg(test)]
use tokio::task::JoinSet;
use tokio::time::timeout;
#[cfg(test)]
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IPPROTO_TCP, SO_EXCLUSIVEADDRUSE, SOCK_STREAM,
    SOCKADDR, SOCKADDR_IN, SOCKET, SOCKET_ERROR, SOL_SOCKET, SOMAXCONN, WSAGetLastError, bind,
    closesocket, listen, setsockopt, socket,
};
use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};

use crate::network::attribution::WindowsNetworkAttributionError;

const MAX_PRE_ATTRIBUTION_CONNECTIONS: usize = 256;
const MAX_ROUTE_SID_ATTEMPTS: usize = 64;
const WINSOCK_VERSION_2_2: u16 = 0x0202;
const PROXY_INGRESS_THREAD_NAME: &str = "cageforge-windows-proxy-ingress";
const PROXY_INGRESS_RECOVERY_THREAD_NAME: &str = "cageforge-windows-proxy-recovery";
const INGRESS_STARTUP_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
// A shared lookup spans runner bootstrap, pipe connection, the peer handshake
// and runtime readiness. Each of those has its own shorter watchdog.
const SHARED_INGRESS_STARTUP_TIMEOUT: Duration = Duration::from_secs(90);
const INGRESS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const INGRESS_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(5);

static SHARED_INGRESSES: LazyLock<(Mutex<SharedIngressRegistry>, Condvar)> =
    LazyLock::new(|| (Mutex::new(SharedIngressRegistry::default()), Condvar::new()));

pub(crate) struct WindowsProxyRoute {
    sid: String,
    services: Arc<RouteServices>,
    ingress: Arc<WindowsProxyIngress>,
}

#[derive(Default)]
struct SharedIngressRegistry {
    ingresses: HashMap<IngressIdentity, Weak<WindowsProxyIngress>>,
    retiring_ports: HashSet<u16>,
    starting: HashSet<IngressIdentity>,
}

pub(crate) struct WindowsProxyIngress {
    identity: IngressIdentity,
    routes: RouteRegistry,
    thread: Mutex<Option<JoinHandle<Result<(), WindowsNetworkRuntimeFailure>>>>,
    shutdown: Mutex<Option<oneshot::Sender<()>>>,
    winsock: Option<WinsockSession>,
}

type RouteRegistry = Arc<Mutex<HashMap<String, Arc<RouteServices>>>>;

/// Failure while constructing the shared Windows ingress or one isolated route.
#[derive(Debug, Error)]
pub enum WindowsNetworkGatewayError {
    /// The verified offline-account receiver could not be started.
    #[error("failed to start the Windows proxy receiver: {source}")]
    PeerStart {
        /// Runner or receiver setup failure.
        source: io::Error,
    },
    /// Setup did not provide exactly one fixed port.
    #[error("Windows proxy ingress requires one non-zero port, found {ports:?}")]
    InvalidProxyPorts {
        /// Rejected setup ports.
        ports: Vec<u16>,
    },
    /// The process-wide ingress registry was poisoned by a panic.
    #[error("process-wide Windows proxy ingress registry is poisoned")]
    SharedRegistryPoisoned,
    /// Another verified setup in this process already owns one required port.
    #[error("Windows proxy ingress port {port} is already owned by another setup identity")]
    PortOwnedByDifferentSetup {
        /// Conflicting fixed loopback port.
        port: u16,
    },
    /// Winsock initialization failed.
    #[error("failed to initialize Winsock 2.2 for Windows proxy ingress: error {code}")]
    WinsockInitialization {
        /// Native Winsock code.
        code: i32,
    },
    /// Winsock returned a different runtime version.
    #[error("Winsock 2.2 is unavailable; runtime reported version {actual:#06x}")]
    WinsockVersion {
        /// Version returned in `WSADATA`.
        actual: u16,
    },
    /// Creating an ingress socket failed.
    #[error("failed to create the Windows {protocol} proxy ingress socket: error {code}")]
    ListenerSocket {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Native Winsock code.
        code: i32,
    },
    /// The listener could not require exclusive address ownership.
    #[error(
        "failed to require exclusive ownership for Windows {protocol} proxy ingress: error {code}"
    )]
    ListenerExclusiveAddress {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Native Winsock code.
        code: i32,
    },
    /// Binding an exact fixed listener failed.
    #[error("failed to bind Windows {protocol} proxy ingress at {address}: error {code}")]
    ListenerBind {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Exact fixed loopback address.
        address: SocketAddrV4,
        /// Native Winsock code.
        code: i32,
    },
    /// Starting the native listener backlog failed.
    #[error("failed to listen on Windows {protocol} proxy ingress at {address}: error {code}")]
    ListenerListen {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Exact fixed loopback address.
        address: SocketAddrV4,
        /// Native Winsock code.
        code: i32,
    },
    /// Switching the listener to asynchronous mode failed.
    #[error("failed to configure Windows {protocol} proxy ingress at {address}: {source}")]
    ListenerNonblocking {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Exact fixed loopback address.
        address: SocketAddrV4,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Starting the dedicated ingress thread failed.
    #[error("failed to start the Windows proxy ingress thread: {source}")]
    ThreadSpawn {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// The runtime failed before publishing readiness.
    #[error("Windows proxy ingress failed during startup: {source}")]
    RuntimeStartup {
        /// Exact runtime startup failure.
        #[source]
        source: WindowsNetworkRuntimeFailure,
    },
    /// The startup channel closed without a typed readiness result.
    #[error("Windows proxy ingress startup channel closed unexpectedly")]
    StartupChannelClosed,
    /// Another caller's ingress startup did not publish a result in time.
    #[error("timed out waiting for another caller to publish the shared Windows proxy ingress")]
    StartupWaitTimeout,
    /// The dedicated runtime did not acknowledge readiness after peer startup.
    #[error("Windows proxy runtime did not acknowledge startup within the readiness deadline")]
    RuntimeReadyTimeout,
    /// The ingress thread panicked during startup.
    #[error("Windows proxy ingress thread panicked during startup")]
    StartupThreadPanicked,
    /// The already-shared ingress is no longer healthy.
    #[error("shared Windows proxy ingress is unavailable: {source}")]
    ExistingRuntime {
        /// Runtime health failure.
        #[source]
        source: WindowsNetworkRuntimeError,
    },
    /// Constructing the exact-target gateway failed.
    #[error("failed to initialize the Windows policy gateway: {source}")]
    GatewayInitialization {
        /// Portable gateway failure.
        #[source]
        source: GatewayError,
    },
    /// Generating a random route SID failed.
    #[error("failed to generate a Windows proxy route SID: {source}")]
    RouteSidGeneration {
        /// Operating-system randomness failure.
        #[source]
        source: getrandom::Error,
    },
    /// Every bounded random candidate collided with an active route.
    #[error("all {attempts} generated Windows proxy route SIDs collided")]
    RouteSidCollisionLimit {
        /// Number of generated candidates.
        attempts: usize,
    },
    /// The per-ingress route registry was poisoned by a panic.
    #[error("Windows proxy route registry is poisoned")]
    RouteRegistryPoisoned,
}

struct RouteServices {
    package: std::sync::OnceLock<LaunchIdentity>,
    gateway: NetworkGateway<SystemResolver>,
    ingress_key: GatewayIngressKey,
    handshake_timeout: Duration,
}

struct WindowsIngressRecovery {
    thread: Option<JoinHandle<Result<(), WindowsNetworkRuntimeFailure>>>,
    port: u16,
    winsock: Option<WinsockSession>,
}

/// Failure detected while a shared Windows ingress is serving active children.
#[derive(Debug, Error)]
pub enum WindowsNetworkRuntimeError {
    /// The runtime thread state lock was poisoned.
    #[error("Windows proxy ingress runtime state is poisoned")]
    StatePoisoned,
    /// The shared ingress stopped with a typed native failure.
    #[error("Windows proxy ingress runtime failed: {source}")]
    Failed {
        /// Exact runtime failure.
        #[source]
        source: WindowsNetworkRuntimeFailure,
    },
    /// The ingress stopped cleanly while a sandbox still depended on it.
    #[error("Windows proxy ingress stopped before the sandboxed process")]
    StoppedBeforeProcess,
    /// The ingress runtime thread panicked.
    #[error("Windows proxy ingress runtime thread panicked")]
    Panicked,
    /// The ingress runtime did not finish shutting down within the bounded
    /// cleanup interval. Its owner must retain the runtime and retry cleanup.
    #[error("Windows proxy ingress did not shut down within {timeout_ms} ms")]
    ShutdownTimeout {
        /// Maximum time allowed for one ingress shutdown attempt.
        timeout_ms: u128,
    },
}

struct LaunchIdentity {
    package_sid: String,
    boundary: Weak<crate::runner::parent::BoundaryTerminator>,
}

struct WinsockSession;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IngressIdentity {
    owner_sid: String,
    address: SocketAddrV4,
}

/// A typed failure produced by the process-wide Windows ingress thread.
#[derive(Debug, Error)]
pub enum WindowsNetworkRuntimeFailure {
    /// The private transport to the named receiver failed.
    #[error("Windows proxy receiver channel failed: {source}")]
    PeerChannel {
        /// Native channel or protocol failure.
        source: io::Error,
    },
    /// Tokio could not construct the dedicated runtime.
    #[error("failed to construct the Windows proxy ingress runtime: {source}")]
    RuntimeConstruction {
        /// Runtime construction failure.
        #[source]
        source: io::Error,
    },
    /// A reserved listener could not be registered with Tokio.
    #[error("failed to register the Windows {protocol} proxy listener: {source}")]
    ListenerRegistration {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Listener registration failure.
        #[source]
        source: io::Error,
    },
    /// Startup readiness could not reach the constructing thread.
    #[error("Windows proxy ingress startup receiver closed")]
    StartupReceiverClosed,
    /// A listener failed after startup.
    #[error("Windows {protocol} proxy listener failed after startup: {source}")]
    Listener {
        /// HTTP or SOCKS5 listener.
        protocol: &'static str,
        /// Listener failure.
        #[source]
        source: io::Error,
    },
    /// One connection task panicked instead of failing closed normally.
    #[error("Windows proxy ingress connection task panicked")]
    ConnectionTaskPanicked,
}

#[cfg(test)]
struct RawSocketGuard(SOCKET);

#[derive(Debug, Error)]
pub(crate) enum WindowsNetworkIngressError {
    #[cfg(test)]
    #[error("failed to read accepted Windows proxy {endpoint} address: {source}")]
    Address {
        endpoint: &'static str,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Attribution(#[from] WindowsNetworkAttributionError),
    #[error("Windows proxy route registry is poisoned")]
    RouteRegistryPoisoned,
    #[error("proxy client has no live package route")]
    RouteMissing,
    #[error("proxy package matches multiple route registrations")]
    RouteDuplicate,
    #[error(transparent)]
    Job(#[from] crate::runner::parent::ParentBoundaryError),
    #[error("Windows {protocol} proxy protocol negotiation timed out")]
    ProtocolTimeout { protocol: &'static str },
    #[error("failed to inspect Windows {protocol} proxy protocol: {source}")]
    ProtocolRead {
        protocol: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("proxy client closed before sending a protocol byte")]
    ClientDisconnected,
    #[error("failed to authenticate the private Windows gateway bridge: {source}")]
    GatewayAuthentication {
        #[source]
        source: io::Error,
    },
    #[error("Windows policy gateway rejected the connection: {source}")]
    Gateway {
        #[source]
        source: GatewayError,
    },
    #[error("Windows proxy attribution worker panicked or was cancelled")]
    #[cfg(test)]
    AttributionWorker,
}

impl WindowsProxyRoute {
    pub(crate) fn register_package(
        &self,
        process: &std::os::windows::io::OwnedHandle,
        boundary: &Arc<crate::runner::parent::BoundaryTerminator>,
    ) -> Result<(), WindowsNetworkIngressError> {
        let package = attribution::package_for_process(process)?;
        let routes = self
            .ingress
            .routes
            .lock()
            .map_err(|_| WindowsNetworkIngressError::RouteRegistryPoisoned)?;
        if routes.values().any(|route| {
            route
                .package
                .get()
                .is_some_and(|id| id.package_sid == package)
        }) {
            return Err(WindowsNetworkIngressError::RouteDuplicate);
        }
        self.services
            .package
            .set(LaunchIdentity {
                package_sid: package,
                boundary: Arc::downgrade(boundary),
            })
            .map_err(|_| WindowsNetworkIngressError::RouteDuplicate)
    }

    pub(crate) fn sid(&self) -> &str {
        &self.sid
    }

    pub(crate) fn address(&self) -> SocketAddrV4 {
        self.ingress.address()
    }

    pub(crate) fn check_health(&self) -> Result<(), WindowsNetworkRuntimeError> {
        self.ingress.check_health()
    }
}

impl Drop for WindowsProxyRoute {
    fn drop(&mut self) {
        remove_route_if_owned(&self.ingress.routes, &self.sid, &self.services);
    }
}

impl WindowsProxyIngress {
    pub(crate) fn for_setup(
        setup: &crate::setup::WindowsSetupDetails,
        resources: &crate::setup::verification::PinnedRunnerResources,
    ) -> Result<Arc<Self>, WindowsNetworkGatewayError> {
        Self::shared_with(setup.owner_sid(), setup.proxy_ports(), |identity| {
            let session = peer::Session::start(setup, resources, identity.address.port())
                .map_err(|source| WindowsNetworkGatewayError::PeerStart { source })?;
            Self::start_with(identity, move |routes, ready, shutdown| {
                session.run(routes, ready, shutdown)
            })
        })
    }

    #[cfg(test)]
    fn shared(owner_sid: &str, ports: &[u16]) -> Result<Arc<Self>, WindowsNetworkGatewayError> {
        Self::shared_with(owner_sid, ports, |identity| {
            let winsock = initialize_winsock()?;
            let listener = exclusive_listener(identity.address)?;
            Self::start_with(identity, move |routes, ready, shutdown| {
                let _winsock = winsock;
                run_ingress(listener, routes, ready, shutdown)
            })
        })
    }

    fn shared_with(
        owner_sid: &str,
        ports: &[u16],
        start: impl FnOnce(IngressIdentity) -> Result<Self, WindowsNetworkGatewayError>,
    ) -> Result<Arc<Self>, WindowsNetworkGatewayError> {
        let address = ingress_address(ports)?;
        let identity = IngressIdentity {
            owner_sid: owner_sid.to_string(),
            address,
        };
        let lookup_started = Instant::now();
        loop {
            let existing = {
                let (registry, _) = &*SHARED_INGRESSES;
                let mut shared = registry
                    .lock()
                    .map_err(|_| WindowsNetworkGatewayError::SharedRegistryPoisoned)?;
                match shared.ingresses.get(&identity).and_then(Weak::upgrade) {
                    Some(ingress) => Some(ingress),
                    None => {
                        shared.ingresses.remove(&identity);
                        None
                    }
                }
            };
            if let Some(ingress) = existing {
                match ingress.check_health() {
                    Ok(()) => return Ok(ingress),
                    Err(source) => {
                        let (registry, _) = &*SHARED_INGRESSES;
                        let mut shared = registry
                            .lock()
                            .map_err(|_| WindowsNetworkGatewayError::SharedRegistryPoisoned)?;
                        let is_current = shared
                            .ingresses
                            .get(&identity)
                            .and_then(Weak::upgrade)
                            .is_some_and(|registered| Arc::ptr_eq(&registered, &ingress));
                        if is_current {
                            shared.ingresses.remove(&identity);
                        }
                        return Err(WindowsNetworkGatewayError::ExistingRuntime { source });
                    }
                }
            }

            let (registry, ready) = &*SHARED_INGRESSES;
            let mut shared = registry
                .lock()
                .map_err(|_| WindowsNetworkGatewayError::SharedRegistryPoisoned)?;

            // Another caller may have published the ingress after the first
            // short lookup. Re-check before reserving a new startup.
            if shared
                .ingresses
                .get(&identity)
                .and_then(Weak::upgrade)
                .is_some()
            {
                continue;
            }
            if shared.starting.contains(&identity) {
                shared =
                    wait_for_starting_ingress(ready, shared, &identity, lookup_started.elapsed())?;
                drop(shared);
                continue;
            }
            shared.ingresses.remove(&identity);
            if let Some(port) = shared
                .ingresses
                .keys()
                .map(|key| key.address.port())
                .chain(shared.retiring_ports.iter().copied())
                .chain(shared.starting.iter().map(|key| key.address.port()))
                .find(|port| *port == address.port())
            {
                return Err(WindowsNetworkGatewayError::PortOwnedByDifferentSetup { port });
            }
            shared.starting.insert(identity.clone());
            drop(shared);

            // Native listener creation and readiness may perform blocking I/O
            // and join a failed startup thread; never do either under the
            // process-wide registry mutex.
            let started = start(identity.clone());
            let mut shared = match registry.lock() {
                Ok(shared) => shared,
                Err(_) => {
                    ready.notify_all();
                    return Err(WindowsNetworkGatewayError::SharedRegistryPoisoned);
                }
            };
            shared.starting.remove(&identity);
            let result = match started {
                Ok(ingress) => {
                    let ingress = Arc::new(ingress);
                    shared
                        .ingresses
                        .insert(ingress.identity.clone(), Arc::downgrade(&ingress));
                    Ok(ingress)
                }
                Err(error) => Err(error),
            };
            ready.notify_all();
            return result;
        }
    }

    pub(crate) fn register_route(
        self: &Arc<Self>,
        policy: EffectiveNetworkPolicy,
        config: GatewayConfig,
    ) -> Result<WindowsProxyRoute, WindowsNetworkGatewayError> {
        self.check_health()
            .map_err(|source| WindowsNetworkGatewayError::ExistingRuntime { source })?;
        let handshake_timeout = config.handshake_timeout();
        let gateway = NetworkGateway::with_system_resolver(policy, config)
            .map_err(|source| WindowsNetworkGatewayError::GatewayInitialization { source })?;
        let services = Arc::new(RouteServices {
            package: std::sync::OnceLock::new(),
            ingress_key: gateway.ingress_key(),
            gateway,
            handshake_timeout,
        });
        let mut routes = self
            .routes
            .lock()
            .map_err(|_| WindowsNetworkGatewayError::RouteRegistryPoisoned)?;
        for _ in 0..MAX_ROUTE_SID_ATTEMPTS {
            let sid = random_route_sid()?;
            if routes.contains_key(&sid) {
                continue;
            }
            routes.insert(sid.clone(), Arc::clone(&services));
            return Ok(WindowsProxyRoute {
                sid,
                services,
                ingress: Arc::clone(self),
            });
        }
        Err(WindowsNetworkGatewayError::RouteSidCollisionLimit {
            attempts: MAX_ROUTE_SID_ATTEMPTS,
        })
    }

    pub(crate) fn address(&self) -> SocketAddrV4 {
        self.identity.address
    }

    pub(crate) fn check_health(&self) -> Result<(), WindowsNetworkRuntimeError> {
        let handle = {
            let mut thread = self
                .thread
                .lock()
                .map_err(|_| WindowsNetworkRuntimeError::StatePoisoned)?;
            let Some(handle) = thread.as_ref() else {
                return Err(WindowsNetworkRuntimeError::StoppedBeforeProcess);
            };
            if !handle.is_finished() {
                return Ok(());
            }
            thread
                .take()
                .ok_or(WindowsNetworkRuntimeError::StoppedBeforeProcess)?
        };
        match handle.join() {
            Ok(Ok(())) => Err(WindowsNetworkRuntimeError::StoppedBeforeProcess),
            Ok(Err(source)) => Err(WindowsNetworkRuntimeError::Failed { source }),
            Err(_) => Err(WindowsNetworkRuntimeError::Panicked),
        }
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> Result<(), WindowsNetworkRuntimeError> {
        let deadline = Instant::now() + timeout;
        loop {
            let finished = {
                let thread = self
                    .thread
                    .lock()
                    .map_err(|_| WindowsNetworkRuntimeError::StatePoisoned)?;
                let Some(thread) = thread.as_ref() else {
                    return Ok(());
                };
                thread.is_finished()
            };
            if finished {
                break;
            }
            if Instant::now() >= deadline {
                return Err(WindowsNetworkRuntimeError::ShutdownTimeout {
                    timeout_ms: timeout.as_millis(),
                });
            }
            std::thread::sleep(INGRESS_SHUTDOWN_POLL_INTERVAL);
        }

        let thread = self
            .thread
            .lock()
            .map_err(|_| WindowsNetworkRuntimeError::StatePoisoned)?
            .take();
        let Some(thread) = thread else {
            return Ok(());
        };
        match thread.join() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(source)) => Err(WindowsNetworkRuntimeError::Failed { source }),
            Err(_) => Err(WindowsNetworkRuntimeError::Panicked),
        }
    }

    fn take_thread(&mut self) -> Option<JoinHandle<Result<(), WindowsNetworkRuntimeFailure>>> {
        match self.thread.get_mut() {
            Ok(thread) => thread.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }

    fn start_with(
        identity: IngressIdentity,
        run: impl FnOnce(
            RouteRegistry,
            mpsc::SyncSender<Result<(), WindowsNetworkRuntimeFailure>>,
            oneshot::Receiver<()>,
        ) -> Result<(), WindowsNetworkRuntimeFailure>
        + Send
        + 'static,
    ) -> Result<Self, WindowsNetworkGatewayError> {
        let winsock = initialize_winsock()?;
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name(PROXY_INGRESS_THREAD_NAME.to_owned())
            .spawn({
                let routes = Arc::clone(&routes);
                move || run(routes, ready_sender, shutdown_receiver)
            })
            .map_err(|source| WindowsNetworkGatewayError::ThreadSpawn { source })?;
        let port = identity.address.port();
        match ready_receiver.recv_timeout(INGRESS_STARTUP_WAIT_TIMEOUT) {
            Ok(Ok(())) => Ok(Self {
                identity,
                routes,
                thread: Mutex::new(Some(thread)),
                shutdown: Mutex::new(Some(shutdown_sender)),
                winsock: Some(winsock),
            }),
            Ok(Err(source)) => {
                let _ = shutdown_sender.send(());
                retain_ingress_thread(thread, port, Some(winsock));
                Err(WindowsNetworkGatewayError::RuntimeStartup { source })
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = shutdown_sender.send(());
                retain_ingress_thread(thread, port, Some(winsock));
                Err(WindowsNetworkGatewayError::StartupChannelClosed)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = shutdown_sender.send(());
                retain_ingress_thread(thread, port, Some(winsock));
                Err(WindowsNetworkGatewayError::RuntimeReadyTimeout)
            }
        }
    }
}

impl Drop for WindowsProxyIngress {
    fn drop(&mut self) {
        let port = self.identity.address.port();
        // Remove the weak entry and reserve the fixed port only for this
        // short critical section. The reservation prevents a replacement
        // ingress from racing the old listeners while the runtime is joined,
        // without holding the registry mutex during shutdown or I/O.
        if let Ok(mut registry) = SHARED_INGRESSES.0.lock() {
            registry.ingresses.remove(&self.identity);
            registry.retiring_ports.insert(port);
        }
        let shutdown_sender = match self.shutdown.get_mut() {
            Ok(sender) => sender.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(sender) = shutdown_sender {
            let _ = sender.send(());
        }
        let _ = self.shutdown_with_timeout(INGRESS_SHUTDOWN_TIMEOUT);
        if let Some(thread) = self.take_thread() {
            retain_ingress_thread(thread, port, self.winsock.take());
        } else if let Ok(mut registry) = SHARED_INGRESSES.0.lock() {
            registry.retiring_ports.remove(&port);
        }
    }
}

impl WindowsIngressRecovery {
    fn join(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(mut registry) = SHARED_INGRESSES.0.lock() {
            registry.retiring_ports.remove(&self.port);
        }
        self.winsock.take();
    }
}

impl Drop for WindowsIngressRecovery {
    fn drop(&mut self) {
        if self.thread.is_some() {
            // A failed recovery-thread spawn must not release a live listener,
            // its Winsock session, or its reserved ports.
            std::mem::forget(self.thread.take());
            std::mem::forget(self.winsock.take());
        }
    }
}

#[allow(unsafe_code)]
impl Drop for WinsockSession {
    fn drop(&mut self) {
        unsafe {
            WSACleanup();
        }
    }
}

#[cfg(test)]
impl RawSocketGuard {
    fn take(&mut self) -> SOCKET {
        std::mem::replace(&mut self.0, INVALID_SOCKET)
    }
}

#[allow(unsafe_code)]
#[cfg(test)]
impl Drop for RawSocketGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            unsafe {
                closesocket(self.0);
            }
        }
    }
}

fn wait_for_starting_ingress<'registry>(
    ready: &Condvar,
    shared: MutexGuard<'registry, SharedIngressRegistry>,
    identity: &IngressIdentity,
    elapsed: Duration,
) -> Result<MutexGuard<'registry, SharedIngressRegistry>, WindowsNetworkGatewayError> {
    let remaining = SHARED_INGRESS_STARTUP_TIMEOUT.saturating_sub(elapsed);
    if remaining.is_zero() {
        return Err(WindowsNetworkGatewayError::StartupWaitTimeout);
    }
    let (shared, result) = ready
        .wait_timeout_while(shared, remaining, |state| state.starting.contains(identity))
        .map_err(|_| WindowsNetworkGatewayError::SharedRegistryPoisoned)?;
    if result.timed_out() && shared.starting.contains(identity) {
        Err(WindowsNetworkGatewayError::StartupWaitTimeout)
    } else {
        Ok(shared)
    }
}

fn retain_ingress_thread(
    thread: JoinHandle<Result<(), WindowsNetworkRuntimeFailure>>,
    port: u16,
    winsock: Option<WinsockSession>,
) {
    // The ingress thread owns the listeners and may still accept connections.
    // Keep its Winsock session and reserved port names alive until the thread
    // has exited, otherwise a replacement could impersonate the old gateway.
    if let Ok(mut registry) = SHARED_INGRESSES.0.lock() {
        registry.retiring_ports.insert(port);
    }
    let recovery = WindowsIngressRecovery {
        thread: Some(thread),
        port,
        winsock,
    };
    let _ = std::thread::Builder::new()
        .name(PROXY_INGRESS_RECOVERY_THREAD_NAME.to_owned())
        .spawn(move || recovery.join());
}

fn remove_route_if_owned(
    routes: &Mutex<HashMap<String, Arc<RouteServices>>>,
    sid: &str,
    services: &Arc<RouteServices>,
) {
    // A poisoned registry may contain an incomplete mutation from the
    // panicking holder. Keep this route registered in that case: leaving a
    // stale route is fail-closed, while removing an entry from an uncertain
    // map could detach another launch's policy.
    let Ok(mut routes) = routes.lock() else {
        return;
    };
    if routes
        .get(sid)
        .is_some_and(|registered| Arc::ptr_eq(registered, services))
    {
        routes.remove(sid);
    }
}

fn ingress_address(ports: &[u16]) -> Result<SocketAddrV4, WindowsNetworkGatewayError> {
    match ports {
        [port] if *port != 0 => Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port)),
        _ => Err(WindowsNetworkGatewayError::InvalidProxyPorts {
            ports: ports.to_vec(),
        }),
    }
}

#[allow(unsafe_code)]
fn initialize_winsock() -> Result<WinsockSession, WindowsNetworkGatewayError> {
    let mut data = WSADATA::default();
    let status = unsafe { WSAStartup(WINSOCK_VERSION_2_2, &mut data) };
    if status != 0 {
        return Err(WindowsNetworkGatewayError::WinsockInitialization { code: status });
    }
    let session = WinsockSession;
    if data.wVersion != WINSOCK_VERSION_2_2 {
        return Err(WindowsNetworkGatewayError::WinsockVersion {
            actual: data.wVersion,
        });
    }
    Ok(session)
}

#[allow(unsafe_code)]
#[cfg(test)]
fn exclusive_listener(address: SocketAddrV4) -> Result<StdTcpListener, WindowsNetworkGatewayError> {
    let label = "HTTP/SOCKS5";
    let socket = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    if socket == INVALID_SOCKET {
        return Err(WindowsNetworkGatewayError::ListenerSocket {
            protocol: label,
            code: unsafe { WSAGetLastError() },
        });
    }
    let mut socket = RawSocketGuard(socket);
    let exclusive = 1_i32;
    if unsafe {
        setsockopt(
            socket.0,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&exclusive as *const i32).cast::<u8>(),
            size_of::<i32>() as i32,
        )
    } == SOCKET_ERROR
    {
        return Err(WindowsNetworkGatewayError::ListenerExclusiveAddress {
            protocol: label,
            code: unsafe { WSAGetLastError() },
        });
    }
    let native_address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: address.port().to_be(),
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(address.ip().octets()),
            },
        },
        sin_zero: [0; 8],
    };
    if unsafe {
        bind(
            socket.0,
            (&native_address as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        )
    } == SOCKET_ERROR
    {
        return Err(WindowsNetworkGatewayError::ListenerBind {
            protocol: label,
            address,
            code: unsafe { WSAGetLastError() },
        });
    }
    if unsafe { listen(socket.0, SOMAXCONN as i32) } == SOCKET_ERROR {
        return Err(WindowsNetworkGatewayError::ListenerListen {
            protocol: label,
            address,
            code: unsafe { WSAGetLastError() },
        });
    }
    let listener = unsafe { StdTcpListener::from_raw_socket(socket.take() as RawSocket) };
    listener.set_nonblocking(true).map_err(|source| {
        WindowsNetworkGatewayError::ListenerNonblocking {
            protocol: label,
            address,
            source,
        }
    })?;
    Ok(listener)
}

#[cfg(test)]
fn run_ingress(
    listener: StdTcpListener,
    routes: RouteRegistry,
    ready: mpsc::SyncSender<Result<(), WindowsNetworkRuntimeFailure>>,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), WindowsNetworkRuntimeFailure> {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(source) => {
            let _ = ready.send(Err(WindowsNetworkRuntimeFailure::RuntimeConstruction {
                source,
            }));
            return Ok(());
        }
    };
    runtime.block_on(async move {
        let listener = match TcpListener::from_std(listener) {
            Ok(listener) => listener,
            Err(source) => {
                let _ = ready.send(Err(WindowsNetworkRuntimeFailure::ListenerRegistration {
                    protocol: "HTTP/SOCKS5",
                    source,
                }));
                return Ok(());
            }
        };
        ready
            .send(Ok(()))
            .map_err(|_| WindowsNetworkRuntimeFailure::StartupReceiverClosed)?;
        serve_ingress(listener, routes, shutdown).await
    })
}

#[cfg(test)]
async fn serve_ingress(
    listener: TcpListener,
    routes: RouteRegistry,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), WindowsNetworkRuntimeFailure> {
    let pre_attribution = Arc::new(Semaphore::new(MAX_PRE_ATTRIBUTION_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                return Ok(());
            },
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|source| WindowsNetworkRuntimeFailure::Listener {
                    protocol: "HTTP/SOCKS5",
                    source,
                })?;
                spawn_connection(
                    &mut connections,
                    Arc::clone(&pre_attribution),
                    Arc::clone(&routes),
                    stream,
                );
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if completed.is_some_and(|result| result.is_err()) {
                    return Err(WindowsNetworkRuntimeFailure::ConnectionTaskPanicked);
                }
            }
        }
    }
}

#[cfg(test)]
fn spawn_connection(
    connections: &mut JoinSet<()>,
    pre_attribution: Arc<Semaphore>,
    routes: RouteRegistry,
    stream: TcpStream,
) {
    let Ok(permit) = pre_attribution.try_acquire_owned() else {
        return;
    };
    connections.spawn(async move {
        let _ = serve_connection(stream, routes, permit).await;
    });
}

#[cfg(test)]
async fn serve_connection(
    stream: TcpStream,
    routes: RouteRegistry,
    pre_attribution_permit: OwnedSemaphorePermit,
) -> Result<(), WindowsNetworkIngressError> {
    let local = stream
        .local_addr()
        .map_err(|source| WindowsNetworkIngressError::Address {
            endpoint: "local",
            source,
        })?;
    let peer = stream
        .peer_addr()
        .map_err(|source| WindowsNetworkIngressError::Address {
            endpoint: "peer",
            source,
        })?;
    serve_attributed_stream(stream, local, peer, routes, pre_attribution_permit).await
}

#[cfg(test)]
async fn serve_attributed_stream<S>(
    stream: S,
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
    routes: RouteRegistry,
    pre_attribution_permit: OwnedSemaphorePermit,
) -> Result<(), WindowsNetworkIngressError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let route = tokio::task::spawn_blocking(move || route_for_connection(&routes, local, peer))
        .await
        .map_err(|_| WindowsNetworkIngressError::AttributionWorker)??;
    let mut stream = tokio::io::BufReader::with_capacity(1, stream);
    wait_for_protocol_while_admitted(
        &mut stream,
        route.handshake_timeout,
        &pre_attribution_permit,
    )
    .await?;
    serve_authenticated_route(stream, route).await
}

fn route_for_connection(
    routes: &RouteRegistry,
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
) -> Result<Arc<RouteServices>, WindowsNetworkIngressError> {
    let (pid, process) = attribution::connection_process(local, peer)?;
    let package = attribution::package_for_process(&process)?;
    let route = registered_route_for_package(routes, &package)?;
    let boundary = route
        .package
        .get()
        .and_then(|identity| identity.boundary.upgrade())
        .ok_or(WindowsNetworkIngressError::RouteMissing)?;
    boundary.verify_held_process(&process, pid)?;
    Ok(route)
}

fn registered_route_for_package(
    routes: &RouteRegistry,
    package: &str,
) -> Result<Arc<RouteServices>, WindowsNetworkIngressError> {
    let routes = routes
        .lock()
        .map_err(|_| WindowsNetworkIngressError::RouteRegistryPoisoned)?;
    let mut matches = routes.values().filter(|route| {
        route
            .package
            .get()
            .is_some_and(|id| id.package_sid == package)
    });
    let route = matches
        .next()
        .ok_or(WindowsNetworkIngressError::RouteMissing)?;
    if matches.next().is_some() {
        return Err(WindowsNetworkIngressError::RouteDuplicate);
    }
    Ok(Arc::clone(route))
}

async fn wait_for_protocol_while_admitted<S: tokio::io::AsyncBufRead + Unpin>(
    stream: &mut S,
    handshake_timeout: Duration,
    _pre_attribution_permit: &tokio::sync::OwnedSemaphorePermit,
) -> Result<(), WindowsNetworkIngressError> {
    use tokio::io::AsyncBufReadExt;
    let bytes = timeout(handshake_timeout, stream.fill_buf())
        .await
        .map_err(|_| WindowsNetworkIngressError::ProtocolTimeout {
            protocol: "HTTP/SOCKS5",
        })?
        .map_err(|source| WindowsNetworkIngressError::ProtocolRead {
            protocol: "HTTP/SOCKS5",
            source,
        })?;
    if bytes.is_empty() {
        return Err(WindowsNetworkIngressError::ClientDisconnected);
    }
    Ok(())
}

async fn serve_authenticated_route<S>(
    stream: S,
    route: Arc<RouteServices>,
) -> Result<(), WindowsNetworkIngressError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    // The trusted ingress supplies this prefix after it has identified the route.
    let mut proof = Vec::new();
    route
        .ingress_key
        .authenticate(&mut proof)
        .await
        .map_err(|source| WindowsNetworkIngressError::GatewayAuthentication { source })?;
    let (reader, writer) = tokio::io::split(stream);
    let authenticated = tokio::io::join(std::io::Cursor::new(proof).chain(reader), writer);
    route
        .gateway
        .serve_connection(authenticated)
        .await
        .map_err(|source| WindowsNetworkIngressError::Gateway { source })
}

fn random_route_sid() -> Result<String, WindowsNetworkGatewayError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|source| WindowsNetworkGatewayError::RouteSidGeneration { source })?;
    let [
        first_0,
        first_1,
        first_2,
        first_3,
        second_0,
        second_1,
        second_2,
        second_3,
        third_0,
        third_1,
        third_2,
        third_3,
        fourth_0,
        fourth_1,
        fourth_2,
        fourth_3,
    ] = bytes;
    let first = u32::from_le_bytes([first_0, first_1, first_2, first_3]);
    let second = u32::from_le_bytes([second_0, second_1, second_2, second_3]);
    let third = u32::from_le_bytes([third_0, third_1, third_2, third_3]);
    let fourth = u32::from_le_bytes([fourth_0, fourth_1, fourth_2, fourth_3]);
    Ok(format!(
        "S-1-5-21-{}-{}-{}-{}",
        first, second, third, fourth
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use cageforge_command::EnvironmentSpec;
    use cageforge_network_proxy::{GatewayConfig, NetworkGateway};
    use cageforge_policy::NetworkPolicy;
    use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
    use pretty_assertions::assert_eq;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;
    use tokio::time::timeout;

    use super::{
        IngressIdentity, RouteServices, SHARED_INGRESSES, SharedIngressRegistry,
        WindowsNetworkGatewayError, WindowsNetworkIngressError, WindowsNetworkRuntimeError,
        WindowsProxyIngress, exclusive_listener, ingress_address, initialize_winsock,
        random_route_sid, registered_route_for_package, remove_route_if_owned,
        wait_for_protocol_while_admitted, wait_for_starting_ingress,
    };

    #[test]
    fn setup_requires_one_loopback_ingress_port() {
        assert_eq!(
            ingress_address(&[49152]).unwrap(),
            std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49152)
        );
        for invalid in [&[][..], &[0], &[49152, 49153]] {
            assert!(matches!(
                ingress_address(invalid),
                Err(WindowsNetworkGatewayError::InvalidProxyPorts { .. })
            ));
        }
    }

    #[test]
    fn route_selection_requires_exactly_one_registered_package() {
        let route = route_services(NetworkPolicy::unrestricted());
        let routes = Arc::new(Mutex::new(HashMap::from([(
            "first".into(),
            Arc::clone(&route),
        )])));
        let package = "S-1-15-2-123";
        assert!(matches!(
            registered_route_for_package(&routes, package),
            Err(WindowsNetworkIngressError::RouteMissing)
        ));
        assert!(
            route
                .package
                .set(super::LaunchIdentity {
                    package_sid: package.into(),
                    boundary: std::sync::Weak::new(),
                })
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registered_route_for_package(&routes, package).expect("registered package"),
            &route
        ));
        assert!(matches!(
            registered_route_for_package(&routes, "S-1-15-2-999"),
            Err(WindowsNetworkIngressError::RouteMissing)
        ));
        routes
            .lock()
            .unwrap()
            .insert("second".into(), Arc::clone(&route));
        assert!(matches!(
            registered_route_for_package(&routes, package),
            Err(WindowsNetworkIngressError::RouteDuplicate)
        ));
    }

    #[test]
    fn poisoned_route_registry_is_not_recovered_during_cleanup() {
        let route = route_services(NetworkPolicy::unrestricted());
        let sid = "S-1-5-21-1-2-3-4";
        let routes = Arc::new(Mutex::new(HashMap::from([(
            sid.to_string(),
            Arc::clone(&route),
        )])));
        let poisoned = Arc::clone(&routes);
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.lock().expect("unpoisoned route registry");
            panic!("simulate route registry mutation panic");
        }));
        assert!(panic_result.is_err());
        assert!(routes.is_poisoned());

        remove_route_if_owned(&routes, sid, &route);

        let routes = routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(routes.contains_key(sid));
    }

    #[test]
    fn ingress_replacement_waits_for_old_listeners_to_close() {
        let winsock = initialize_winsock().expect("Winsock for test ingress");
        let first = exclusive_listener(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("first test ingress listener");
        let first_port = first.local_addr().expect("first listener address").port();
        let ports = [first_port];
        let identity = IngressIdentity {
            owner_sid: format!("test-owner-{first_port}"),
            address: ingress_address(&ports).expect("test ingress ports"),
        };
        let replacement_identity = format!("{}-replacement", identity.owner_sid);
        let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
        let (shutdown_seen_sender, shutdown_seen_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let runtime = thread::spawn(move || {
            let _ = shutdown_receiver.blocking_recv();
            shutdown_seen_sender.send(()).expect("shutdown observer");
            release_receiver.recv().expect("release old listeners");
            drop(first);
            Ok(())
        });
        let ingress = Arc::new(WindowsProxyIngress {
            identity: identity.clone(),
            routes: Arc::new(Mutex::new(HashMap::new())),
            thread: Mutex::new(Some(runtime)),
            shutdown: Mutex::new(Some(shutdown_sender)),
            winsock: Some(winsock),
        });
        SHARED_INGRESSES
            .0
            .lock()
            .expect("shared ingress registry")
            .ingresses
            .insert(identity, Arc::downgrade(&ingress));

        let dropper = thread::spawn(move || drop(ingress));
        shutdown_seen_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("old ingress entered shutdown");

        let replacement_identity_for_lookup = replacement_identity.clone();
        let replacement = thread::spawn(move || {
            WindowsProxyIngress::shared(&replacement_identity_for_lookup, &ports)
        });
        let replacement_error = match replacement
            .join()
            .expect("replacement ingress lookup thread")
        {
            Ok(ingress) => {
                drop(ingress);
                panic!("replacement ingress raced old listener shutdown");
            }
            Err(error) => error,
        };
        assert!(matches!(
            replacement_error,
            WindowsNetworkGatewayError::PortOwnedByDifferentSetup { port }
                if ports.contains(&port)
        ));

        release_sender.send(()).expect("release old ingress");
        dropper.join().expect("old ingress drop thread");
        let replacement =
            WindowsProxyIngress::shared(&format!("{replacement_identity}-after"), &ports)
                .expect("replacement ingress starts after old listeners close");
        drop(replacement);
    }

    #[test]
    fn ingress_shutdown_has_a_bounded_join_and_retains_the_runtime() {
        let (release_sender, release_receiver) = mpsc::channel();
        let thread = thread::spawn(move || {
            release_receiver.recv().expect("release test ingress");
            Ok(())
        });
        let address = ingress_address(&[49_154]).expect("test ingress ports");
        let ingress = WindowsProxyIngress {
            identity: IngressIdentity {
                owner_sid: "bounded-shutdown-test".to_string(),
                address,
            },
            routes: Arc::new(Mutex::new(HashMap::new())),
            thread: Mutex::new(Some(thread)),
            shutdown: Mutex::new(None),
            winsock: Some(initialize_winsock().expect("Winsock for bounded shutdown test")),
        };

        let error = ingress
            .shutdown_with_timeout(Duration::from_millis(20))
            .expect_err("a blocked ingress join must be bounded");
        assert!(matches!(
            error,
            WindowsNetworkRuntimeError::ShutdownTimeout { timeout_ms: 20 }
        ));
        assert!(
            ingress
                .thread
                .lock()
                .expect("ingress thread state")
                .is_some()
        );

        release_sender.send(()).expect("release test ingress");
        ingress
            .shutdown_with_timeout(Duration::from_secs(1))
            .expect("released ingress shutdown");
        assert!(
            ingress
                .thread
                .lock()
                .expect("ingress thread state")
                .is_none()
        );
    }

    #[test]
    fn concurrent_shared_calls_coalesce_one_ingress() {
        let _winsock = initialize_winsock().expect("Winsock for concurrent ingress test");
        let http = exclusive_listener(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("reserve concurrent HTTP test port");
        let http_port = http
            .local_addr()
            .expect("concurrent HTTP test address")
            .port();
        drop(http);
        let ports = [http_port];
        let owner = format!("concurrent-ingress-test-{http_port}");
        let barrier = Arc::new(Barrier::new(2));
        let first_barrier = Arc::clone(&barrier);
        let first_owner = owner.clone();
        let first = thread::spawn(move || {
            first_barrier.wait();
            WindowsProxyIngress::shared(&first_owner, &ports)
        });
        let second_barrier = Arc::clone(&barrier);
        let second = thread::spawn(move || {
            second_barrier.wait();
            WindowsProxyIngress::shared(&owner, &ports)
        });
        let first = first
            .join()
            .expect("first concurrent ingress lookup")
            .expect("first concurrent ingress startup");
        let second = second
            .join()
            .expect("second concurrent ingress lookup")
            .expect("second concurrent ingress startup");
        assert!(Arc::ptr_eq(&first, &second));
        drop(first);
        drop(second);

        let _released =
            exclusive_listener(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, http_port))
                .expect("coalesced ingress released its listener");
    }

    #[test]
    fn shared_wait_accepts_publication_after_one_handshake_budget() {
        let identity = IngressIdentity {
            owner_sid: "multi-stage-startup-test".to_owned(),
            address: ingress_address(&[49_152]).expect("test ingress port"),
        };
        let registry = Mutex::new(SharedIngressRegistry::default());
        let ready = Condvar::new();
        let mut shared = registry.lock().unwrap();
        shared.starting.insert(identity.clone());
        thread::scope(|scope| {
            scope.spawn(|| {
                registry.lock().unwrap().starting.remove(&identity);
                ready.notify_all();
            });
            let shared = wait_for_starting_ingress(
                &ready,
                shared,
                &identity,
                super::INGRESS_STARTUP_WAIT_TIMEOUT,
            )
            .expect("the peer can finish after a full handshake interval");
            assert!(!shared.starting.contains(&identity));
        });
    }

    #[test]
    fn starting_ingress_wait_has_a_bounded_deadline() {
        let identity = IngressIdentity {
            owner_sid: "bounded-startup-test".to_string(),
            address: ingress_address(&[49_152]).expect("test ingress ports"),
        };
        let registry = Mutex::new(SharedIngressRegistry::default());
        let ready = Condvar::new();
        let mut shared = registry.lock().expect("startup registry");
        shared.starting.insert(identity.clone());

        let result = wait_for_starting_ingress(
            &ready,
            shared,
            &identity,
            super::SHARED_INGRESS_STARTUP_TIMEOUT,
        );

        assert!(matches!(
            result,
            Err(WindowsNetworkGatewayError::StartupWaitTimeout)
        ));
    }

    #[test]
    fn generated_route_sid_has_four_random_namespace_parts() {
        let sid = random_route_sid().expect("route SID");
        let parts = sid.split('-').collect::<Vec<_>>();

        assert_eq!(&parts[..4], &["S", "1", "5", "21"]);
        assert_eq!(parts.len(), 8);
        assert!(parts[4..].iter().all(|part| part.parse::<u32>().is_ok()));
    }

    #[tokio::test]
    async fn protocol_stalls_remain_inside_the_pre_attribution_connection_limit() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("loopback listener");
        let address = listener.local_addr().expect("listener address");
        let mut client = TcpStream::connect(address).await.expect("loopback client");
        let (server, _) = listener.accept().await.expect("accepted client");
        let admission = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&admission)
            .try_acquire_owned()
            .expect("one admission permit");
        let mut server = tokio::io::BufReader::with_capacity(1, server);
        {
            let verification =
                wait_for_protocol_while_admitted(&mut server, Duration::from_secs(1), &permit);
            tokio::pin!(verification);

            assert!(
                timeout(Duration::from_millis(20), &mut verification)
                    .await
                    .is_err()
            );
            assert_eq!(admission.available_permits(), 0);

            client.write_all(b"G").await.expect("HTTP protocol byte");
            verification.await.expect("protocol verification");
        }
        drop(permit);
        assert_eq!(admission.available_permits(), 1);
        assert_eq!(
            server.read_u8().await.expect("preserved protocol byte"),
            b'G'
        );
    }

    #[tokio::test]
    async fn http_client_disconnect_preserves_next_socks_policy_reply() {
        let policy = NetworkPolicy::enabled()
            .with_domain_mode(cageforge_policy::DomainMode::Restricted)
            .with_domain("allowed.test", cageforge_policy::DomainAccess::Allow)
            .expect("fixture policy");
        let route = route_services(policy);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for index in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let result = super::serve_authenticated_route(socket, Arc::clone(&route)).await;
                if index == 1 {
                    assert!(
                        matches!(
                            result,
                            Err(WindowsNetworkIngressError::Gateway {
                                source: cageforge_network_proxy::GatewayError::PolicyDenied { .. },
                            })
                        ),
                        "{result:?}"
                    );
                }
            }
        });
        timeout(Duration::from_secs(10), async {
            let mut http = TcpStream::connect(address).await.unwrap();
            http.write_all(b"CONNECT denied.test:80 HTTP/1.1\r\nHost: denied.test:80\r\n\r\n")
                .await
                .unwrap();
            let mut status = [0; 12];
            http.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 403");
            drop(http);

            let mut socks = TcpStream::connect(address).await.unwrap();
            socks.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            socks.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            socks
                .write_all(b"\x05\x01\x00\x03\x0bdenied.test\x00\x50")
                .await
                .unwrap();
            let mut reply = [0; 10];
            socks.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
            server.await.unwrap();
        })
        .await
        .expect("HTTP and SOCKS denials must complete");
    }

    fn route_services(policy: NetworkPolicy) -> Arc<RouteServices> {
        let policy = effective_network(policy);
        let gateway =
            NetworkGateway::with_system_resolver(policy, GatewayConfig::new()).expect("gateway");
        Arc::new(RouteServices {
            package: std::sync::OnceLock::new(),
            ingress_key: gateway.ingress_key(),
            gateway,
            handshake_timeout: std::time::Duration::from_secs(1),
        })
    }

    fn effective_network(
        policy: NetworkPolicy,
    ) -> cageforge_policy_compose::EffectiveNetworkPolicy {
        let requested = cageforge_policy::SandboxPolicy::new(
            cageforge_policy::FilesystemPolicy::unrestricted(),
            policy.clone(),
        );
        let environment = EnvironmentSpec::empty();
        let ceiling = PolicyCeiling::new(
            cageforge_policy::SandboxPolicy::new(
                cageforge_policy::FilesystemPolicy::unrestricted(),
                policy,
            ),
            EnvironmentSpec::empty(),
        );
        compose(CompositionRequest::new(&requested, &environment, &ceiling))
            .expect("effective sandbox")
            .network()
            .clone()
    }
}
