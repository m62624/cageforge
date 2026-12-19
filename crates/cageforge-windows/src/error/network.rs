// SPDX-License-Identifier: Apache-2.0

//! Policy combination, connection attribution and proxy runtime failures.

use cageforge_network_proxy::GatewayError;
use std::{io, net::SocketAddrV4};
use thiserror::Error;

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

/// A Windows filesystem/network ownership combination that cannot be enforced.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WindowsNetworkCombinationError {
    /// Another component claimed network ownership.
    #[error("Windows backend does not accept external network ownership")]
    ExternalOwnership,
    /// Windows pathname Unix socket rules are not a Windows sandbox primitive.
    #[error("Windows backend does not support pathname Unix socket policy")]
    UnixSocketPolicy,
    /// Current-identity filesystem access cannot be combined with an offline account.
    #[error("unrestricted filesystem access requires unrestricted direct networking on Windows")]
    UnrestrictedFilesystemWithRestrictedNetwork,
    /// Restricted filesystem enforcement cannot be performed under the current identity.
    #[error("restricted Windows filesystem enforcement requires a provisioned sandbox identity")]
    RestrictedFilesystemWithCurrentIdentity,
}

/// Failure while attributing one accepted Windows loopback TCP connection.
#[derive(Debug, Error)]
pub enum WindowsNetworkAttributionError {
    /// Only IPv4 listener and peer addresses are supported by this boundary.
    #[error("Windows proxy attribution accepts only IPv4 connections")]
    NonIpv4Connection,
    /// The accepted listener address was not IPv4 loopback.
    #[error("Windows proxy attribution received non-loopback listener address {address}")]
    NonLoopbackListener {
        /// Rejected accepted local address.
        address: SocketAddrV4,
    },
    /// The accepted client address was not IPv4 loopback.
    #[error("Windows proxy attribution received non-loopback peer address {address}")]
    NonLoopbackPeer {
        /// Rejected accepted peer address.
        address: SocketAddrV4,
    },
    /// The TCP owner-table size query failed.
    #[error("failed to query the Windows IPv4 TCP owner-table size: error {code}")]
    TcpTableSize {
        /// Native Win32 code.
        code: u32,
    },
    /// Windows requested an unsafe or nonsensical owner-table allocation.
    #[error("Windows IPv4 TCP owner-table size {actual} is outside 1..={maximum}")]
    TcpTableSizeInvalid {
        /// Returned byte count.
        actual: usize,
        /// Accepted allocation ceiling.
        maximum: usize,
    },
    /// Reading the TCP owner table failed.
    #[error("failed to read the Windows IPv4 TCP owner table: error {code}")]
    TcpTableRead {
        /// Native Win32 code.
        code: u32,
    },
    /// The owner table kept changing size and could not be captured within the bound.
    #[error("Windows IPv4 TCP owner table changed size during all {attempts} bounded reads")]
    TcpTableUnstable {
        /// Number of attempted table reads.
        attempts: usize,
    },
    /// The returned owner table was truncated or internally inconsistent.
    #[error("Windows returned a malformed IPv4 TCP owner table")]
    TcpTableMalformed,
    /// The accepted reversed four-tuple had no owner row.
    #[error("accepted Windows proxy connection is absent from the IPv4 TCP owner table")]
    ConnectionOwnerMissing,
    /// The accepted reversed four-tuple had multiple owner rows.
    #[error("accepted Windows proxy connection has multiple IPv4 TCP owner rows")]
    ConnectionOwnerDuplicate,
    /// The exact owner changed during process-handle acquisition.
    #[error("accepted Windows proxy connection owner changed during attribution")]
    ConnectionOwnerChanged,
    /// Reading the attributed process creation time failed.
    #[error("failed to read attributed Windows proxy client process times: error {code}")]
    ProcessTimes {
        /// Native Win32 code.
        code: u32,
    },
    /// The process object was created after the TCP context attributed to its reused PID.
    #[error(
        "attributed Windows proxy client PID {process_id} was reused: process creation time {process_created} is newer than TCP context {connection_created}"
    )]
    ProcessIdentityMismatch {
        /// PID selected from the TCP owner table.
        process_id: u32,
        /// Creation time read from the current process object.
        process_created: u64,
        /// Creation time recorded in the attributed TCP row.
        connection_created: i64,
    },
    /// The attributed client process could not be opened.
    #[error("failed to open attributed Windows proxy client process {process_id}: error {code}")]
    ProcessOpen {
        /// Attributed process identifier.
        process_id: u32,
        /// Native Win32 code.
        code: u32,
    },
    /// The attributed process token could not be opened.
    #[error("failed to open attributed Windows proxy client token: error {code}")]
    TokenOpen {
        /// Native Win32 code.
        code: u32,
    },
    /// The size-only restricted-SID query unexpectedly succeeded.
    #[error(
        "Windows unexpectedly completed a size-only restricted-SID query with {byte_length} bytes"
    )]
    RestrictedSidSizeUnexpectedSuccess {
        /// Byte count returned by Windows.
        byte_length: u32,
    },
    /// Querying the restricted-SID buffer size failed.
    #[error("failed to query attributed client restricted-SID size: error {code}")]
    RestrictedSidSize {
        /// Native Win32 code.
        code: u32,
    },
    /// Windows requested an unsafe or nonsensical token allocation.
    #[error("Windows restricted-SID buffer size {actual} is outside 1..={maximum}")]
    RestrictedSidSizeInvalid {
        /// Returned byte count.
        actual: usize,
        /// Accepted allocation ceiling.
        maximum: usize,
    },
    /// Reading the attributed token restricted SIDs failed.
    #[error("failed to read attributed client restricted SIDs: error {code}")]
    RestrictedSidRead {
        /// Native Win32 code.
        code: u32,
    },
    /// The returned restricted-SID record was truncated or inconsistent.
    #[error("Windows returned a malformed restricted-SID token record")]
    RestrictedSidMalformed,
    /// A returned token SID was invalid.
    #[error("Windows returned an invalid restricted SID")]
    RestrictedSidInvalid,
    /// Formatting a restricted SID failed.
    #[error("failed to format an attributed client restricted SID: error {code}")]
    RestrictedSidFormat {
        /// Native Win32 code.
        code: u32,
    },
}
