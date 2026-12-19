// SPDX-License-Identifier: Apache-2.0

//! Network lowering and gateway lifecycle failures.

use std::{io, path::PathBuf};
use thiserror::Error;

/// A failure returned by the per-launch gateway thread.
#[derive(Debug, Error)]
pub enum NetworkGatewayRuntimeError {
    /// The runtime reported a concrete typed failure.
    #[error("gateway runtime failed: {source}")]
    Failed {
        /// Runtime failure category and source.
        #[source]
        source: NetworkGatewayRuntimeFailure,
    },
    /// The startup readiness channel closed before reporting a result.
    #[error("gateway startup channel closed")]
    StartupChannelClosed,
    /// The gateway did not report readiness within its startup deadline.
    #[error("gateway did not report readiness within {timeout_ms} ms")]
    StartupTimeout {
        /// Maximum time allowed for gateway runtime startup.
        timeout_ms: u128,
    },
    /// The gateway did not finish shutting down within the bounded cleanup
    /// interval. Its owner must retain the runtime and retry cleanup.
    #[error("gateway did not shut down within {timeout_ms} ms")]
    ShutdownTimeout {
        /// Maximum time allowed for one gateway shutdown attempt.
        timeout_ms: u128,
    },
    /// The gateway thread terminated by panic.
    #[error("gateway runtime thread panicked")]
    Panicked,
}

/// A typed failure produced by the per-launch gateway runtime.
#[derive(Debug, Error)]
pub enum NetworkGatewayRuntimeFailure {
    /// Tokio could not construct the runtime used by the gateway thread.
    #[error("failed to construct the gateway runtime: {source}")]
    RuntimeConstruction {
        /// Runtime construction failure.
        #[source]
        source: io::Error,
    },
    /// The host gateway listener could not be registered with Tokio.
    #[error("failed to register the gateway listener: {source}")]
    ListenerRegistration {
        /// Listener registration failure.
        #[source]
        source: io::Error,
    },
    /// The gateway startup acknowledgement could not reach its owner.
    #[error("gateway startup receiver closed")]
    StartupReceiverClosed,
    /// The gateway listener failed after startup.
    #[error("gateway listener failed: {source}")]
    Listener {
        /// Listener failure.
        #[source]
        source: io::Error,
    },
    /// The runtime stopped normally even though its sandbox still depended on it.
    #[error("gateway stopped before the sandboxed process")]
    StoppedBeforeProcess,
}

/// A network mount relationship that cannot be lowered safely.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum NetworkLoweringError {
    /// A proxy-routed policy did not receive its authenticated gateway mount.
    #[error("proxy-routed policy has no authenticated gateway mount")]
    MissingGatewayMount,
    /// A gateway mount was supplied to a policy that must not use one.
    #[error("gateway mount was supplied for a policy that must not use it")]
    UnexpectedGatewayMount,
}

/// A network policy combination that needs a capability not represented by
/// the Linux backend's native lowering.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum NetworkCombinationError {
    /// Proxy routing must also isolate unrestricted pathname Unix sockets.
    #[error("proxy-routed Linux networking requires pathname Unix socket isolation")]
    ProxyRequiresUnixSocketIsolation,
}

/// A per-run gateway token transport failure.
#[derive(Debug, Error)]
pub enum NetworkGatewayTransportError {
    /// Writing the bridge token to the authenticated helper channel failed.
    #[error("writing the gateway bridge token failed: {source}")]
    BridgeTokenWrite {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
}

/// A host gateway setup failure.
#[derive(Debug, Error)]
pub enum NetworkGatewaySetupError {
    /// Pinning the named socket inode before mounting failed.
    #[error("cannot pin gateway socket {path:?}: {source}")]
    SocketPin {
        /// Socket path being pinned.
        path: PathBuf,
        /// Original operating-system failure.
        source: io::Error,
    },
    /// A socket name no longer denotes the pinned inode.
    #[error("gateway socket changed before detachment: {path:?}")]
    SocketChanged {
        /// Replaced entry left untouched.
        path: PathBuf,
    },
    /// Removing the host name of a privately mounted socket failed.
    #[error("cannot detach gateway socket name {path:?}: {source}")]
    SocketDetach {
        /// Named socket entry.
        path: PathBuf,
        /// Original operating-system failure.
        source: io::Error,
    },
    /// Removing the empty host staging directory failed.
    #[error("cannot detach gateway directory {path:?}: {source}")]
    DirectoryDetach {
        /// Directory left untouched when not empty.
        path: PathBuf,
        /// Original operating-system failure.
        source: io::Error,
    },
    /// Creating a private temporary directory failed.
    #[error("cannot create gateway temporary directory {parent:?}: {source}")]
    TemporaryDirectory {
        /// Parent directory selected for the temporary directory.
        parent: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// No candidate temporary directory was available.
    #[error("no usable temporary directory exists for the gateway")]
    NoTemporaryDirectory,
    /// The candidate Unix socket path exceeded Linux's address limit.
    #[error("gateway Unix socket path is too long: {path:?}")]
    SocketPathTooLong {
        /// Rejected socket path.
        path: PathBuf,
    },
    /// Setting the private directory permissions failed.
    #[error("cannot secure gateway directory {path:?}: {source}")]
    DirectoryPermissions {
        /// Directory whose mode could not be set.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Binding the private gateway socket failed.
    #[error("cannot bind gateway socket {path:?}: {source}")]
    SocketBind {
        /// Socket path.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Switching the gateway socket to nonblocking mode failed.
    #[error("cannot configure gateway socket {path:?}: {source}")]
    SocketNonblocking {
        /// Socket path.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Starting the gateway thread failed.
    #[error("cannot start gateway thread: {source}")]
    ThreadSpawn {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
}

/// A private gateway ingress authentication failure.
#[derive(Debug, Error)]
pub enum NetworkGatewayIngressError {
    /// Reading the per-connection bridge token failed.
    #[error("reading gateway bridge authentication token failed: {source}")]
    TokenRead {
        /// Underlying asynchronous I/O failure.
        #[source]
        source: io::Error,
    },
    /// The bridge token did not match this launch's token.
    #[error("gateway bridge authentication token mismatch")]
    TokenMismatch,
}
