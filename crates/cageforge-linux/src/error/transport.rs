// SPDX-License-Identifier: Apache-2.0

//! Setup, status and local IPC frame failures.

use super::{EnvironmentFrameError, LinuxHelperSetupFailure, NetworkGatewayTransportError};
use std::io;
use thiserror::Error;

/// A failure while completing the authenticated Bubblewrap setup handshake.
#[derive(Debug, Error)]
pub enum SetupHandshakeError {
    /// An authenticated channel operation failed.
    #[error("setup handshake I/O failed: {source}")]
    Io {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// The environment frame could not be sent.
    #[error("setup handshake environment frame failed: {source}")]
    EnvironmentFrame {
        /// Framing failure.
        #[source]
        source: EnvironmentFrameError,
    },
    /// The per-run gateway bridge token could not be sent.
    #[error("setup handshake gateway token failed: {source}")]
    GatewayToken {
        /// Transport failure.
        #[source]
        source: NetworkGatewayTransportError,
    },
    /// The local-IPC policy frame could not be sent to the helper.
    #[error("setup handshake local IPC frame failed: {source}")]
    LocalIpcFrame {
        /// Framing failure.
        #[source]
        source: LocalIpcFrameError,
    },
    /// The helper returned a wrong ready marker.
    #[error("setup handshake ready marker did not match")]
    InvalidReady,
    /// The helper returned an unknown setup-result tag.
    #[error("setup handshake returned unknown result tag {tag}")]
    InvalidResultTag {
        /// Unrecognized one-byte result tag.
        tag: u8,
    },
    /// The helper returned an unknown typed failure category.
    #[error("setup handshake returned unknown helper failure code {code}")]
    InvalidFailureCode {
        /// Unrecognized stable wire code.
        code: u16,
    },
    /// The authenticated helper rejected setup before releasing the command.
    #[error("Linux hardening helper rejected setup: {failure}")]
    HelperRejected {
        /// Typed helper-side failure and retained OS error number.
        failure: LinuxHelperSetupFailure,
    },
}

/// Typed failures in the bounded local-IPC helper frame.
#[derive(Debug, Error)]
pub enum LocalIpcFrameError {
    /// A frame read or write failed.
    #[error("local IPC frame I/O failed while {operation}: {source}")]
    Io {
        /// Frame operation being performed.
        ///
        /// This is an internal diagnostic label and is not parsed by callers.
        #[allow(dead_code)]
        operation: &'static str,
        /// Underlying stream failure.
        #[source]
        source: io::Error,
    },
    /// The frame marker was not recognized.
    #[error("local IPC frame magic did not match")]
    InvalidMagic,
    /// The frame default mode was not recognized.
    #[error("local IPC frame has unknown default mode {mode}")]
    InvalidDefaultMode {
        /// Unknown wire value.
        mode: u8,
    },
    /// The frame contained more rules than the bounded protocol allows.
    #[error("local IPC frame contains {count} rules, exceeding {maximum}")]
    RuleLimitExceeded {
        /// Number of received rules.
        count: usize,
        /// Maximum accepted rules.
        maximum: usize,
    },
    /// A pathname exceeded the native Linux socket-address limit.
    #[error("local IPC path is {length} bytes, exceeding {maximum}")]
    PathLengthExceeded {
        /// Number of bytes in the path.
        length: usize,
        /// Maximum accepted path length.
        maximum: usize,
    },
    /// A pathname contained an embedded NUL byte.
    #[error("local IPC path contains NUL")]
    PathContainsNul,
    /// The same endpoint occurred in both allow and deny sets.
    #[error("local IPC frame contains a duplicate path")]
    DuplicatePath,
    /// A pathname was empty.
    #[error("local IPC frame contains an empty path")]
    EmptyPath,
    /// A pathname was not rooted at `/`.
    #[error("local IPC frame contains a non-absolute path")]
    PathNotAbsolute,
}

/// A framed command-status failure.
#[derive(Debug, Error)]
pub enum StatusFrameError {
    /// Reading a status frame component failed.
    #[error("command status frame {operation} failed: {source}")]
    Io {
        /// Frame component that could not be read.
        operation: &'static str,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The helper closed the authenticated channel without reporting a result.
    #[error("command status frame was not reported")]
    MissingFrame,
    /// The status frame had an invalid magic prefix.
    #[error("command status frame magic did not match")]
    InvalidMagic,
    /// The helper returned an unknown status-result tag.
    #[error("command status frame returned unknown result tag {tag}")]
    InvalidResultTag {
        /// Unrecognized one-byte result tag.
        tag: u8,
    },
    /// The helper returned an unknown runtime-failure category.
    #[error("command status frame returned unknown helper failure code {code}")]
    InvalidFailureCode {
        /// Unrecognized stable wire code.
        code: u16,
    },
    /// The reader returned an invalid prefix length.
    #[error("command status frame returned an invalid prefix length")]
    InvalidPrefixLength,
}

impl From<LocalIpcFrameError> for SetupHandshakeError {
    fn from(source: LocalIpcFrameError) -> Self {
        Self::LocalIpcFrame { source }
    }
}

impl From<io::Error> for SetupHandshakeError {
    fn from(source: io::Error) -> Self {
        Self::Io { source }
    }
}

impl From<EnvironmentFrameError> for SetupHandshakeError {
    fn from(source: EnvironmentFrameError) -> Self {
        Self::EnvironmentFrame { source }
    }
}

impl From<NetworkGatewayTransportError> for SetupHandshakeError {
    fn from(source: NetworkGatewayTransportError) -> Self {
        Self::GatewayToken { source }
    }
}
