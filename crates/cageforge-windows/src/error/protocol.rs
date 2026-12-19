// SPDX-License-Identifier: Apache-2.0

//! Frame failures shared by the library and the command runner.

use std::io;
use thiserror::Error;

/// Failure while encoding or decoding the bounded command-runner protocol.
#[derive(Debug, Error)]
pub enum WindowsRunnerProtocolError {
    /// The encoded frame exceeds the protocol memory bound.
    #[error("Windows runner frame is too large: {actual} bytes exceeds {maximum}")]
    FrameTooLarge {
        /// Encoded payload size.
        actual: usize,
        /// Maximum accepted payload size.
        maximum: usize,
    },
    /// A frame could not be serialized.
    #[error("failed to encode Windows runner frame: {source}")]
    Encode {
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// A frame length could not be read completely.
    #[error("failed to read Windows runner frame length: {source}")]
    LengthRead {
        /// Transport failure.
        #[source]
        source: io::Error,
    },
    /// A frame payload could not be read completely.
    #[error("failed to read Windows runner frame payload: {source}")]
    PayloadRead {
        /// Transport failure.
        #[source]
        source: io::Error,
    },
    /// A complete frame payload was not valid JSON.
    #[error("failed to decode Windows runner frame: {source}")]
    Decode {
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// A frame could not be written completely.
    #[error("failed to write Windows runner frame: {source}")]
    Write {
        /// Transport failure.
        #[source]
        source: io::Error,
    },
    /// The peer uses another protocol version.
    #[error("Windows runner protocol version mismatch: expected {expected}, found {actual}")]
    VersionMismatch {
        /// Supported protocol version.
        expected: u32,
        /// Received protocol version.
        actual: u32,
    },
    /// The peer sent a message invalid for the current protocol phase.
    #[error("unexpected Windows runner message during {phase}: {actual}")]
    UnexpectedMessage {
        /// Stable handshake or lifecycle phase.
        phase: &'static str,
        /// Received message kind.
        actual: &'static str,
    },
}
