// SPDX-License-Identifier: Apache-2.0

//! Failures from launchd supervision, helper transport and process ownership.

use crate::process::{launchd::Operation, protocol::Stage};
use cageforge_command::CommandError;
use std::{collections::TryReserveError, ffi::CStr, io, path::PathBuf, process::ExitStatus};
use thiserror::Error;

/// Failure while registering, authenticating, or supervising a per-launch helper.
#[derive(Debug, Error)]
pub enum LaunchError {
    /// Owned registration files could not be acquired or safely removed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A native operation failed with its original operating-system error.
    #[error("macOS helper {operation:?} failed: {source}")]
    Io {
        /// Operation being performed.
        operation: Operation,
        /// Original operating-system failure.
        source: io::Error,
    },
    /// Command framing or portable validation failed.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// The native XPC message had a missing, mistyped, or oversized field.
    #[error(transparent)]
    Field(#[from] FieldError),
    /// Kernel ownership acquisition, accounting, or termination failed.
    #[error(transparent)]
    Coalition(#[from] CoalitionError),
    /// A per-instance gateway failed; its resources remain owned until cleanup.
    #[error(transparent)]
    Gateway(#[from] crate::error::MacosNetworkError),
    /// The selected helper could not be safely registered with launchd.
    #[error("helper executable path is not a UTF-8 regular absolute file: {path:?}")]
    HelperPath {
        /// Rejected executable path.
        path: PathBuf,
    },
    /// The launchd control program reported failure.
    #[error("launchctl {operation:?} failed: {status}")]
    Launchctl {
        /// Registration or removal operation.
        operation: Operation,
        /// Native control-program exit status.
        status: ExitStatus,
    },
    /// A bounded setup, transport, or cleanup operation did not complete.
    #[error("macOS helper {operation:?} exceeded its deadline")]
    Timeout {
        /// Operation whose deadline expired.
        operation: Operation,
    },
    /// The helper response was incompatible with the current launch phase.
    #[error("macOS helper returned a response incompatible with the current launch phase")]
    UnexpectedResponse,
    /// The authenticated helper reported an operational failure.
    #[error("macOS helper failed at {stage:?} (native code {native_code:?}): {detail}")]
    Remote {
        /// Failed helper lifecycle stage.
        stage: Stage,
        /// Original native errno, when the failure came from an OS call.
        native_code: Option<i32>,
        /// Supplemental diagnostic; it is not interpreted as authorization.
        detail: String,
    },
    /// Ownership has moved to the recovery worker.
    #[error("the macOS helper command is owned by recovery")]
    RecoveryOwned,
}

/// Invalid native field in an authenticated macOS helper message.
#[derive(Debug, Error)]
pub enum FieldError {
    /// A required field was absent.
    #[error("helper message is missing field {key:?}")]
    Missing {
        /// Required protocol field.
        key: &'static CStr,
    },
    /// A field had a different native XPC type.
    #[error("helper message field {key:?} must be {expected:?}")]
    WrongType {
        /// Rejected protocol field.
        key: &'static CStr,
        /// Required native field type.
        expected: FieldKind,
    },
    /// A byte payload exceeded the checked IPC bound.
    #[error("helper message field {key:?} has {actual} bytes, exceeding {maximum}")]
    TooLarge {
        /// Rejected protocol field.
        key: &'static CStr,
        /// Received or attempted payload length.
        actual: usize,
        /// Maximum payload length.
        maximum: usize,
    },
    /// A nonempty native byte object lacked backing storage.
    #[error("helper message field {key:?} has a null data pointer for {length} bytes")]
    InvalidDataPointer {
        /// Rejected protocol field.
        key: &'static CStr,
        /// Reported native payload length.
        length: usize,
    },
}

/// Failure to acquire or remove the exact files belonging to a macOS helper.
#[derive(Debug, Error)]
pub enum StorageError {
    /// A native filesystem operation failed without deleting unknown contents.
    #[error("macOS helper storage operation failed for {path:?}: {source}")]
    Io {
        /// Path associated with the failed operation.
        path: PathBuf,
        /// Original operating-system failure.
        source: io::Error,
    },
    /// The registration directory was not a private directory owned by this user.
    #[error("macOS helper storage is not a private owner directory: {path:?}")]
    NotPrivate {
        /// Rejected registration directory.
        path: PathBuf,
    },
    /// An entry was replaced after its ownership had been acquired.
    #[error("macOS helper storage entry was replaced: {path:?}")]
    Replaced {
        /// Entry left untouched because its identity changed.
        path: PathBuf,
    },
    /// A path could not be represented as a native directory entry.
    #[error("macOS helper storage path is invalid: {path:?}")]
    InvalidPath {
        /// Invalid registration path.
        path: PathBuf,
    },
}

/// Failure to acquire, observe, or terminate a kernel-accounted process family.
#[derive(Debug, Error)]
pub enum CoalitionError {
    /// The host does not expose the required accounting interface.
    #[error("coalition resource accounting is unavailable")]
    AccountingUnavailable,
    /// Reading one process's kernel metadata failed.
    #[error("failed to inspect process {pid}: {source}")]
    Process {
        /// Process being inspected.
        pid: libc::pid_t,
        /// Original native failure.
        source: io::Error,
    },
    /// The kernel returned an incompatible native structure size.
    #[error("process {pid} returned {actual} coalition bytes instead of {expected}")]
    RecordSize {
        /// Process being inspected.
        pid: libc::pid_t,
        /// Required native record length.
        expected: libc::c_int,
        /// Returned native record length.
        actual: libc::c_int,
    },
    /// A process has no usable resource coalition.
    #[error("process {pid} did not have a resource coalition")]
    MissingMembership {
        /// Process with missing membership.
        pid: libc::pid_t,
    },
    /// The authenticated helper no longer has the acquired generation.
    #[error("the helper generation changed while acquiring its coalition")]
    HelperChanged,
    /// The authenticated application no longer has the acquired generation.
    #[error("the authenticated application generation changed while acquiring the coalition")]
    ApplicationChanged,
    /// A caller tried to exclude the helper from cleanup outside that helper.
    #[error("only the executing helper may exclude itself from coalition cleanup")]
    WrongCleanupOwner,
    /// The purported sandbox family is the application's own family.
    #[error("the helper shares the application's coalition")]
    SharedApplicationCoalition,
    /// Reading the kernel's family-wide counters failed.
    #[error("failed to read coalition {id} accounting: {source}")]
    Accounting {
        /// Acquired resource coalition identity.
        id: u64,
        /// Original native failure.
        source: io::Error,
    },
    /// Counter values cannot describe a valid live-task count.
    #[error("coalition {id} has more exited tasks ({exited}) than started tasks ({started})")]
    InconsistentAccounting {
        /// Acquired resource coalition identity.
        id: u64,
        /// Total tasks started.
        started: u64,
        /// Total tasks exited.
        exited: u64,
    },
    /// Enumerating candidate process identifiers failed.
    #[error("failed to enumerate native processes: {source}")]
    Enumeration {
        /// Original native failure.
        source: io::Error,
    },
    /// The required snapshot cannot fit the native API's length representation.
    #[error("the native PID snapshot exceeds the representable buffer size")]
    SnapshotSize,
    /// Allocating a complete candidate snapshot failed.
    #[error("could not allocate the PID snapshot: {source}")]
    SnapshotAllocation {
        /// Original allocation failure.
        source: TryReserveError,
    },
    /// Delivering a generation-bound termination signal failed.
    #[error("failed to signal owned process {pid}: {source}")]
    Signal {
        /// Acquired process identifier.
        pid: libc::pid_t,
        /// Original native failure.
        source: io::Error,
    },
}

/// Invalid or unrepresentable macOS helper command/control frame.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// The encoded payload exceeds the IPC allocation budget.
    #[error("helper command frame exceeds {maximum} bytes")]
    TooLarge {
        /// Maximum encoded payload length in bytes.
        maximum: usize,
    },
    /// Serializing the control frame failed.
    #[error("failed to encode helper frame: {source}")]
    Encode {
        /// Original encoder failure.
        source: serde_json::Error,
    },
    /// The received bytes were not a complete supported control frame.
    #[error("failed to decode helper frame: {source}")]
    Decode {
        /// Original decoder failure.
        source: serde_json::Error,
    },
    /// The helper and application implement incompatible wire versions.
    #[error("helper protocol version {actual} is incompatible with {expected}")]
    Version {
        /// Supported wire version.
        expected: u64,
        /// Received wire version.
        actual: u64,
    },
    /// The shared command model rejected an executable, argument, path, or environment value.
    #[error("helper command failed portable validation: {source}")]
    Command {
        /// Original portable validation failure.
        #[from]
        source: CommandError,
    },
    /// Environment assignments contained more than one declaration for a name.
    #[error("helper command environment contains a duplicate name")]
    DuplicateEnvironment,
    /// The working directory was relative instead of fully resolved.
    #[error("helper command working directory is not absolute")]
    RelativeDirectory,
    /// An environment removal was supplied instead of a complete resolved environment.
    #[error("helper command contains an inherited environment removal")]
    EnvironmentRemoval,
    /// No explicit working directory accompanied the lowered command.
    #[error("helper command has no explicit working directory")]
    MissingDirectory,
}

/// Native XPC type required for a helper control field.
#[derive(Debug)]
pub enum FieldKind {
    /// An explicitly encoded unsigned 64-bit integer.
    UnsignedInteger,
    /// An immutable byte buffer.
    Data,
}
