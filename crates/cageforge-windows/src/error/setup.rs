// SPDX-License-Identifier: Apache-2.0

//! Provisioning and elevation failures.

use super::{
    SetupPinnedFileError, WindowsAccountLookupError, WindowsAccountVerificationError,
    WindowsSetupVerificationError,
};
use crate::setup::protocol::{SetupFailureCode, SetupStage};
use std::{io, path::PathBuf};
use thiserror::Error;

/// Provisioning, marker, account, firewall, or WFP verification failure.
#[derive(Debug, Error)]
pub enum WindowsSetupError {
    /// The requested MXC installation requires a working ProcessContainer API.
    #[error("Windows cannot confirm MXC support for this installation.")]
    MxcUnavailable,
    /// The installation does not include a required component.
    #[error("Windows setup does not include {backend}.")]
    BackendMissing {
        /// Component required for this operation.
        backend: &'static str,
    },
    /// The ACL maintenance file could not be opened, verified or replaced.
    #[error("cannot access Windows ACL maintenance settings at {path:?}: {source}")]
    MaintenanceFile {
        /// Path to the protected settings file or its lock.
        path: PathBuf,
        /// Native operation or verification failure.
        #[source]
        source: io::Error,
    },
    /// Another update changed the settings after the caller read them.
    #[error("Windows ACL maintenance settings changed. Read the settings and retry your edit.")]
    MaintenanceConflict,
    /// The proposed settings or the on-disk document failed validation.
    #[error("invalid Windows ACL maintenance settings: {detail}")]
    MaintenanceInvalid {
        /// The field or document error and the expected input.
        detail: String,
    },
    /// A managed helper failed authentication or installation.
    #[error(transparent)]
    NativeHelpers(#[from] crate::HelperError),
    /// Windows could not resolve ProgramData.
    #[error("failed to resolve the Windows ProgramData directory (HRESULT {code:#x})")]
    ProgramDataUnavailable {
        /// Native HRESULT.
        code: i32,
    },
    /// The current process identity could not be read.
    #[error("failed to read the current Windows user SID: {source}")]
    CurrentUserSid {
        /// Native I/O failure.
        #[source]
        source: io::Error,
    },
    /// The protected setup marker is absent.
    #[error("Windows elevated setup is missing at {path:?}")]
    Missing {
        /// Expected marker path.
        path: PathBuf,
    },
    /// Setup state could not be read.
    #[error("failed to read Windows setup state {path:?}: {source}")]
    StateRead {
        /// State file path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The setup marker is a reparse point or resolves outside its expected path.
    #[error("Windows setup state path is unsafe at {path:?}: {source}")]
    StatePathUnsafe {
        /// Rejected setup marker path.
        path: PathBuf,
        /// Exact lexical, reparse-point, or final-path failure.
        #[source]
        source: SetupPinnedFileError,
    },
    /// Setup state was not valid JSON.
    #[error("failed to decode Windows setup state {path:?}: {source}")]
    StateDecode {
        /// State file path.
        path: PathBuf,
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// The marker version does not match this crate.
    #[error("Windows setup version mismatch: expected {expected}, found {actual}")]
    VersionMismatch {
        /// Required version.
        expected: u32,
        /// Stored version.
        actual: u32,
    },
    /// Setup belongs to a different signed-in identity.
    #[error("Windows setup owner SID mismatch: expected {expected}, found {actual}")]
    OwnerMismatch {
        /// Current real-user SID.
        expected: String,
        /// Stored owner SID.
        actual: String,
    },
    /// The old ACL installation needs an explicit upgrade.
    #[error("The Windows ACL installation predates backend selection")]
    LegacyAcl,
    /// Deterministic account names do not match the marker.
    #[error("Windows setup account identity does not match its owner SID")]
    AccountIdentityMismatch,
    /// Mandatory native setup read-back failed.
    #[error(transparent)]
    Verification(#[from] WindowsSetupVerificationError),
    /// A setup account or group SID could not be resolved.
    #[error("Windows setup account lookup failed for {component}: {source}")]
    AccountLookup {
        /// Setup component being checked.
        component: &'static str,
        /// Typed lookup failure.
        #[source]
        source: WindowsAccountLookupError,
    },
    /// A setup account failed its unprivileged-membership contract.
    #[error(transparent)]
    AccountVerification(#[from] WindowsAccountVerificationError),
    /// The current executable path could not be resolved while locating a bundled resource.
    #[error(
        "failed to resolve the current executable while locating a Windows setup resource: {source}"
    )]
    CurrentExecutable {
        /// Filesystem failure returned by Windows.
        #[source]
        source: io::Error,
    },
    /// A bundled helper or runner was not present in the supported resource layout.
    #[error(
        "bundled Windows setup resource {resource:?} was not found beside executable {executable:?}"
    )]
    BundledResourceMissing {
        /// Resource filename that was requested.
        resource: &'static str,
        /// Executable whose supported resource layouts were searched.
        executable: PathBuf,
    },
    /// The current executable did not have a parent directory for a sibling resource.
    #[error(
        "current executable {executable:?} has no parent directory for a Windows setup resource"
    )]
    ExecutableDirectoryMissing {
        /// Executable whose sibling resource was requested.
        executable: PathBuf,
    },
    /// A helper resource could not be read for digest pinning.
    #[error("failed to read Windows setup resource {path:?}: {source}")]
    HelperResourceRead {
        /// Setup helper or command-runner path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// A setup executable source was not one stable non-reparse file.
    #[error("Windows setup resource {path:?} is not safe to execute or stage: {source}")]
    HelperResourceUnsafe {
        /// Rejected setup helper or command-runner path.
        path: PathBuf,
        /// Exact lexical, reparse-point, identity, or final-path failure.
        #[source]
        source: super::ValidatedPathError,
    },
    /// The temporary directory for a versioned setup request could not be created.
    #[error(
        "failed to create the temporary directory for Windows setup request under {parent:?}: {source}"
    )]
    RequestTemporaryDirectory {
        /// Parent directory selected for the request transport.
        parent: PathBuf,
        /// Filesystem failure returned by Windows.
        #[source]
        source: io::Error,
    },
    /// The versioned setup request could not be serialized.
    #[error("failed to serialize Windows setup request {path:?}: {source}")]
    RequestSerialize {
        /// Request file path that would have received the serialized message.
        path: PathBuf,
        /// JSON serialization failure.
        #[source]
        source: serde_json::Error,
    },
    /// The serialized setup request exceeded the bounded helper protocol.
    #[error("Windows setup request {path:?} is too large: {actual} bytes exceeds {maximum}")]
    RequestTooLarge {
        /// Request file path.
        path: PathBuf,
        /// Encoded request size.
        actual: usize,
        /// Maximum accepted request size.
        maximum: usize,
    },
    /// The serialized setup request could not be written durably.
    #[error("failed to write Windows setup request {path:?}: {source}")]
    RequestWrite {
        /// Request file path.
        path: PathBuf,
        /// Filesystem failure returned by Windows.
        #[source]
        source: io::Error,
    },
    /// The elevated helper could not be launched or waited for.
    #[error("failed to run elevated Windows setup helper {path:?}: {source}")]
    HelperLaunch {
        /// Selected helper executable.
        path: PathBuf,
        /// Shell elevation or process wait failure.
        #[source]
        source: WindowsElevationError,
    },
    /// The helper exited before creating its mandatory structured response.
    #[error(
        "Windows setup helper exited with code {exit_code:#x} without creating response {path:?} after {last_checkpoint:?}: {source}"
    )]
    HelperResponseMissing {
        /// Expected response file path.
        path: PathBuf,
        /// Native helper process exit code, including NTSTATUS-style crash values.
        exit_code: u32,
        /// Last native setup checkpoint recorded by the helper.
        last_checkpoint: Option<String>,
        /// Filesystem error proving that the response is absent.
        #[source]
        source: io::Error,
    },
    /// The structured setup response could not be read.
    #[error("failed to read Windows setup response {path:?}: {source}")]
    ResponseRead {
        /// Response file path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The structured setup response exceeded the protocol memory bound.
    #[error("Windows setup response {path:?} is too large: {actual} bytes exceeds {maximum}")]
    ResponseTooLarge {
        /// Response file path.
        path: PathBuf,
        /// Number of bytes observed before rejecting the response.
        actual: usize,
        /// Maximum accepted response size.
        maximum: usize,
    },
    /// The structured setup response was malformed.
    #[error("failed to decode Windows setup response {path:?}: {source}")]
    ResponseDecode {
        /// Response file path.
        path: PathBuf,
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// The setup response protocol version does not match the request.
    #[error("Windows setup response version mismatch: expected {expected}, found {actual}")]
    ResponseVersionMismatch {
        /// Required helper protocol version.
        expected: u32,
        /// Returned helper protocol version.
        actual: u32,
    },
    /// The helper returned a failing process status without a typed failure.
    #[error("Windows setup helper exited with code {exit_code} after reporting success")]
    HelperExitMismatch {
        /// Native process exit code.
        exit_code: u32,
    },
    /// UAC elevation was cancelled.
    #[error("Windows elevated setup was cancelled by the user")]
    ElevationCanceled,
    /// A backend, session or child still uses the installed resources.
    #[error("cannot uninstall Windows setup while a backend, session or child is active")]
    ActiveSandboxes,
    /// Another state directory already owns this user's global setup objects.
    #[error("Windows setup for this user is already bound to another state directory: {detail}")]
    OwnerSetupConflict {
        /// Bounded registry diagnostic identifying the existing owner binding.
        detail: String,
    },
    /// Another setup lifecycle is currently reconciling this user's global setup objects.
    #[error("another Windows setup lifecycle is already active")]
    SetupLifecycleActive,
    /// The protected setup lifecycle lock could not be acquired or verified.
    #[error("failed to coordinate Windows setup uninstall: {source}")]
    UninstallCoordination {
        /// Exact protected-lock failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Project metadata or a journaled ACL could not be verified.
    #[error("Windows project cleanup could not be verified: {source}")]
    ProjectCleanup {
        /// Exact identity, ownership or recovery failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Persistent host ACLs or materialized paths could not be restored exactly.
    #[error("failed to restore Windows filesystem state before uninstall: {source}")]
    UninstallFilesystemCleanup {
        /// Exact journal, identity, ACL, or removal failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The setup helper failed.
    #[error("Windows setup helper failed during {stage:?} ({code:?}): {detail}")]
    HelperFailed {
        /// Versioned helper stage.
        stage: SetupStage,
        /// Stable helper failure classification.
        code: SetupFailureCode,
        /// Native Win32, HRESULT, NetAPI, NTSTATUS-mapped, or WFP code.
        native_code: Option<u32>,
        /// Helper diagnostic.
        detail: String,
    },
}

/// Failure while querying elevation or launching the elevated setup helper.
#[derive(Debug, Error)]
pub enum WindowsElevationError {
    /// Windows could not open the current process token.
    #[error("failed to open the current Windows process token: {source}")]
    CurrentProcessToken {
        /// Native Windows failure.
        #[source]
        source: io::Error,
    },
    /// Windows could not read the token elevation record.
    #[error("failed to read the Windows token elevation record: {source}")]
    TokenElevation {
        /// Native Windows failure.
        #[source]
        source: io::Error,
    },
    /// Windows returned a truncated token elevation record.
    #[error(
        "Windows returned a truncated token elevation record: expected {expected} bytes, received {actual}"
    )]
    TokenElevationRecordTruncated {
        /// Minimum record size required by the API contract.
        expected: u32,
        /// Number of bytes reported by Windows.
        actual: u32,
    },
    /// ShellExecuteExW could not start the elevated helper.
    #[error("failed to request Windows elevation for the setup helper: {source}")]
    ShellExecute {
        /// Native Windows failure.
        #[source]
        source: io::Error,
    },
    /// The already-elevated process could not start or wait for the helper.
    #[error("failed to run the Windows setup helper directly: {source}")]
    DirectLaunch {
        /// Native process creation or wait failure.
        #[source]
        source: io::Error,
    },
    /// ShellExecuteExW reported success without returning a process handle.
    #[error("Windows elevation returned no setup-helper process handle")]
    MissingProcessHandle,
    /// Waiting for the elevated helper failed.
    #[error("failed while waiting for the elevated Windows setup helper: {source}")]
    Wait {
        /// Native Windows failure.
        #[source]
        source: io::Error,
    },
    /// Windows returned an unexpected wait result.
    #[error("Windows elevation returned unexpected wait result {result:#x}")]
    UnexpectedWaitResult {
        /// Native wait result.
        result: u32,
    },
    /// Windows could not read the elevated helper's exit code.
    #[error("failed to read the elevated Windows setup helper exit code: {source}")]
    ExitCode {
        /// Native Windows failure.
        #[source]
        source: io::Error,
    },
}
