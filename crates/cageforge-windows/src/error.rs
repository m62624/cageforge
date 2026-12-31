// SPDX-License-Identifier: Apache-2.0

//! Typed Windows backend and provisioning failures.

mod filesystem;
mod network;
mod pinned;
mod protocol;
mod setup;
mod verification;

pub use filesystem::{ValidatedPathError, WindowsFilesystemShapeError};
pub use network::{
    WindowsNetworkAttributionError, WindowsNetworkCombinationError, WindowsNetworkGatewayError,
    WindowsNetworkRuntimeError, WindowsNetworkRuntimeFailure,
};
pub use pinned::SetupPinnedFileError;
pub use protocol::WindowsRunnerProtocolError;
pub use setup::{WindowsElevationError, WindowsSetupError};
pub use verification::{
    WindowsAccountLookupError, WindowsAccountVerificationError, WindowsSetupVerificationError,
};

use std::io;
use std::path::PathBuf;

use cageforge_backend_api::{BackendCapability, BackendContractError};
use cageforge_command::CommandError;
use cageforge_policy::{FilesystemMode, NetworkMode};
use thiserror::Error;

use crate::filesystem::plan::FilesystemPlanError;
use crate::local_ipc::WindowsLocalIpcError;
use crate::runner::launch::RunnerLaunchError;
use crate::runner::protocol::{WindowsRunnerFailureCode, WindowsRunnerFailureStage};
use crate::runner::session::RunnerSessionError;

pub(crate) const MXC_GLOB_HINT: &str = "The faster Windows MXC backend does not support glob patterns. Only the slower ACL backend supports them. Specify an exact file or directory path.";

pub(crate) const PSEC_HINT: &str =
    r#"If the command can run offline, use network.mode = "disabled"."#;

pub(crate) const PIPE_HINT: &str = r#"If owner policy permits, explicitly set windows_named_pipe_mode = "os_policy" in the owner-controlled Windows profile."#;

/// Windows backend preparation, lowering, setup, and process failure.
#[derive(Debug, Error)]
pub enum WindowsBackendError {
    /// This host cannot satisfy an explicit MXC request.
    #[error("The Windows MXC backend is unavailable on this host.")]
    MxcUnavailable,
    /// The SDK could not establish native capabilities.
    #[error("Windows could not verify MXC support.")]
    MxcProbe,
    /// MXC requires explicit path boundaries.
    #[error("{MXC_GLOB_HINT}")]
    MxcGlobUnsupported,
    /// Retained for callers matching errors from earlier MXC implementations.
    /// Current runners support private temporary storage with Proxy.
    #[error("The previous MXC runner does not support private temporary storage with Proxy.")]
    MxcPrivateTempProxy,
    /// Private scratch space adds a writable directory to the policy.
    #[error(
        "MXC needs Windows control of Unix sockets for private temporary storage. Select the slower ACL backend or disable private storage."
    )]
    MxcPrivateTempSockets,
    /// The native container cannot enforce a requested guarantee.
    #[error("The Windows MXC backend cannot enforce this policy. {0}")]
    MxcPolicy(&'static str),
    /// An SDK operation failed after policy selection.
    #[error("The Windows MXC process operation failed.")]
    MxcProcess(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The host cannot supply the native process security environment for this route.
    #[error("This Windows host does not support the requested network mode. {PSEC_HINT}")]
    PsecUnavailable {
        /// Native availability check that failed.
        operation: &'static str,
        /// Windows error returned by the check.
        native_code: u32,
    },
    /// Portable capability or backend-identity validation failed.
    #[error(transparent)]
    BackendContract(#[from] BackendContractError),
    /// Elevated setup is missing, stale, or ineffective.
    #[error(transparent)]
    Setup(#[from] WindowsSetupError),
    /// The filesystem shape cannot be enforced safely.
    #[error(transparent)]
    FilesystemShape(#[from] WindowsFilesystemShapeError),
    /// The network/filesystem combination cannot be enforced safely.
    #[error(transparent)]
    NetworkCombination(#[from] WindowsNetworkCombinationError),
    /// Constructing the shared ingress or one isolated policy route failed.
    #[error(transparent)]
    NetworkGateway(#[from] WindowsNetworkGatewayError),
    /// The process-wide proxy ingress failed while a child still depended on it.
    #[error(transparent)]
    NetworkRuntime(#[from] WindowsNetworkRuntimeError),
    /// Applying or restoring a launch-scoped Windows named-pipe boundary failed.
    #[error("failed to apply Windows local-IPC enforcement: {source}")]
    LocalIpcEnforcement {
        /// Exact named-pipe ACL or coordination failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A native capability was deliberately not advertised.
    #[error("{}", unsupported_capability_message(*.capability))]
    UnsupportedCapability {
        /// Unsupported portable capability.
        capability: BackendCapability,
    },
    /// A mode pair reached lowering after validation unexpectedly.
    #[error(
        "invalid Windows native lowering modes: filesystem={filesystem:?}, network={network:?}"
    )]
    InvalidLoweringModes {
        /// Effective filesystem ownership.
        filesystem: FilesystemMode,
        /// Effective network ownership.
        network: NetworkMode,
    },
    /// Selecting or transforming the requested environment failed.
    #[error("failed to prepare the Windows command environment: {source}")]
    EnvironmentPreparation {
        /// Portable environment validation failure.
        #[source]
        source: CommandError,
    },
    /// A command, path, or environment value could not be encoded safely.
    #[error("Windows runner request field {field} contains an embedded NUL")]
    RequestEncoding {
        /// Rejected runner request field.
        field: &'static str,
    },
    /// Native filesystem planning failed after portable policy preparation.
    #[error("failed to plan Windows filesystem enforcement: {source}")]
    FilesystemPlanning {
        /// Exact native planning failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Applying or reconciling native filesystem enforcement failed.
    #[error("failed to apply Windows filesystem enforcement: {source}")]
    FilesystemEnforcement {
        /// Exact ACL, capability-state, or path-validation failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The authenticated dedicated-account runner could not be launched.
    #[error("failed to launch the authenticated Windows command runner: {source}")]
    RunnerLaunch {
        /// Exact pipe, desktop, token, process, or Job preparation failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The bounded parent-runner protocol failed.
    #[error(transparent)]
    RunnerProtocol(#[from] WindowsRunnerProtocolError),
    /// Preparing or duplicating an explicit standard-stream handle failed.
    #[error(transparent)]
    StandardStream(#[from] WindowsStandardStreamError),
    /// The parent-owned Job or runner process boundary failed.
    #[error("Windows parent process boundary failed: {source}")]
    RunnerBoundary {
        /// Exact Job or process-boundary failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The authenticated runner rejected one native child operation.
    #[error("Windows command runner failed during {stage:?}/{code:?} ({native_code:?}): {detail}")]
    RunnerFailure {
        /// Native runner phase.
        stage: WindowsRunnerFailureStage,
        /// Exact rejected operation.
        code: WindowsRunnerFailureCode,
        /// Native Win32 code, when supplied by the failed API.
        native_code: Option<u32>,
        /// Bounded runner diagnostic.
        detail: String,
    },
    /// The sandboxed command exceeded its prepared timeout.
    #[error("the sandboxed Windows command exceeded its prepared timeout")]
    ProcessTimedOut,
    /// The trusted parent could not create its lifecycle response thread.
    #[error("failed to create the Windows runner lifecycle dispatcher: {source}")]
    RunnerDispatcherStart {
        /// Native thread-creation failure.
        #[source]
        source: io::Error,
    },
    /// The trusted parent could not create its independent command timer.
    #[error("failed to create the Windows command timeout watchdog: {source}")]
    TimeoutWatchdogStart {
        /// Native thread-creation failure.
        #[source]
        source: io::Error,
    },
    /// The authenticated runner lifecycle failed outside a typed child operation.
    #[error("Windows command lifecycle failed: {source}")]
    RunnerLifecycle {
        /// Exact transport, standard-stream, timeout, or reaping failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Failure while preparing one explicit Windows standard-stream handle.
#[derive(Debug, Error)]
pub enum WindowsStandardStreamError {
    /// Windows could not create an anonymous pipe for the requested stream.
    #[error("failed to create the parent-owned {stream} pipe: Windows error {code}")]
    PipeCreate {
        /// Standard-stream name.
        stream: &'static str,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows returned an incomplete anonymous pipe pair.
    #[error("Windows returned an invalid parent-owned {stream} pipe pair")]
    InvalidPipe {
        /// Standard-stream name.
        stream: &'static str,
    },
    /// The current process has no handle associated with an inherited stream.
    #[error("the parent process has no inherited {stream} handle")]
    MissingInheritedHandle {
        /// Standard-stream name.
        stream: &'static str,
    },
    /// Windows rejected the inherited standard-handle query.
    #[error("failed to query the parent process {stream} handle: Windows error {code}")]
    InheritedHandleQuery {
        /// Standard-stream name.
        stream: &'static str,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows could not open `NUL` with the direction required by the stream.
    #[error("failed to open NUL for child {stream}: Windows error {code}")]
    NullOpen {
        /// Standard-stream name.
        stream: &'static str,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows could not duplicate the prepared handle into the pinned runner process.
    #[error(
        "failed to duplicate child {stream} into the authenticated runner: Windows error {code}"
    )]
    HandleDuplicate {
        /// Standard-stream name.
        stream: &'static str,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows reported success without returning a target-process handle value.
    #[error("Windows returned an invalid child {stream} handle in the authenticated runner")]
    InvalidHandleDuplicate {
        /// Standard-stream name.
        stream: &'static str,
    },
}

/// Invalid Windows backend configuration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WindowsBackendConfigError {
    /// A backend-default timeout of zero cannot bound a process.
    #[error("Windows backend default timeout must be greater than zero")]
    ZeroDefaultTimeout,
    /// A state directory must be an absolute Windows path.
    #[error("Windows setup state directory must be absolute: {path:?}")]
    RelativeStateDirectory {
        /// Rejected directory.
        path: PathBuf,
    },
    /// A setup-helper path must be an absolute Windows path.
    #[error("Windows setup helper path must be absolute: {path:?}")]
    RelativeSetupHelper {
        /// Rejected helper path.
        path: PathBuf,
    },
    /// A command-runner path must be an absolute Windows path.
    #[error("Windows command runner path must be absolute: {path:?}")]
    RelativeCommandRunner {
        /// Rejected command-runner path.
        path: PathBuf,
    },
}

impl WindowsBackendError {
    pub(crate) fn environment_preparation(source: CommandError) -> Self {
        Self::EnvironmentPreparation { source }
    }

    pub(crate) fn filesystem_planning(source: FilesystemPlanError) -> Self {
        Self::FilesystemPlanning {
            source: Box::new(source),
        }
    }

    pub(crate) fn filesystem_enforcement<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::FilesystemEnforcement {
            source: Box::new(source),
        }
    }

    pub(crate) fn local_ipc_enforcement(source: WindowsLocalIpcError) -> Self {
        Self::LocalIpcEnforcement {
            source: Box::new(source),
        }
    }

    pub(crate) fn runner_launch(source: RunnerLaunchError) -> Self {
        Self::RunnerLaunch {
            source: Box::new(source),
        }
    }

    pub(crate) fn runner_protocol(source: WindowsRunnerProtocolError) -> Self {
        Self::RunnerProtocol(source)
    }

    pub(crate) fn runner_session(source: RunnerSessionError) -> Self {
        match source {
            RunnerSessionError::Launch(source) => Self::runner_launch(source),
            RunnerSessionError::StandardStream(source) => Self::StandardStream(source),
            RunnerSessionError::Protocol(source) => Self::runner_protocol(source),
            RunnerSessionError::Boundary(source) => Self::RunnerBoundary {
                source: Box::new(source),
            },
            RunnerSessionError::RunnerFailure {
                stage,
                code,
                native_code,
                detail,
            } => Self::RunnerFailure {
                stage,
                code,
                native_code,
                detail,
            },
            RunnerSessionError::TimedOut => Self::ProcessTimedOut,
            RunnerSessionError::DispatcherStart { source } => {
                Self::RunnerDispatcherStart { source }
            }
            RunnerSessionError::WatchdogStart { source } => Self::TimeoutWatchdogStart { source },
            source => Self::RunnerLifecycle {
                source: Box::new(source),
            },
        }
    }
}

fn unsupported_capability_message(capability: BackendCapability) -> String {
    if capability == BackendCapability::NetworkWindowsNamedPipeRules {
        return format!(
            "Strict Windows named-pipe isolation is unavailable for this command. {PIPE_HINT}"
        );
    }
    format!("Windows backend cannot safely enforce required capability: {capability}")
}
