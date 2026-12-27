// SPDX-License-Identifier: Apache-2.0

//! macOS-native Cageforge execution backend.
//!
//! The backend lowers Cageforge's portable command and effective-policy
//! models into an OS-enforced Seatbelt process boundary. Each spawn is an
//! independent boundary for one command tree; the backend object can be
//! reused by concurrent callers.

#![cfg(target_os = "macos")]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

mod backend;
mod config;
mod denial_log;
mod diagnostic;
mod error;
mod filesystem;
mod helpers;
mod network;
mod process;
mod runtime;
mod seatbelt;

pub use backend::MacosBackend;
pub use cageforge_backend_api::{
    Backend, BackendCapabilities, BackendCapability, BackendContractError, BackendDiagnostic,
    BackendDiagnosticMetadata, BackendIdentity, BackendRequest, ChildCompletion, ChildStreams,
    DiagnosticAuthority, DiagnosticCategory, DiagnosticCause, DiagnosticDecisionSource,
    DiagnosticLocation, DiagnosticReport, DiagnosticResource, DiagnosticResourceKind,
    DiagnosticSourceExcerpt, DiagnosticStage, DiagnosticTrace, DiagnosticTraceEvent,
    DiagnosticTraceOptions, DiagnosticTraceRecorder, DiagnosticTraceSupport,
    DiagnosticWorkloadState, HelperError, HelperFile, HelperManager, HelperSource, HelperStatus,
    LaunchWarning, LinuxAccess, LinuxFileOpen, LinuxNetworkAccess, LinuxNetworkSyscall,
    LinuxOpenSyscall, MacosSandboxAction, NativeDiagnosticFact, NativeHelpers,
    PreparedBackendRequest, PreparedExecution, ProcessAccessError, SandboxBackend, SandboxChild,
    SandboxExecutionError, SharedChild, TraceAttribution, TraceBackend, TraceCollectorAvailability,
    TraceCollectors, TraceEventKind, TraceExit, TraceExitStatusSource, TraceFailure,
    TraceOperation, TraceOutcome, TraceSink, WindowsFileAuditPolicy, WindowsFileAuditResult,
    WindowsFileOpen, WindowsNetworkAuditResult, WindowsNetworkDenial,
};
pub use cageforge_command::{
    CommandDiagnosticMetadata, CommandError, CommandRequest, CommandSpec, CoreEnvironment,
    EnvironmentBase, EnvironmentFilterAction, EnvironmentInput, EnvironmentNameKey,
    EnvironmentOverride, EnvironmentPattern, EnvironmentSpec, StdioMode, StdioSpec, TimeoutPolicy,
};
pub use cageforge_network_proxy::{
    GatewayConfig, GatewayConfigDiagnosticMetadata, GatewayConfigError, GatewayError,
    UnsupportedNetworkRequirement,
};
pub use cageforge_policy::{
    AbsolutePath, Access, AuthorizedSocketAddr, ConnectionAuthorization, DomainAccess, DomainMode,
    DomainRule, FilesystemDecision, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LocalIpcEndpoint, LocalIpcRule, LocalNetworkAccess, MissingPathBehavior,
    NetworkDecision, NetworkMode, NetworkPolicy, PathPattern, PathResolutionContext, PathSelector,
    PolicyDiagnosticMetadata, PolicyError, ResolvedNetworkTarget, SandboxPolicy, SystemPaths, Temp,
    UnixSocketMode, UnixSocketRule, WindowsNamedPipeMode,
};
pub use cageforge_policy_compose::{
    CeilingSource, CompositionBoundary, CompositionDiagnosticMetadata, CompositionError,
    CompositionRequest, EffectiveEnvironment, EffectiveEnvironmentRequirements,
    EffectiveFilesystemLayer, EffectiveFilesystemLowering, EffectiveFilesystemPolicy,
    EffectiveFilesystemRequirements, EffectiveNetworkLayer, EffectiveNetworkLowering,
    EffectiveNetworkPolicy, EffectiveNetworkRequirements, EffectivePathContext, EffectiveSandbox,
    ExternalOwner, GlobScan, PolicyCeiling, PolicyCeilingBuilder, compose,
};
pub use config::MacosBackendConfig;
pub use error::{
    CoalitionError as MacosCoalitionError, FieldError as MacosHelperFieldError,
    FieldKind as MacosHelperFieldKind, LaunchError as MacosHelperError, MacosBackendConfigError,
    MacosBackendError, MacosFilesystemError, MacosNetworkError,
    ProtocolError as MacosHelperProtocolError, SeatbeltProfileError,
    StorageError as MacosHelperStorageError,
};
pub use helpers::helpers;
pub use process::MacosChild;

pub use process::launchd::{
    MACOS_HELPER_ARGUMENT, Operation as MacosHelperOperation, helper_entry as run_macos_helper,
};
pub use process::protocol::Stage as MacosHelperStage;
