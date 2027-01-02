// SPDX-License-Identifier: Apache-2.0

//! Linux-native Cageforge execution backend.
//!
//! [`LinuxBackend`] is the operating-system adapter between the portable
//! Cageforge models and a Bubblewrap process boundary. Construct it only on a
//! Linux target, pass a composed [`EffectiveSandbox`]
//! through [`BackendRequest::prepare_for`], and launch
//! the returned backend-bound request.

#![cfg(target_os = "linux")]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

mod access_transport;
mod backend;
mod bwrap;
mod config;
mod diagnostic;
mod environment_transport;
mod error;
mod filesystem;
mod gui;
mod hardening;
mod helper_protocol;
mod helpers;
mod local_ipc;
mod network;
mod process;
mod setup_transport;
mod status_transport;

pub use backend::LinuxBackend;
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
    FilesystemTarget, LinuxGuiMode, LocalIpcEndpoint, LocalIpcRule, LocalNetworkAccess,
    MissingPathBehavior, NetworkDecision, NetworkMode, NetworkPolicy, PathPattern,
    PathResolutionContext, PathSelector, PolicyDiagnosticMetadata, PolicyError,
    ResolvedNetworkTarget, SandboxPolicy, SystemPaths, Temp, UnixSocketMode, UnixSocketRule,
    WindowsNamedPipeMode,
};
pub use cageforge_policy_compose::{
    CeilingSource, CompositionBoundary, CompositionDiagnosticMetadata, CompositionError,
    CompositionRequest, EffectiveEnvironment, EffectiveEnvironmentRequirements,
    EffectiveFilesystemLayer, EffectiveFilesystemLowering, EffectiveFilesystemPolicy,
    EffectiveFilesystemRequirements, EffectiveNetworkLayer, EffectiveNetworkLowering,
    EffectiveNetworkPolicy, EffectiveNetworkRequirements, EffectivePathContext, EffectiveSandbox,
    ExternalOwner, GlobScan, PolicyCeiling, PolicyCeilingBuilder, compose,
};
pub use config::{
    BubblewrapSource, HardeningHelperSource, LinuxBackendConfig, ProcMountPolicy,
    ResourceDirectorySource, linux_minimal_runtime_aliases,
};
pub use error::{
    BubblewrapFlag, BubblewrapOrigin, EnvironmentFrameError, ExecutableSnapshotOperation,
    FilesystemLoweringError, FilesystemMetadataOperation, GlibcVersion, LinuxBackendConfigError,
    LinuxBackendError, LinuxBridgeError, LinuxBridgeOperation, LinuxExecutable,
    LinuxHardeningError, LinuxHardeningOperation, LinuxHelperRuntimeFailure,
    LinuxHelperRuntimeFailureKind, LinuxHelperSetupFailure, LinuxHelperSetupFailureKind,
    LinuxNamespace, LocalIpcFrameError, NetworkCombinationError, NetworkGatewayIngressError,
    NetworkGatewayRuntimeError, NetworkGatewayRuntimeFailure, NetworkGatewaySetupError,
    NetworkGatewayTransportError, NetworkLoweringError, PolicyLoweringExpectation,
    SeccompBuildError, SetupHandshakeError, StatusFrameError,
};
pub use helpers::helpers;

pub use process::LinuxChild;
use std::ffi::OsString;
use std::process::ExitCode;

/// Entry point used by the standalone Linux helper binary.
#[doc(hidden)]
pub fn run_hardening_helper(args: impl Iterator<Item = OsString>) -> ExitCode {
    hardening::run_helper(args)
}
