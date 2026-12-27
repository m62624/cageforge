// SPDX-License-Identifier: Apache-2.0

//! Unified ergonomic facade for Cageforge sandbox execution.
//!
//! [`Sandbox`] holds a policy. Use [`Session`] for a series of commands on
//! Linux, Windows, and macOS. Use [`OneShot`] for one command.
//! The portable command, policy,
//! composition, path, and backend-contract types are re-exported here so an
//! application can depend on one crate. The native backend is selected
//! automatically from Rust's `target_os`.
//!
//! A backend is reusable, but each [`Command::spawn`] call creates one
//! independent operating-system boundary around one command and its complete
//! descendant process tree. The public facade is synchronous; internal
//! gateways may use asynchronous tasks without imposing an async runtime on
//! the caller.

#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "config")]
#[doc(hidden)]
pub mod binding;
mod diagnostic;
mod error;
mod journal;
mod journal_launch;
mod launch;
mod native;
mod preflight;
#[cfg(feature = "config")]
mod profile;
mod runtime;
mod session;
mod temp;
mod windows_setup;

pub use diagnostic::{
    diagnostic_log_open_report, gateway_config_diagnostic_report,
    owner_directory_diagnostic_report, permission_diagnostic_report, store_diagnostic_report,
};
pub use error::{
    NativeResourceError, NativeSandboxError, PreflightAccessError, PreflightError, RunError,
    RuntimeInputError,
};
/// Request, approval and execution errors shared by the synchronous facade.
pub type ApprovalError = RunError;
pub use journal::TraceJournal;
pub use journal_launch::launch_with_journal;
pub use launch::{
    ApprovalRequest, AuthorizedLaunch, Cageforge, Child, Command, GrantAuthority, LaunchGrant,
    LaunchPlan, LaunchRequest, NetworkRoute, Output, PermissionChange, PermissionStore,
    RequestBuilder, Sandbox, SandboxBuilder, SessionGrant, SessionRequest,
};
pub use native::{
    NativeDiagnosticMetadata, PackagedNativeResource, native_diagnostic_metadata,
    native_diagnostic_report, native_sandbox, packaged_sandbox, packaged_sandbox_with_backend,
};
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
pub use native::{NativeSandboxConfig, native_sandbox_with};
#[cfg(feature = "config")]
pub use native::{config_diagnostic_for_runtime_failure, native_diagnostic_report_with_source};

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
#[cfg(target_os = "linux")]
pub use cageforge_linux::LinuxBackend as NativeBackend;
#[cfg(target_os = "macos")]
pub use cageforge_macos::MacosBackend as NativeBackend;
pub use cageforge_network_proxy::{
    GatewayConfig, GatewayConfigDiagnosticMetadata, GatewayConfigError,
};
#[cfg(feature = "network-runtime")]
pub use cageforge_network_proxy::{
    GatewayError, GatewayIngressKey, NetworkGateway, NetworkResolver, SystemResolver,
    UnsupportedNetworkRequirement,
};
pub use cageforge_path::{
    NativePathKey, NativeRootIndex, PathDialect, PathResolutionError, PlatformPathKey, case_fold,
    components_equal, contains_component_path, contains_parent_traversal,
    contains_parent_traversal_text, is_absolute_text, is_within, normalize_lexical_path,
    paths_equal, resolve_lexical_path, strings_equal,
};
pub use cageforge_permissions::{
    ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, FilesystemCapability,
    FilesystemOperation, GrantId, GrantPage, GrantPageCursor, GrantPageRequest, GrantSummary,
    NetworkCapability, OwnerDirectoryError, OwnerDirectoryPolicy, PermissionDiagnosticCategory,
    PermissionDiagnosticMetadata, PermissionError, PermissionEscalationRequest, PermissionGrant,
    PermissionMode, PermissionRequest, PermissionScope, PermissionSet,
    PermissionStore as HostPermissionStore, PlatformError, PlatformId, ProcessCapability,
    RevokeResult, StoreError, open_owner_directory, verify_owner_directory,
};
#[cfg(windows)]
pub use cageforge_permissions::{create_owner_directory, create_owner_file, verify_owner_file};
pub use cageforge_policy::{
    AbsolutePath, Access, AuthorizedSocketAddr, ConnectionAuthorization, DomainAccess, DomainMode,
    DomainRule, FilesystemDecision, FilesystemMode, FilesystemPolicy, FilesystemRule,
    FilesystemTarget, LocalIpcEndpoint, LocalIpcRule, LocalNetworkAccess, MissingPathBehavior,
    NetworkDecision, NetworkMode, NetworkPolicy, PathPattern, PathResolutionContext, PathSelector,
    PolicyDiagnosticMetadata, PolicyError, ResolvedNetworkTarget, SandboxPolicy, SystemPaths, Temp,
    UnixSocketMode, UnixSocketRule, WindowsBackendMode, WindowsNamedPipeMode,
};
pub use cageforge_policy_compose::{
    CeilingSource, CompositionBoundary, CompositionDiagnosticMetadata, CompositionError,
    CompositionRequest, EffectiveEnvironment, EffectiveEnvironmentRequirements,
    EffectiveFilesystemLayer, EffectiveFilesystemLowering, EffectiveFilesystemPolicy,
    EffectiveFilesystemRequirements, EffectiveNetworkLayer, EffectiveNetworkLowering,
    EffectiveNetworkPolicy, EffectiveNetworkRequirements, EffectivePathContext, EffectiveSandbox,
    ExternalOwner, GlobScan, PolicyCeiling, PolicyCeilingBuilder, compose,
};
#[cfg(target_os = "windows")]
pub use cageforge_windows::WindowsBackend as NativeBackend;
pub use preflight::{
    AuthorizedPlan, PermissionEscalationPlan, PreflightIdentity, PreflightPlan, sha256_digest,
};
#[cfg(feature = "config")]
pub use profile::{BindingProfile, ProfileFile, ProfileInputs};
pub use session::{BackendSession, OneShot, Session};
#[doc(hidden)]
pub use windows_setup::BindingWindowsSetupStatus;

#[cfg(feature = "config")]
pub use cageforge_config::{
    CONFIG_TEMPLATES, Config, ConfigDiagnostic, ConfigError, ConfigErrorContext, ConfigSchemaError,
    DiagnosticSeverity, LoadPolicyCeiling, MAX_DESCRIPTION_CHARS, ProfileSourceContext,
    ReportedConfigError, ResolvedProfile, SourceLocation, config_schema_json,
};

#[cfg(target_os = "linux")]
pub use cageforge_linux::{
    BubblewrapFlag, BubblewrapOrigin, BubblewrapSource, EnvironmentFrameError,
    ExecutableSnapshotOperation, FilesystemLoweringError, FilesystemMetadataOperation,
    GlibcVersion, HardeningHelperSource, LinuxBackend, LinuxBackendConfig, LinuxBackendConfigError,
    LinuxBackendError, LinuxBridgeError, LinuxBridgeOperation, LinuxChild, LinuxExecutable,
    LinuxHardeningError, LinuxHardeningOperation, LinuxHelperRuntimeFailure,
    LinuxHelperRuntimeFailureKind, LinuxHelperSetupFailure, LinuxHelperSetupFailureKind,
    LinuxNamespace, LocalIpcFrameError, NetworkCombinationError, NetworkGatewayIngressError,
    NetworkGatewayRuntimeError, NetworkGatewayRuntimeFailure, NetworkGatewaySetupError,
    NetworkGatewayTransportError, NetworkLoweringError, PolicyLoweringExpectation, ProcMountPolicy,
    ResourceDirectorySource, SeccompBuildError, SetupHandshakeError, StatusFrameError, helpers,
    linux_minimal_runtime_aliases, run_hardening_helper,
};

#[cfg(target_os = "windows")]
pub use cageforge_windows::{
    CommandRunnerSource, SetupHelperSource, SetupPinnedFileError, ValidatedPathError,
    WindowsAccountLookupError, WindowsAccountVerificationError, WindowsBackend,
    WindowsBackendConfig, WindowsBackendConfigError, WindowsBackendError, WindowsChild,
    WindowsElevationError, WindowsFilesystemShapeError, WindowsMxcSupport,
    WindowsNetworkAttributionError, WindowsNetworkCombinationError, WindowsNetworkGatewayError,
    WindowsNetworkRuntimeError, WindowsNetworkRuntimeFailure, WindowsProject, WindowsPruneReport,
    WindowsRunnerFailure, WindowsRunnerFailureCode, WindowsRunnerFailureStage,
    WindowsRunnerProtocolError, WindowsSandboxAccounts, WindowsSetup, WindowsSetupConfig,
    WindowsSetupDetails, WindowsSetupError, WindowsSetupFailureCode, WindowsSetupStage,
    WindowsSetupStaleReason, WindowsSetupStats, WindowsSetupStatus, WindowsSetupTarget,
    WindowsSetupVerificationError, WindowsStandardStreamError, WindowsStateDirectorySource,
    helpers, windows_runtime_roots,
};

#[cfg(target_os = "macos")]
pub use cageforge_macos::{
    MACOS_HELPER_ARGUMENT, MacosBackend, MacosBackendConfig, MacosBackendConfigError,
    MacosBackendError, MacosChild, MacosCoalitionError, MacosFilesystemError, MacosHelperError,
    MacosHelperFieldError, MacosHelperFieldKind, MacosHelperOperation, MacosHelperProtocolError,
    MacosHelperStage, MacosHelperStorageError, MacosNetworkError, SeatbeltProfileError, helpers,
    run_macos_helper,
};
