// SPDX-License-Identifier: Apache-2.0

//! Typed Linux backend failures.

mod hardening;
mod lowering;
mod network;
mod transport;

pub use hardening::{
    EnvironmentFrameError, LinuxBridgeError, LinuxBridgeOperation, LinuxHardeningError,
    LinuxHardeningOperation, LinuxHelperRuntimeFailure, LinuxHelperRuntimeFailureKind,
    LinuxHelperSetupFailure, LinuxHelperSetupFailureKind, SeccompBuildError,
};
pub use lowering::{
    BubblewrapFlag, ExecutableSnapshotOperation, FilesystemLoweringError,
    FilesystemMetadataOperation, LinuxExecutable, LinuxNamespace, PolicyLoweringExpectation,
};
pub use network::{
    NetworkCombinationError, NetworkGatewayIngressError, NetworkGatewayRuntimeError,
    NetworkGatewayRuntimeFailure, NetworkGatewaySetupError, NetworkGatewayTransportError,
    NetworkLoweringError,
};
pub use transport::{LocalIpcFrameError, SetupHandshakeError, StatusFrameError};

use std::io;
use std::path::PathBuf;

use cageforge_backend_api::{BackendCapability, BackendContractError};
use cageforge_network_proxy::GatewayError;
use thiserror::Error;

/// Errors raised while constructing, lowering, or launching the Linux
/// backend. Security-relevant failures remain distinguishable from ordinary
/// child-process failures.
#[derive(Debug, Error)]
pub enum LinuxBackendError {
    /// A private display supports only offline or proxied commands without external IPC.
    #[error("private display requires offline or proxied networking without external IPC")]
    DisplayIncompatible,
    /// The requested protocol or local viewer is unavailable.
    #[error("the private display is unavailable")]
    DisplayUnavailable {
        /// The native cause, without display addresses or credentials.
        #[source]
        source: io::Error,
    },
    /// The selected Linux helper lacks the required display protocol.
    #[error("the Linux helper does not support the private display protocol")]
    DisplayHelperIncompatible,
    /// A private display could not be safely prepared.
    #[error("private display isolation could not be established")]
    DisplayIsolation {
        /// The native failure.
        #[source]
        source: io::Error,
    },
    /// An established display service or its viewer stopped unexpectedly.
    #[error("the private display channel was lost")]
    DisplayChannelLost {
        /// The native failure.
        #[source]
        source: io::Error,
    },
    /// A managed helper failed authentication or installation.
    #[error(transparent)]
    NativeHelpers(#[from] crate::HelperError),
    /// The host could not create a ruleset for offline pathname socket connections.
    #[error(
        "offline Unix socket grants require Landlock RESOLVE_UNIX (introduced in ABI 9): {source}"
    )]
    OfflineUnixSocketUnavailable {
        /// Native ruleset creation failure.
        #[source]
        source: std::io::Error,
    },
    /// The common portable backend contract rejected the request.
    #[error("backend preflight failed: {0}")]
    Contract(#[from] BackendContractError),
    /// The configured Bubblewrap executable was not found.
    #[error("Bubblewrap executable was not found")]
    BubblewrapUnavailable,
    /// Opening a selected Bubblewrap executable failed after path selection.
    #[error("failed to open Bubblewrap executable {path:?}: {source}")]
    BubblewrapOpenFailed {
        /// Executable path being opened.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Reading metadata from a selected Bubblewrap executable failed.
    #[error("failed to inspect Bubblewrap executable {path:?}: {source}")]
    BubblewrapMetadataFailed {
        /// Executable path whose metadata was inspected.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Reading the stable identity of a selected Bubblewrap executable failed.
    #[error("failed to read Bubblewrap executable identity {path:?}: {source}")]
    BubblewrapIdentityFailed {
        /// Executable path whose identity was read.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// Canonicalizing a selected Bubblewrap executable failed.
    #[error("failed to canonicalize Bubblewrap executable {path:?}: {source}")]
    BubblewrapCanonicalizeFailed {
        /// Executable path being canonicalized.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A bundled Bubblewrap resource had no trusted digest manifest.
    #[error("bundled Bubblewrap digest manifest was not found: {path:?}")]
    BubblewrapDigestUnavailable {
        /// Bundled executable whose digest manifest is missing.
        path: PathBuf,
    },
    /// Reading the digest manifest failed for a reason other than absence.
    #[error("failed to read the bundled Bubblewrap digest manifest {manifest:?}: {source}")]
    BubblewrapDigestReadFailed {
        /// Bundled executable whose digest manifest was being read.
        path: PathBuf,
        /// Digest manifest path.
        manifest: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A bundled Bubblewrap resource did not match its digest manifest.
    #[error("bundled Bubblewrap digest mismatch for {path:?}: expected {expected}, got {actual}")]
    BubblewrapDigestMismatch {
        /// Bundled executable whose digest was checked.
        path: PathBuf,
        /// Digest declared by the resource manifest.
        expected: String,
        /// Digest calculated from the executable.
        actual: String,
    },
    /// The Bubblewrap path changed after compatibility probing and before the
    /// backend pinned the executable used for launch.
    #[error("Bubblewrap executable changed after validation: {path:?}")]
    BubblewrapChanged {
        /// Path whose file identity no longer matches the probed executable.
        path: PathBuf,
    },
    /// A validated executable could not be captured into an immutable launch
    /// snapshot.
    #[error("cannot capture {executable} during {operation}: {source}")]
    ExecutableSnapshotFailed {
        /// Executable whose bytes were being captured.
        executable: LinuxExecutable,
        /// Snapshot operation that failed.
        operation: ExecutableSnapshotOperation,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// The in-sandbox hardening helper was not found.
    #[error("Cageforge Linux hardening helper was not found")]
    HardeningHelperUnavailable,
    /// The configured packaged-resource directory was not available.
    #[error("Cageforge Linux resource directory was not found")]
    ResourceDirectoryUnavailable,
    /// Canonicalizing the configured packaged-resource directory failed.
    #[error("failed to canonicalize Linux resource directory {path:?}: {source}")]
    ResourceDirectoryCanonicalizeFailed {
        /// Configured resource-directory path.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// The embedded Bubblewrap resource could not be materialized securely.
    #[error("cannot materialize the bundled Bubblewrap resource during {operation}: {source}")]
    BundledBubblewrapMaterialization {
        /// Resource operation that failed.
        operation: &'static str,
        /// Operating-system failure.
        #[source]
        source: std::io::Error,
    },
    /// Hashing a selected Bubblewrap executable failed.
    #[error("failed to hash Bubblewrap executable {path:?}: {source}")]
    BubblewrapHashFailed {
        /// Executable path whose bytes were hashed.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// The command path collides with the reserved in-sandbox helper path.
    #[error("command path is reserved by the Linux backend hardening helper: {path:?}")]
    HardeningHelperPathCollision {
        /// Reserved path requested as the user command.
        path: PathBuf,
    },
    /// The selected executable needs newer glibc symbols than the host provides.
    #[error(
        "{origin} Bubblewrap requires glibc {required} or newer. The host uses glibc {host}. Use a compatible Bubblewrap package from your distribution or rebuild it for this host."
    )]
    BubblewrapGlibcIncompatible {
        /// Selected launcher, without exposing the host's file paths.
        origin: BubblewrapOrigin,
        /// Highest mandatory GLIBC symbol version in the ELF requirements.
        required: GlibcVersion,
        /// Version used by the calling process.
        host: GlibcVersion,
    },
    /// The help probe exited unsuccessfully before flags could be checked.
    #[error(
        "{origin} Bubblewrap failed during the --help check ({status}). Check the executable and its runtime libraries, including glibc and libcap."
    )]
    BubblewrapHelpFailed {
        /// How this executable was selected.
        origin: BubblewrapOrigin,
        /// Observed exit status or signal of the probe.
        status: std::process::ExitStatus,
    },
    /// Bubblewrap did not expose the flags required by this backend.
    #[error(
        "Bubblewrap executable is missing required command-line options: {details}. Install a compatible system Bubblewrap or enable the cageforge-linux bundled-bubblewrap feature",
        details = format_missing_bubblewrap_flags(.missing)
    )]
    BubblewrapIncompatible {
        /// Required Bubblewrap flags absent from its help output.
        missing: Vec<BubblewrapFlag>,
    },
    /// A Bubblewrap compatibility probe could not run or be observed.
    #[error("Bubblewrap {stage} probe failed: {source}")]
    BubblewrapProbeFailed {
        /// Probe operation that failed.
        stage: &'static str,
        /// Operating-system failure.
        #[source]
        source: std::io::Error,
    },
    /// A Bubblewrap compatibility probe did not complete within its deadline.
    #[error("Bubblewrap {stage} probe timed out")]
    BubblewrapProbeTimedOut {
        /// Probe operation that exceeded its deadline.
        stage: &'static str,
    },
    /// A Bubblewrap compatibility probe emitted an unsafe amount of output.
    #[error("Bubblewrap {stage} probe emitted more than {limit} bytes per stream")]
    BubblewrapProbeOutputLimitExceeded {
        /// Probe operation that exceeded its output bound.
        stage: &'static str,
        /// Per-stream byte limit.
        limit: usize,
    },
    /// A required Bubblewrap probe stream was not piped.
    #[error("Bubblewrap {stage} probe did not provide its {stream} pipe")]
    BubblewrapProbePipeMissing {
        /// Probe operation that omitted the pipe.
        stage: &'static str,
        /// Missing stream name.
        stream: &'static str,
    },
    /// Bubblewrap could not create one required Linux namespace.
    #[error(
        "Bubblewrap cannot create the required {namespace} namespace with {flag}: {message}. {guidance}",
        flag = .namespace.bubblewrap_flag(),
        guidance = .namespace.host_guidance()
    )]
    NamespaceUnavailable {
        /// Exact namespace whose isolated probe failed.
        namespace: LinuxNamespace,
        /// Diagnostic emitted by the namespace probe.
        message: String,
    },
    /// Bubblewrap could not remove the command's Linux capabilities.
    #[error(
        "Bubblewrap cannot drop all Linux capabilities with --cap-drop ALL: {message}. Ensure the kernel and any outer container permit capability reduction inside user namespaces"
    )]
    CapabilityDropUnavailable {
        /// Diagnostic emitted by the capability-drop probe.
        message: String,
    },
    /// Bubblewrap could not disable nested user-namespace creation.
    #[error(
        "Bubblewrap cannot disable nested user namespaces with --disable-userns: {message}. Ensure the kernel and any outer container permit the namespaced user.max_user_namespaces lockdown"
    )]
    NestedUserNamespaceIsolationUnavailable {
        /// Diagnostic emitted by the nested-user-namespace probe.
        message: String,
    },
    /// Bubblewrap could not mount procfs for the isolated PID namespace.
    #[error(
        "Bubblewrap cannot mount the sandbox procfs with --proc /proc: {message}. Ensure the kernel and any outer container permit procfs mounts inside user and PID namespaces"
    )]
    ProcMountUnavailable {
        /// Diagnostic emitted by the proc-mount probe.
        message: String,
    },
    /// This build does not contain a seccomp filter lowering for the host CPU.
    #[error("Linux seccomp hardening is unsupported on architecture {architecture}")]
    UnsupportedSeccompArchitecture {
        /// Target architecture reported by Rust.
        architecture: String,
    },
    /// The policy requires a capability this implementation cannot enforce.
    #[error("Linux backend cannot safely enforce {capability}")]
    UnsupportedCapability {
        /// Capability that the Linux implementation cannot enforce.
        capability: BackendCapability,
    },
    /// The runtime path cannot be safely lowered.
    #[error("filesystem lowering failed for {path:?}: {source}")]
    FilesystemLoweringFailed {
        /// Path whose mount or mask could not be constructed.
        path: PathBuf,
        /// Typed native lowering failure.
        #[source]
        source: FilesystemLoweringError,
    },
    /// The network policy cannot be lowered by this backend.
    #[error("network lowering failed: {0}")]
    NetworkLoweringFailed(#[from] NetworkLoweringError),
    /// Two individually valid network settings require an unsupported Linux lowering.
    #[error("Linux backend cannot enforce this network policy combination: {0}")]
    UnsupportedNetworkCombination(#[from] NetworkCombinationError),
    /// The policy-enforcing host gateway could not be constructed.
    #[error("failed to initialize the Linux network gateway: {source}")]
    NetworkGatewayInitialization {
        /// Gateway construction failure.
        #[source]
        source: GatewayError,
    },
    /// The local IPC policy could not be serialized for the helper boundary.
    #[error("local IPC policy transport failed: {0}")]
    /// The local IPC policy could not be serialized for the helper boundary.
    LocalIpcFrame(#[from] LocalIpcFrameError),
    /// A per-run bridge authentication token could not be generated.
    #[error("failed to generate the Linux network bridge token: {source}")]
    NetworkBridgeTokenGeneration {
        /// Operating-system randomness failure.
        #[source]
        source: getrandom::Error,
    },
    /// The private host-to-namespace gateway transport could not be prepared.
    #[error("failed to prepare the Linux network gateway transport: {source}")]
    NetworkGatewaySetup {
        /// Host runtime setup failure.
        #[source]
        source: NetworkGatewaySetupError,
    },
    /// The host gateway stopped while its sandboxed process still depended on it.
    #[error("Linux network gateway runtime failed: {0}")]
    NetworkGatewayRuntimeFailed(#[from] NetworkGatewayRuntimeError),
    /// A deny-glob would require scanning an unsafe or unbounded root.
    #[error("deny-glob {pattern:?} cannot be scanned safely from {search_root:?}")]
    UnsafeGlobScan {
        /// Validated policy pattern that could not be lowered safely.
        pattern: String,
        /// Static scan root derived from the pattern.
        search_root: PathBuf,
    },
    /// Reading a deny-glob scan root failed.
    #[error("failed to expand deny-glob {pattern:?} at {path:?}: {source}")]
    GlobScanFailed {
        /// Validated policy pattern being expanded.
        pattern: String,
        /// Filesystem path that could not be inspected.
        path: PathBuf,
        /// Operating-system error raised during the scan.
        #[source]
        source: std::io::Error,
    },
    /// One deny-glob matched more paths than the safe startup bound.
    #[error("deny-glob {pattern:?} matched more than {limit} paths")]
    GlobMatchLimitExceeded {
        /// Validated policy pattern being expanded.
        pattern: String,
        /// Maximum number of concrete paths accepted by one expansion.
        limit: usize,
    },
    /// A deny-glob filesystem walk exceeded its startup work bound.
    #[error("deny-glob {pattern:?} scanned more than {limit} filesystem entries")]
    GlobScanEntryLimitExceeded {
        /// Validated policy pattern being expanded.
        pattern: String,
        /// Maximum number of directory entries inspected by one expansion.
        limit: usize,
    },
    /// Native lowering disagreed with the effective portable policy.
    #[error("policy lowering mismatch for {path:?}: expected {expected}")]
    PolicyLoweringMismatch {
        /// Path whose portable and native interpretations disagreed.
        path: PathBuf,
        /// Native invariant that was expected.
        expected: PolicyLoweringExpectation,
    },
    /// The per-user setup lock could not be opened or acquired.
    #[error("failed to acquire Linux sandbox setup lock {path:?}: {source}")]
    SetupLockFailed {
        /// Lock file path.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: std::io::Error,
    },
    /// The per-user setup lock remained held beyond the bounded wait.
    #[error("timed out acquiring Linux sandbox setup lock {path:?} after {timeout_ms} ms")]
    SetupLockTimeout {
        /// Lock file path.
        path: PathBuf,
        /// Maximum lock wait in milliseconds.
        timeout_ms: u128,
    },
    /// The setup lock is not a private regular file owned by the current user.
    #[error("Linux sandbox setup lock is unsafe: {path:?}")]
    UnsafeSetupLock {
        /// Rejected lock path.
        path: PathBuf,
    },
    /// A temporary Bubblewrap mount target could not be created or removed.
    #[error("temporary Bubblewrap mount target failed at {path:?}: {source}")]
    SyntheticMountTargetFailed {
        /// Temporary host path.
        path: PathBuf,
        /// Operating-system failure.
        #[source]
        source: std::io::Error,
    },
    /// A temporary Bubblewrap mount target changed identity before cleanup.
    #[error("temporary Bubblewrap mount target changed before cleanup: {path:?}")]
    SyntheticMountTargetChanged {
        /// Temporary host path whose identity changed.
        path: PathBuf,
    },
    /// A protected path became present after lowering but before command release.
    #[error("protected path appeared before Linux sandbox launch: {path:?}")]
    ProtectedPathAppearedBeforeLaunch {
        /// Protected path whose missing-state invariant changed.
        path: PathBuf,
    },
    /// A protected path was created while the sandboxed command was running.
    #[error("sandboxed command created protected path {path:?}")]
    ProtectedPathCreated {
        /// Protected path removed by the backend monitor.
        path: PathBuf,
    },
    /// The protected directory changed identity before the backend could
    /// remove it.
    #[error("protected directory changed before removal: {path:?}")]
    ProtectedPathChanged {
        /// Protected path whose inode no longer matches the observed entry.
        path: PathBuf,
    },
    /// The per-launch protected-path monitor could not be started.
    #[error("failed to start protected-path monitor: {source}")]
    ProtectedPathMonitorSetupFailed {
        /// Thread startup failure.
        #[source]
        source: std::io::Error,
    },
    /// Inspecting or removing a newly created protected path failed.
    #[error("protected-path monitor failed at {path:?}: {source}")]
    ProtectedPathMonitorFailed {
        /// Protected path being monitored.
        path: PathBuf,
        /// Filesystem operation failure.
        #[source]
        source: std::io::Error,
    },
    /// The per-launch protected-path monitor panicked.
    #[error("protected-path monitor thread panicked")]
    ProtectedPathMonitorPanicked,
    /// Bubblewrap failed before its native namespace setup handshake completed.
    #[error("Linux sandbox setup handshake failed: {source}; child diagnostic: {diagnostic}")]
    SetupHandshakeFailed {
        /// Authentication-channel failure.
        #[source]
        source: SetupHandshakeError,
        /// Captured Bubblewrap/helper diagnostic, when stderr was piped.
        diagnostic: String,
    },
    /// The trusted helper returned an invalid native command status frame.
    #[error("failed to receive sandboxed command status: {source}")]
    CommandStatusFailed {
        /// Status-channel failure.
        #[source]
        source: StatusFrameError,
    },
    /// The trusted helper failed after the setup barrier opened.
    #[error("Linux hardening helper failed during execution: {failure}")]
    HardeningHelperRuntimeFailed {
        /// Typed helper-side failure and retained OS error number.
        failure: LinuxHelperRuntimeFailure,
    },
    /// A process failed to spawn.
    #[error("failed to spawn sandboxed process: {source}")]
    ProcessSpawnFailed {
        /// Operating-system error returned by process creation.
        #[source]
        source: std::io::Error,
    },
    /// Controlled descriptors for a sandbox launch could not be assigned distinct targets.
    #[error("controlled Linux sandbox descriptor mappings collided")]
    ProcessDescriptorMappingCollision,
    /// Controlled descriptor assignment exhausted the native descriptor range.
    #[error("controlled Linux sandbox descriptor assignment exhausted the native range")]
    ProcessDescriptorRangeExhausted,
    /// Selecting or validating the platform environment failed.
    #[error("failed to prepare the sandboxed process environment: {source}")]
    EnvironmentPreparationFailed {
        /// Portable environment-model failure.
        #[source]
        source: cageforge_command::CommandError,
    },
    /// The backend could not establish a PID-reuse-safe automatic timeout.
    #[error("failed to start the Linux timeout watchdog: {source}")]
    TimeoutWatchdogSetupFailed {
        /// Linux pidfd or watchdog-thread setup failure.
        #[source]
        source: std::io::Error,
    },
    /// The child PID could not be represented by the Linux pidfd API.
    #[error("child PID {pid} is outside the Linux pidfd range")]
    TimeoutPidOutOfRange {
        /// Rejected child PID.
        pid: u32,
    },
    /// The automatic timeout watchdog could not terminate its exact child.
    #[error("Linux timeout watchdog failed: {source}")]
    TimeoutWatchdogFailed {
        /// Linux pidfd signaling failure.
        #[source]
        source: std::io::Error,
    },
    /// The automatic timeout watchdog thread panicked.
    #[error("Linux timeout watchdog thread panicked")]
    TimeoutWatchdogPanicked,
    /// The child exceeded its effective timeout.
    #[error("sandboxed process exceeded its timeout")]
    ProcessTimedOut,
    /// Waiting for the child failed.
    #[error("failed while waiting for sandboxed process: {source}")]
    ProcessWaitFailed {
        /// Operating-system error returned while waiting or terminating.
        #[source]
        source: std::io::Error,
    },
    /// The complete Bubblewrap process boundary did not exit within the
    /// bounded termination window.
    #[error("Linux sandbox boundary termination was not confirmed")]
    BoundaryTerminationUnconfirmed,
    /// The complete process boundary is owned by the detached recovery owner
    /// and is no longer controllable through this child handle.
    #[error("Linux sandbox boundary is owned by its recovery owner")]
    BoundaryOwnedByRecovery,
}

/// Origin of the actual launcher used in a compatibility check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BubblewrapOrigin {
    /// Selected from the host search path.
    System,
    /// Verified resource from the helper or resource directory.
    Bundled,
    /// Path selected explicitly by the host.
    Explicit,
}

/// Numeric GNU C Library release. A missing patch component is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GlibcVersion {
    /// Major release.
    pub major: u16,
    /// Minor release.
    pub minor: u16,
    /// Patch release.
    pub patch: u16,
}

/// Invalid Linux backend construction settings.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LinuxBackendConfigError {
    /// A zero default timeout would make default-timed commands expire immediately.
    #[error("default command timeout must be greater than zero")]
    ZeroDefaultTimeout,
}

impl std::fmt::Display for BubblewrapOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::System => "System",
            Self::Bundled => "Bundled",
            Self::Explicit => "Explicitly selected",
        })
    }
}

impl std::fmt::Display for GlibcVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)?;
        if self.patch != 0 {
            write!(f, ".{}", self.patch)?;
        }
        Ok(())
    }
}

fn format_missing_bubblewrap_flags(flags: &[BubblewrapFlag]) -> String {
    flags
        .iter()
        .map(|flag| format!("{flag} ({})", flag.purpose()))
        .collect::<Vec<_>>()
        .join("; ")
}
