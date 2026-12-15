// SPDX-License-Identifier: Apache-2.0

//! Bounded application-level observations from the existing public execution
//! lifecycle. No native audit policy, sandbox setting or collector is modified.

#[cfg(target_os = "windows")]
mod windows_audit;

use std::io::{self, Write};
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage};

const MAX_EVENTS: usize = 128;
const MAX_EVENT_BYTES: usize = 32 * 1024;
static NEXT_EXECUTION: AtomicU64 = AtomicU64::new(1);

/// A per-run destination for live typed events. Implementations enqueue without
/// waiting for storage. Sequence numbers in a combined stream are assigned by its writer.
pub trait TraceSink: Send + Sync + std::fmt::Debug {
    /// Offers one observation independently of the final report budget.
    fn emit(&self, event: &DiagnosticTraceEvent);
    /// Accounts for observations dropped before reaching this sink.
    fn dropped(&self, count: u64);
}

/// A per-execution recorder. It retains only typed, fixed-size operation
/// labels and outcomes, never arguments, environment values or stream data.
#[derive(Debug)]
pub struct DiagnosticTraceRecorder {
    sink: Option<Arc<dyn TraceSink>>,
    trace: DiagnosticTrace,
    options: DiagnosticTraceOptions,
    event_bytes: usize,
    next_sequence: u64,
}

/// A bounded trace of one execution or CLI command. The execution identifier
/// is local to this process, not derived from a child PID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticTrace {
    schema_version: u32,
    kind: &'static str,
    /// Process-local execution sequence.
    pub execution_id: u64,
    /// Native backend selected for this operation, when established.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<TraceBackend>,
    /// Availability of the observation sources.
    pub collectors: TraceCollectors,
    /// Origin and routing of the workload output when the launcher inherits both streams.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_output: Option<&'static str>,
    /// Source of the exit status delivered by the selected backend, when observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status_source: Option<TraceExitStatusSource>,
    /// Scope of file-open evidence for the selected backend. This describes
    /// the active adapter, independent of host-wide auditing configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_open_limitation: Option<&'static str>,
    /// System File System audit policy read on Windows. Per-user policy and
    /// object audit entries also affect which accesses Windows records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_file_audit_policy: Option<WindowsFileAuditPolicy>,
    /// System Audit Handle Manipulation settings affecting Security 4656 visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_handle_manipulation_audit_policy: Option<WindowsFileAuditPolicy>,
    /// System Filtering Platform Connection policy for Security 5157.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_filtering_platform_connection_audit_policy: Option<WindowsFileAuditPolicy>,
    /// Outcome of looking for existing Windows Security file audit records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_file_audit: Option<WindowsFileAuditResult>,
    /// Delivery status of the outbound connection denial lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_network_audit: Option<WindowsNetworkAuditResult>,
    /// Recorded public operation events, in observation order.
    pub events: Vec<DiagnosticTraceEvent>,
    /// Number of observations not retained because of the configured budget.
    pub dropped_events: u64,
    /// Whether at least one observation was not retained.
    pub truncated: bool,
}

/// Coverage of the built-in collectors for this target, available before launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DiagnosticTraceSupport {
    /// Selected target, when supported.
    pub backend: Option<TraceBackend>,
    /// Collector availability for this build.
    pub collectors: TraceCollectors,
    /// Coverage and limitations of native file-open observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_open_limitation: Option<&'static str>,
    /// System File System audit policy read on Windows. Per-user policy and
    /// object audit entries also affect which accesses Windows records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_file_audit_policy: Option<WindowsFileAuditPolicy>,
    /// System Audit Handle Manipulation settings affecting Security 4656 visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_handle_manipulation_audit_policy: Option<WindowsFileAuditPolicy>,
    /// System Filtering Platform Connection policy for Security 5157.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_filtering_platform_connection_audit_policy: Option<WindowsFileAuditPolicy>,
}

/// Result of reading the system-wide Windows File System audit subcategory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WindowsFileAuditPolicy {
    /// The system policy returned its success and failure flags.
    Known {
        /// The system policy requests success auditing.
        success: bool,
        /// The system policy requests failure auditing.
        failure: bool,
    },
    /// The policy query failed with a Win32 error.
    Unavailable {
        /// Error from the read-only policy query.
        win32_code: u32,
    },
}

/// Evidence from the completed workload's window in the Windows Security log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowsFileAuditResult {
    /// Number of matching denied file-object handle requests examined.
    pub denied_requests: u8,
    /// Recorded uses of ReadData or ListDirectory on a file-system object.
    pub read_accesses: u8,
    /// At least one more record existed beyond the collector's scan limit.
    pub additional_records: bool,
    /// No matching event arrived before the notification wait expired.
    pub delivery_timed_out: bool,
    /// Error querying the process identity, lifetime or log. Earlier observations survive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_error: Option<u32>,
}

/// Coverage of the Security 5157 lookup for one verified process lifetime.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowsNetworkAuditResult {
    /// A further event existed beyond the native scan limit.
    pub additional_records: bool,
    /// No matching denial was delivered within the bounded wait.
    pub delivery_timed_out: bool,
    /// Win32 status if querying or decoding a record failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_error: Option<u32>,
}

/// Outbound destination and blocking WFP filter reported by Security event 5157.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowsNetworkDenial {
    /// Numerical IP address from the OS record.
    pub destination_address: std::net::IpAddr,
    /// Destination port from the OS record.
    pub destination_port: u16,
    /// IP protocol number (6 for TCP, 17 for UDP).
    pub protocol: u8,
    /// Run-time WFP filter identifier. Its owner is unknown.
    pub filter_id: u64,
}

/// Limits for a trace. Event JSON bytes and count are bounded separately
/// from the fixed-size trace envelope. Values above the hard maxima clamp
/// down; zero retains no events and reports the dropped count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticTraceOptions {
    max_events: usize,
    max_event_bytes: usize,
}

/// Explicit observability contract for the selected trace scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TraceCollectors {
    /// Public API lifecycle observations.
    pub lifecycle: TraceCollectorAvailability,
    /// Native operation collector, which may be unavailable.
    pub native_operations: TraceCollectorAvailability,
}

/// Availability of a collector; this is not a failure of the workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceCollectorAvailability {
    /// Available within the current execution.
    Available,
    /// The selected backend can query the source after a verified process completes.
    Conditional,
    /// No such collector is active for this trace.
    Unavailable,
}

/// Selected native backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceBackend {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
}

/// Native component that supplied the completion status for a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceExitStatusSource {
    /// Command wait status delivered through the authenticated Linux helper.
    LinuxHelperCommandStatus,
    /// The process started by the helper as the Seatbelt launcher.
    MacosSeatbeltProcessStatus,
    /// Status returned by the Windows runner session.
    WindowsRunnerStatus,
}

/// One lifecycle step or attributed observation from a native collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticTraceEvent {
    /// Sequence within this execution, including dropped observations.
    pub sequence: u64,
    /// Domain of the observation.
    pub kind: TraceEventKind,
    /// Linux syscall evidence when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_access: Option<LinuxAccess>,
    /// Operation observed by the caller or facade.
    pub operation: TraceOperation,
    /// Outcome of that operation.
    pub outcome: TraceOutcome,
    /// Whether the causal relationship has been established.
    pub attribution: TraceAttribution,
    /// Child exit code, with the unsigned 32-bit Windows status preserved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Child signal, only when the platform reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// Classification of the already-reported failure, without copying
    /// arbitrary report strings or confidential operation inputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<TraceFailure>,
    /// Outbound WFP block, when the OS supplied its endpoint and filter ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_security_5157: Option<WindowsNetworkDenial>,
}

/// Domain of one observation in the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceEventKind {
    /// Command preparation, launch, wait or reporting.
    Lifecycle,
    /// Observed filesystem operation.
    Filesystem,
    /// Observed socket operation.
    Network,
}

/// Linux syscall arguments sampled at entry and result observed at exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxAccess {
    /// Thread ID in the sandbox PID namespace.
    pub tid: i32,
    /// Observed native operation.
    pub syscall: LinuxAccessSyscall,
    /// Requested path or socket destination, if decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Directory descriptor for a relative pathname.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirfd: Option<i32>,
    /// Requested open flags, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
    /// Raw Linux syscall result, including negated errno.
    pub result: i64,
}

/// Operations covered by the Linux native collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxAccessSyscall {
    /// Open a pathname relative to a directory descriptor.
    Openat,
    /// Open a pathname with an open_how argument.
    Openat2,
    /// Connect a socket to a destination.
    Connect,
    /// Send to an explicit socket destination.
    Sendto,
    /// Failed socket creation, which can precede any destination.
    Socket,
}

/// Portable classification recorded for a reported failure event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TraceFailure {
    /// Category established by the owning report.
    pub category: DiagnosticCategory,
    /// Stage established by the owning report.
    pub stage: DiagnosticStage,
}

/// Operations recorded by lifecycle and native collectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceOperation {
    /// CLI argument parsing.
    ParseArguments,
    /// Dispatch the requested run command.
    RunCommand,
    /// Load configuration.
    LoadConfiguration,
    /// Resolve a profile.
    ResolveProfile,
    /// Compose portable effective policy.
    ComposePolicy,
    /// Construct the selected backend.
    InitializeBackend,
    /// Prepare and launch a workload through the public backend API.
    Launch,
    /// Prepare through the public backend API.
    PrepareBackend,
    /// Spawn through the public backend API.
    SpawnWorkload,
    /// Wait for the workload outcome.
    Wait,
    /// Linux pathname open.
    LinuxFileOpen,
    /// Linux connection, addressed send or failed socket creation.
    LinuxNetworkAccess,
    /// Windows Security event 4656 with failure auditing for a file object.
    WindowsFileHandleRequest,
    /// Windows Security 4663 use of ReadData or ListDirectory.
    WindowsFileReadAccess,
    /// Windows Filtering Platform blocked an outbound connection.
    WindowsOutboundConnection,
    /// Recorded child exit status.
    WorkloadExit,
    /// Persistent permission-store operation.
    PermissionStore,
    /// Configuration schema operation.
    Schema,
    /// Explicit backend setup operation.
    Setup,
    /// Failure summarized by a classified diagnostic report.
    ReportFailure,
}

/// Public operation outcome, independent of child exit-code semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOutcome {
    /// Operation began.
    Started,
    /// Operation returned normally, including a nonzero child exit.
    Completed,
    /// Operation returned a Cageforge error.
    Failed,
}

/// Evidence attribution. Observation order alone establishes no causal link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceAttribution {
    /// An event was observed without assigning causation.
    Observation,
    /// The causal relationship was established by the owning typed result.
    ConfirmedCause,
    /// The causal relationship is unknown.
    Unknown,
}

impl DiagnosticTraceSupport {
    /// Queries the built-in trace coverage without starting a workload.
    pub fn current() -> Self {
        Self::for_backend(TraceBackend::current())
    }

    fn for_backend(backend: Option<TraceBackend>) -> Self {
        #[cfg(target_os = "windows")]
        let (file_policy, handle_policy, network_policy) = backend
            .filter(|b| *b == TraceBackend::Windows)
            .map(|_| windows_audit::policies())
            .unwrap_or_default();
        #[cfg(not(target_os = "windows"))]
        let (file_policy, handle_policy, network_policy) = (None, None, None);
        let file_open_limitation = backend.map(|backend| match backend {
            TraceBackend::Linux => {
                "On supported native GNU/Linux workloads the helper samples openat, openat2, connect, addressed sendto and failed socket calls. Paths are as requested and ENOENT can also mean a hidden path."
            }
            TraceBackend::Macos => {
                "The macOS launcher receives process status. Endpoint Security file events require an entitled client."
            }
            TraceBackend::Windows => {
                "Windows Security 4656 covers denied file handle requests. Security 4663 can record file reads or directory listings. With system Audit Handle Manipulation failure auditing disabled, Security 4656 denials may be absent. Per-user policy, object audit entries and log access also affect visibility. The trace omits object names."
            }
        });
        Self {
            backend,
            collectors: TraceCollectors {
                lifecycle: TraceCollectorAvailability::Available,
                native_operations: if backend == Some(TraceBackend::Windows)
                    || (backend == Some(TraceBackend::Linux)
                        && cfg!(all(
                            target_os = "linux",
                            target_env = "gnu",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))) {
                    TraceCollectorAvailability::Conditional
                } else {
                    TraceCollectorAvailability::Unavailable
                },
            },
            file_open_limitation,
            windows_file_audit_policy: file_policy,
            windows_handle_manipulation_audit_policy: handle_policy,
            windows_filtering_platform_connection_audit_policy: network_policy,
        }
    }

    /// Serializes the same coverage for foreign-language callers.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

impl DiagnosticTraceRecorder {
    /// Delivers events to this destination as well as retaining the bounded report.
    pub fn with_sink(mut self, sink: Arc<dyn TraceSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Clones the live destination for this execution's native collector.
    pub fn sink(&self) -> Option<Arc<dyn TraceSink>> {
        self.sink.clone()
    }

    /// Imports final native evidence that has already been delivered live.
    pub fn summary_only(&mut self, collect: impl FnOnce(&mut Self)) {
        let sink = self.sink.take();
        collect(self);
        self.sink = sink;
    }

    /// Creates an independent recorder. No native audit collection is started.
    pub fn new(options: DiagnosticTraceOptions) -> Self {
        Self {
            sink: None,
            trace: DiagnosticTrace {
                schema_version: 1,
                kind: "diagnostic_trace",
                execution_id: NEXT_EXECUTION.fetch_add(1, Ordering::Relaxed),
                backend: None,
                collectors: DiagnosticTraceSupport::for_backend(None).collectors,
                workload_output: None,
                exit_status_source: None,
                file_open_limitation: None,
                windows_file_audit_policy: None,
                windows_handle_manipulation_audit_policy: None,
                windows_file_audit: None,
                windows_network_audit: None,
                windows_filtering_platform_connection_audit_policy: None,
                events: Vec::new(),
                dropped_events: 0,
                truncated: false,
            },
            options,
            event_bytes: 0,
            next_sequence: 1,
        }
    }

    /// Records a backend selection, not a claim that a process was created.
    pub fn set_backend(&mut self, backend: TraceBackend) {
        self.trace.backend = Some(backend);
        let support = DiagnosticTraceSupport::for_backend(Some(backend));
        self.trace.collectors = support.collectors;
        self.trace.file_open_limitation = support.file_open_limitation;
        self.trace.windows_file_audit_policy = support.windows_file_audit_policy;
        self.trace.windows_handle_manipulation_audit_policy =
            support.windows_handle_manipulation_audit_policy;
        self.trace
            .windows_filtering_platform_connection_audit_policy =
            support.windows_filtering_platform_connection_audit_policy;
    }

    /// Marks a successfully launched workload whose output goes directly to
    /// inherited stdout and stderr. Stream contents stay outside the trace.
    pub fn record_inherited_workload_output(&mut self) {
        self.trace.workload_output = Some("child_on_inherited_streams");
    }

    /// Collects bounded evidence from the trusted Linux helper after wait.
    pub fn record_linux_accesses(
        &mut self,
        accesses: &[LinuxAccess],
        dropped: u64,
        available: bool,
    ) {
        self.trace.collectors.native_operations = if available {
            TraceCollectorAvailability::Available
        } else {
            TraceCollectorAvailability::Unavailable
        };
        for access in accesses {
            let operation = match access.syscall {
                LinuxAccessSyscall::Openat | LinuxAccessSyscall::Openat2 => {
                    TraceOperation::LinuxFileOpen
                }
                LinuxAccessSyscall::Connect
                | LinuxAccessSyscall::Sendto
                | LinuxAccessSyscall::Socket => TraceOperation::LinuxNetworkAccess,
            };
            let outcome = if access.syscall == LinuxAccessSyscall::Connect && access.result == -115
            {
                // EINPROGRESS for the supported Linux ABIs.
                TraceOutcome::Started
            } else if access.result < 0 {
                TraceOutcome::Failed
            } else {
                TraceOutcome::Completed
            };
            self.push_event(DiagnosticTraceEvent {
                sequence: self.next_sequence,
                kind: operation.kind(),
                operation,
                outcome,
                attribution: TraceAttribution::Observation,
                exit_code: None,
                signal: None,
                failure: None,
                windows_security_5157: None,
                linux_access: Some(access.clone()),
            });
        }
        self.next_sequence = self.next_sequence.saturating_add(dropped);
        self.trace.dropped_events = self.trace.dropped_events.saturating_add(dropped);
        self.trace.truncated |= dropped != 0;
    }

    /// Adds only classified Windows Security records from the trusted backend.
    pub fn record_windows_file_audit(&mut self, result: WindowsFileAuditResult) {
        if self.trace.windows_file_audit.is_some() {
            return;
        }
        self.trace.windows_file_audit = Some(result);
        self.trace.collectors.native_operations = if result.win32_error.is_none()
            || result.denied_requests > 0
            || result.read_accesses > 0
        {
            TraceCollectorAvailability::Available
        } else {
            TraceCollectorAvailability::Unavailable
        };
        for _ in 0..result.denied_requests {
            self.record(
                TraceOperation::WindowsFileHandleRequest,
                TraceOutcome::Failed,
            );
        }
        for _ in 0..result.read_accesses {
            self.record(
                TraceOperation::WindowsFileReadAccess,
                TraceOutcome::Completed,
            );
        }
    }

    /// Records an OS-observed block within the ordinary event and byte budgets.
    pub fn record_windows_network_denial(&mut self, denial: WindowsNetworkDenial) {
        self.push_event(DiagnosticTraceEvent {
            sequence: self.next_sequence,
            kind: TraceEventKind::Network,
            linux_access: None,
            operation: TraceOperation::WindowsOutboundConnection,
            outcome: TraceOutcome::Failed,
            attribution: TraceAttribution::Observation,
            exit_code: None,
            signal: None,
            failure: None,
            windows_security_5157: Some(denial),
        });
        self.trace.collectors.native_operations = TraceCollectorAvailability::Available;
    }

    /// Records the independent delivery status for the connection lookup.
    pub fn record_windows_network_audit(&mut self, result: WindowsNetworkAuditResult) {
        if result.win32_error.is_none() {
            self.trace.collectors.native_operations = TraceCollectorAvailability::Available;
        }
        self.trace.windows_network_audit = Some(result);
    }

    /// Records a fixed-label observation.
    pub fn record(&mut self, operation: TraceOperation, outcome: TraceOutcome) {
        self.record_event(
            operation,
            outcome,
            TraceAttribution::Observation,
            None,
            None,
            None,
        );
    }

    /// Invokes the operation exactly once and returns its unchanged result.
    /// Collection never becomes part of that operation's error type.
    pub fn observe<T, E>(
        &mut self,
        operation: TraceOperation,
        action: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        self.record(operation, TraceOutcome::Started);
        let result = action();
        self.record(
            operation,
            if result.is_ok() {
                TraceOutcome::Completed
            } else {
                TraceOutcome::Failed
            },
        );
        result
    }

    /// Records a reported child outcome without classifying nonzero exits
    /// as policy failures.
    pub fn record_workload_exit(&mut self, status: ExitStatus) {
        self.trace.exit_status_source = self.trace.backend.map(|backend| match backend {
            TraceBackend::Linux => TraceExitStatusSource::LinuxHelperCommandStatus,
            TraceBackend::Macos => TraceExitStatusSource::MacosSeatbeltProcessStatus,
            TraceBackend::Windows => TraceExitStatusSource::WindowsRunnerStatus,
        });
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let signal = None;
        #[cfg(windows)]
        let exit_code = status.code().map(|code| i64::from(code as u32));
        #[cfg(not(windows))]
        let exit_code = status.code().map(i64::from);
        self.record_event(
            TraceOperation::WorkloadExit,
            TraceOutcome::Completed,
            TraceAttribution::Observation,
            exit_code,
            signal,
            None,
        );
    }

    /// Records evidence from the already-classified failure. An OS status
    /// alone cannot establish the authorization cause.
    pub fn record_failure(&mut self, report: &DiagnosticReport) {
        let attribution = if report.category == DiagnosticCategory::PolicyDenied
            && matches!(
                report.decision_source,
                Some(DiagnosticDecisionSource::CageforgePolicy | DiagnosticDecisionSource::Owner)
            ) {
            TraceAttribution::ConfirmedCause
        } else if matches!(
            report.decision_source,
            Some(DiagnosticDecisionSource::Os | DiagnosticDecisionSource::Unknown)
        ) || !report.native.is_empty()
        {
            TraceAttribution::Unknown
        } else {
            TraceAttribution::Observation
        };
        self.record_event(
            TraceOperation::ReportFailure,
            TraceOutcome::Failed,
            attribution,
            None,
            None,
            Some(TraceFailure {
                category: report.category,
                stage: report.stage,
            }),
        );
    }

    /// Consumes the recorder and returns its bounded observations.
    pub fn finish(self) -> DiagnosticTrace {
        self.trace
    }

    fn record_event(
        &mut self,
        operation: TraceOperation,
        outcome: TraceOutcome,
        attribution: TraceAttribution,
        exit_code: Option<i64>,
        signal: Option<i32>,
        failure: Option<TraceFailure>,
    ) {
        let event = DiagnosticTraceEvent {
            sequence: self.next_sequence,
            kind: operation.kind(),
            linux_access: None,
            operation,
            outcome,
            attribution,
            exit_code,
            signal,
            failure,
            windows_security_5157: None,
        };
        self.push_event(event);
    }

    fn push_event(&mut self, event: DiagnosticTraceEvent) {
        if let Some(sink) = &self.sink {
            sink.emit(&event);
        }
        self.next_sequence = self.next_sequence.saturating_add(1);
        // Include native target text and JSON escaping in the serialized byte budget.
        let serialized_size = serde_json::to_vec(&event)
            .map(|bytes| bytes.len().saturating_add(1))
            .unwrap_or(usize::MAX);
        if self.trace.events.len() >= self.options.max_events
            || self.event_bytes.saturating_add(serialized_size) > self.options.max_event_bytes
        {
            self.trace.dropped_events = self.trace.dropped_events.saturating_add(1);
            self.trace.truncated = true;
        } else {
            self.event_bytes += serialized_size;
            self.trace.events.push(event);
        }
    }
}

impl DiagnosticTrace {
    /// Serializes one trace independently of an operation's result.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Writes a trace to a caller-selected sink. A delivery error is separate
    /// from the original operation outcome; it must not become a workload or
    /// authorization failure.
    pub fn write_json_line(&self, sink: &mut impl Write) -> io::Result<()> {
        serde_json::to_writer(&mut *sink, self).map_err(io::Error::from)?;
        sink.write_all(b"\n")
    }

    /// Renders the trace without exposing untrusted operation inputs.
    pub fn render_human(&self) -> String {
        let mut output = format!(
            "Trace (execution {}, {} events, {} dropped):\n  lifecycle collector: {}\n  native operation collector: {}",
            self.execution_id,
            self.events.len(),
            self.dropped_events,
            self.collectors.lifecycle.label(),
            self.collectors.native_operations.label()
        );
        if let Some(backend) = self.backend {
            output.push_str(&format!("\n  backend: {}", backend.label()));
        }
        if self.workload_output.is_some() {
            output.push_str(
                "\n  workload messages: emitted by the child on inherited stdout and stderr",
            );
        }
        if let Some(source) = self.exit_status_source {
            let label = match source {
                TraceExitStatusSource::LinuxHelperCommandStatus => {
                    "command status reported by the Linux helper"
                }
                TraceExitStatusSource::MacosSeatbeltProcessStatus => {
                    "Seatbelt process (the launcher can exit before the service starts)"
                }
                TraceExitStatusSource::WindowsRunnerStatus => {
                    "status reported by the Windows command runner"
                }
            };
            output.push_str(&format!("\n  exit status source: {label}"));
        }
        if let Some(scope) = self.file_open_limitation {
            output.push_str(&format!("\n  file-open evidence: {scope}"));
        }
        for (label, policy) in [
            (
                "Windows system file audit policy",
                self.windows_file_audit_policy,
            ),
            (
                "Windows system Audit Handle Manipulation",
                self.windows_handle_manipulation_audit_policy,
            ),
            (
                "Windows system Audit Filtering Platform Connection",
                self.windows_filtering_platform_connection_audit_policy,
            ),
        ] {
            let Some(policy) = policy else { continue };
            use std::fmt::Write as _;
            let _ = write!(output, "\n  {label}: ");
            match policy {
                WindowsFileAuditPolicy::Known { success, failure } => {
                    let state = |enabled| if enabled { "enabled" } else { "disabled" };
                    let _ = write!(
                        output,
                        "success {}, failure {}",
                        state(success),
                        state(failure)
                    );
                }
                WindowsFileAuditPolicy::Unavailable { win32_code } => {
                    let _ = write!(output, "unavailable (Win32 error {win32_code})");
                }
            }
        }
        if let Some(audit) = self.windows_file_audit {
            use std::fmt::Write as _;
            let _ = write!(
                output,
                "\n  Windows Security 4656: {} denied file handle requests observed",
                audit.denied_requests
            );
            let _ = write!(
                output,
                "\n  Windows Security 4663: {} file reads or directory listings observed",
                audit.read_accesses
            );
            if audit.additional_records {
                output.push_str(" (additional records omitted; exact count unknown)");
            }
            if audit.delivery_timed_out {
                output.push_str("\n  No matching audit event arrived within the delivery window.");
            }
            if let Some(code) = audit.win32_error {
                let _ = write!(output, ", lookup incomplete (Win32 error {code})");
            }
        }
        if let Some(audit) = self.windows_network_audit {
            if audit.delivery_timed_out {
                output.push_str(
                    "\n  No outbound Security 5157 denial arrived within the delivery window.",
                );
            }
            if audit.additional_records {
                output.push_str(
                    "\n  Additional outbound Security 5157 records omitted (exact count unknown).",
                );
            }
            if let Some(code) = audit.win32_error {
                output.push_str(&format!(
                    "\n  Security 5157 lookup incomplete (Win32 error {code})."
                ));
            }
        }
        for event in &self.events {
            let label = if let Some(access) = &event.linux_access {
                let kind = match event.kind {
                    TraceEventKind::Filesystem => "filesystem",
                    TraceEventKind::Network => "network",
                    TraceEventKind::Lifecycle => "lifecycle",
                };
                format!("{kind}/{}", access.syscall.label())
            } else {
                event.operation.label().to_owned()
            };
            output.push_str(&format!(
                "\n  {}. {label}: {} ({})",
                event.sequence,
                event.outcome.label(),
                event.attribution.label(),
            ));
            if let Some(access) = &event.linux_access {
                use std::fmt::Write as _;
                let _ = write!(output, ", tid {}", access.tid);
                if let Some(target) = &access.target {
                    let _ = write!(output, " {target:?}");
                }
                if let Some(fd) = access.dirfd
                    && access.target.as_ref().is_some_and(|p| !p.starts_with('/'))
                {
                    if fd == -100 {
                        output.push_str(" (cwd)");
                    } else {
                        let _ = write!(output, " (dirfd {fd})");
                    }
                }
                if let Some(flags) = access.flags {
                    let mode = match flags & 3 {
                        0 => "read",
                        1 => "write",
                        2 => "read/write",
                        _ => "other",
                    };
                    let _ = write!(output, " ({mode}, flags {flags:#x})");
                }
                if access.result < 0 {
                    let _ = write!(output, ", errno {}", access.result.unsigned_abs());
                } else {
                    let _ = write!(output, ", result {}", access.result);
                }
            }
            if let Some(code) = event.exit_code {
                output.push_str(&format!(", exit code {code}"));
            }
            if let Some(block) = event.windows_security_5157 {
                let protocol = match block.protocol {
                    6 => "TCP".to_owned(),
                    17 => "UDP".to_owned(),
                    number => format!("IP protocol {number}"),
                };
                let endpoint =
                    std::net::SocketAddr::new(block.destination_address, block.destination_port);
                output.push_str(&format!(
                    ", {protocol} to {endpoint}, blocked by WFP filter {}",
                    block.filter_id
                ));
            }
            if let Some(signal) = event.signal {
                output.push_str(&format!(", signal {signal}"));
            }
            if let Some(failure) = event.failure {
                output.push_str(&format!(
                    ", category: {}, stage: {}",
                    failure.category.label(),
                    failure.stage.label()
                ));
            }
        }
        if self.truncated {
            output.push_str("\n  Trace truncated by the configured event budget.");
        }
        output
    }
}

impl DiagnosticTraceOptions {
    /// Creates options with explicit event-count and serialized-event budgets.
    pub const fn new(max_events: usize, max_event_bytes: usize) -> Self {
        Self {
            max_events: if max_events > MAX_EVENTS {
                MAX_EVENTS
            } else {
                max_events
            },
            max_event_bytes: if max_event_bytes > MAX_EVENT_BYTES {
                MAX_EVENT_BYTES
            } else {
                max_event_bytes
            },
        }
    }
}

impl Default for DiagnosticTraceOptions {
    fn default() -> Self {
        Self::new(MAX_EVENTS, MAX_EVENT_BYTES)
    }
}

impl TraceCollectorAvailability {
    const fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Conditional => "conditional",
            Self::Unavailable => "unavailable",
        }
    }
}

impl TraceBackend {
    /// Returns the backend selected by this build, if one is available.
    pub const fn current() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            Some(Self::Linux)
        }
        #[cfg(target_os = "macos")]
        {
            Some(Self::Macos)
        }
        #[cfg(target_os = "windows")]
        {
            Some(Self::Windows)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Macos => "macOS",
            Self::Windows => "Windows",
        }
    }
}

impl LinuxAccessSyscall {
    /// Linux syscall spelling used by the human-readable trace.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Openat => "openat",
            Self::Openat2 => "openat2",
            Self::Connect => "connect",
            Self::Sendto => "sendto",
            Self::Socket => "socket",
        }
    }
}

impl TraceOperation {
    /// Classifies observations consistently across native backends.
    pub const fn kind(self) -> TraceEventKind {
        match self {
            Self::LinuxFileOpen | Self::WindowsFileHandleRequest | Self::WindowsFileReadAccess => {
                TraceEventKind::Filesystem
            }
            Self::LinuxNetworkAccess | Self::WindowsOutboundConnection => TraceEventKind::Network,
            Self::ParseArguments
            | Self::RunCommand
            | Self::LoadConfiguration
            | Self::ResolveProfile
            | Self::ComposePolicy
            | Self::InitializeBackend
            | Self::Launch
            | Self::PrepareBackend
            | Self::SpawnWorkload
            | Self::Wait
            | Self::WorkloadExit
            | Self::PermissionStore
            | Self::Schema
            | Self::Setup
            | Self::ReportFailure => TraceEventKind::Lifecycle,
        }
    }

    /// Human-readable operation name used in diagnostic output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::LinuxFileOpen => "open file",
            Self::LinuxNetworkAccess => "socket operation",
            Self::ParseArguments => "parse arguments",
            Self::RunCommand => "run command",
            Self::LoadConfiguration => "load configuration",
            Self::ResolveProfile => "resolve profile",
            Self::ComposePolicy => "compose policy",
            Self::InitializeBackend => "initialize backend",
            Self::Launch => "launch",
            Self::PrepareBackend => "prepare backend",
            Self::SpawnWorkload => "spawn workload",
            Self::Wait => "wait",
            Self::WindowsFileHandleRequest => {
                "request a file or directory handle (Windows Security 4656)"
            }
            Self::WindowsFileReadAccess => {
                "read file data or list directory (Windows Security 4663)"
            }
            Self::WindowsOutboundConnection => "outbound connection (Windows Security 5157)",
            Self::WorkloadExit => "workload exit",
            Self::PermissionStore => "permission store",
            Self::Schema => "configuration schema",
            Self::Setup => "backend setup",
            Self::ReportFailure => "reported failure",
        }
    }
}

impl TraceOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

impl TraceAttribution {
    const fn label(self) -> &'static str {
        match self {
            Self::Observation => "observation",
            Self::ConfirmedCause => "confirmed cause",
            Self::Unknown => "unknown cause",
        }
    }
}
