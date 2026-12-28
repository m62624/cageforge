// SPDX-License-Identifier: Apache-2.0

//! Typed trace events and their shared JSON and terminal representations.

use serde::{Deserialize, Serialize};

use super::WindowsNetworkDenial;
use crate::{DiagnosticCategory, DiagnosticStage};

/// One lifecycle step or attributed observation from a native collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticTraceEvent {
    /// Sequence within this execution, including dropped observations.
    pub sequence: u64,
    /// Operation and evidence produced by its collector.
    #[serde(flatten, serialize_with = "serialize_operation")]
    pub operation: TraceOperation,
    /// Outcome of that operation.
    pub outcome: TraceOutcome,
    /// Whether the causal relationship has been established.
    pub attribution: TraceAttribution,
}

/// Operations recorded by lifecycle and native collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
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
    LinuxFileOpen {
        /// Pathname and result.
        linux_access: LinuxFileOpen,
    },
    /// Linux connection, addressed send or failed socket creation.
    LinuxNetworkAccess {
        /// Socket operation and result.
        linux_access: LinuxNetworkAccess,
    },
    /// File or network denial reported by Seatbelt for this execution.
    MacosSandboxDenial {
        /// Subject process reported by the kernel.
        pid: u32,
        /// Denied operation from the native message.
        action: MacosSandboxAction,
        /// Target, when disclosed by the operating system.
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// The unprivileged sandbox log stream could not be read.
    MacosSandboxLogUnavailable,
    /// A live Security log subscription could not start or continue.
    WindowsAuditUnavailable {
        /// Security event ID for the affected stream.
        event_id: u16,
        /// Error from opening, reading or resuming the subscription.
        win32_error: u32,
    },
    /// Registration of a suspended workload with the Windows Kernel-File collector.
    WindowsFileTraceAttach {
        /// Verified workload process ID.
        pid: u32,
        /// Last registration step reached by the client.
        step: &'static str,
        /// Registration error when file observation is unavailable.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// File open paired with its completion by the Windows Kernel-File collector.
    WindowsFileOpen {
        /// Native name, issuing process and completion status.
        windows_file_open: WindowsFileOpen,
    },
    /// Windows Security event 4656 with failure auditing for a file object.
    WindowsFileHandleRequest,
    /// Windows Security 4663 use of ReadData or ListDirectory.
    WindowsFileReadAccess,
    /// Windows Filtering Platform blocked an outbound connection.
    WindowsOutboundConnection {
        /// Endpoint and blocking filter reported by Windows.
        windows_security_5157: WindowsNetworkDenial,
    },
    /// Recorded child exit status.
    WorkloadExit(TraceExit),
    /// Confirmed stop without a native command status.
    WorkloadTerminated,
    /// Persistent permission-store operation.
    PermissionStore,
    /// Configuration schema operation.
    Schema,
    /// Explicit backend setup operation.
    Setup,
    /// Failure summarized by a classified diagnostic report.
    ReportFailure {
        /// Classification supplied by the owning report.
        failure: TraceFailure,
    },
}

/// Native Linux observation transferred from the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LinuxAccess {
    /// An observed pathname open.
    File(LinuxFileOpen),
    /// An observed socket operation.
    Network(LinuxNetworkAccess),
}

/// Arguments and result of an observed Linux file open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxFileOpen {
    /// Thread ID in the sandbox PID namespace.
    pub tid: i32,
    /// Pathname open operation.
    pub syscall: LinuxOpenSyscall,
    /// Path as requested, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Directory descriptor supplied by the caller.
    pub dirfd: i32,
    /// Open flags, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
    /// Raw syscall result, including negated errno.
    pub result: i64,
}

/// Arguments and result of an observed Linux socket operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxNetworkAccess {
    /// Thread ID in the sandbox PID namespace.
    pub tid: i32,
    /// Socket operation.
    pub syscall: LinuxNetworkSyscall,
    /// Destination or address family, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Raw syscall result, including negated errno.
    pub result: i64,
}

/// Operation name reported by Seatbelt, grouped by its native prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum MacosSandboxAction {
    /// A file operation, for example file-read-data.
    File(String),
    /// A socket operation, for example network-outbound.
    Network(String),
}

/// One Windows Kernel-File create/open observed through to completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsFileOpen {
    /// Process that issued the open. Completion may run on another thread.
    pub pid: u32,
    /// Observed file path using a drive letter when the system volume mapping is known.
    pub path: String,
    /// Raw 32-bit NTSTATUS returned for this operation.
    pub ntstatus: u32,
}

/// Pathname operations covered by the Linux collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxOpenSyscall {
    /// Open a pathname relative to a directory descriptor.
    Openat,
    /// Open a pathname using an open_how argument.
    Openat2,
}

/// Socket operations covered by the Linux collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxNetworkSyscall {
    /// Connect to a destination.
    Connect,
    /// Send to an explicit destination.
    Sendto,
    /// Failed socket creation.
    Socket,
}

/// Child completion observed by the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TraceExit {
    /// Process returned an exit code.
    Code {
        /// Unsigned Windows status is represented without sign extension.
        exit_code: i64,
    },
    /// Process terminated due to a signal.
    Signal {
        /// Native signal number.
        signal: i32,
    },
    /// Neither an exit code nor a signal was available.
    Unknown {},
}

/// Portable classification recorded for a reported failure event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TraceFailure {
    /// Category established by the owning report.
    pub category: DiagnosticCategory,
    /// Stage established by the owning report.
    pub stage: DiagnosticStage,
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

impl std::fmt::Display for DiagnosticTraceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}. {}: {} ({})",
            self.sequence,
            self.operation.label(),
            self.outcome.label(),
            self.attribution.label()
        )?;
        match &self.operation {
            TraceOperation::LinuxFileOpen { linux_access: file } => {
                write_linux_target(f, file.tid, file.target.as_deref())?;
                if file.target.as_ref().is_some_and(|p| !p.starts_with('/')) {
                    if file.dirfd == -100 {
                        write!(f, " (cwd)")?;
                    } else {
                        write!(f, " (dirfd {})", file.dirfd)?;
                    }
                }
                if let Some(flags) = file.flags {
                    let mode = match flags & 3 {
                        0 => "read",
                        1 => "write",
                        2 => "read/write",
                        _ => "other",
                    };
                    write!(f, " ({mode}, flags {flags:#x})")?;
                }
                write_linux_result(f, file.result)
            }
            TraceOperation::LinuxNetworkAccess {
                linux_access: network,
            } => {
                write_linux_target(f, network.tid, network.target.as_deref())?;
                write_linux_result(f, network.result)
            }
            TraceOperation::MacosSandboxDenial {
                pid,
                action,
                target,
            } => {
                let (MacosSandboxAction::File(name) | MacosSandboxAction::Network(name)) = action;
                write!(f, ", pid {pid}, {name}")?;
                if let Some(target) = target {
                    write!(f, " {target:?}")?;
                }
                Ok(())
            }
            TraceOperation::WindowsAuditUnavailable {
                event_id,
                win32_error,
            } => {
                write!(f, ", event {event_id}, Win32 error {win32_error}")
            }
            TraceOperation::WindowsFileTraceAttach { pid, step, error } => {
                write!(f, ", pid {pid}, {step}")?;
                if let Some(error) = error {
                    write!(f, ": {error}")?;
                }
                Ok(())
            }
            TraceOperation::WindowsFileOpen { windows_file_open } => write!(
                f,
                ", pid {} {:?}, NTSTATUS {:#010x}",
                windows_file_open.pid, windows_file_open.path, windows_file_open.ntstatus
            ),
            TraceOperation::WindowsOutboundConnection {
                windows_security_5157: block,
            } => {
                let protocol = match block.protocol {
                    6 => "TCP".to_owned(),
                    17 => "UDP".to_owned(),
                    number => format!("IP protocol {number}"),
                };
                let endpoint =
                    std::net::SocketAddr::new(block.destination_address, block.destination_port);
                write!(
                    f,
                    ", {protocol} to {endpoint}, blocked by WFP filter {}",
                    block.filter_id
                )
            }
            TraceOperation::ReportFailure { failure } => write!(
                f,
                ", category: {}, stage: {}",
                failure.category.label(),
                failure.stage.label()
            ),
            TraceOperation::WorkloadExit(TraceExit::Code { exit_code }) => {
                write!(f, ", exit code {exit_code}")
            }
            TraceOperation::WorkloadExit(TraceExit::Signal { signal }) => {
                write!(f, ", signal {signal}")
            }
            _ => Ok(()),
        }
    }
}

impl TraceOperation {
    /// Classifies observations consistently across native backends.
    pub const fn kind(&self) -> TraceEventKind {
        match self {
            Self::MacosSandboxDenial {
                action: MacosSandboxAction::File(_),
                ..
            }
            | Self::LinuxFileOpen { .. }
            | Self::WindowsFileOpen { .. }
            | Self::WindowsFileHandleRequest
            | Self::WindowsFileReadAccess => TraceEventKind::Filesystem,
            Self::MacosSandboxDenial {
                action: MacosSandboxAction::Network(_),
                ..
            }
            | Self::LinuxNetworkAccess { .. }
            | Self::WindowsOutboundConnection { .. } => TraceEventKind::Network,
            Self::MacosSandboxLogUnavailable
            | Self::WindowsAuditUnavailable { .. }
            | Self::WindowsFileTraceAttach { .. }
            | Self::ParseArguments
            | Self::RunCommand
            | Self::LoadConfiguration
            | Self::ResolveProfile
            | Self::ComposePolicy
            | Self::InitializeBackend
            | Self::Launch
            | Self::PrepareBackend
            | Self::SpawnWorkload
            | Self::Wait
            | Self::WorkloadExit(_)
            | Self::WorkloadTerminated
            | Self::PermissionStore
            | Self::Schema
            | Self::Setup
            | Self::ReportFailure { .. } => TraceEventKind::Lifecycle,
        }
    }

    /// Human-readable operation name used in diagnostic output.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::LinuxFileOpen { linux_access } => match linux_access.syscall {
                LinuxOpenSyscall::Openat => "filesystem/openat",
                LinuxOpenSyscall::Openat2 => "filesystem/openat2",
            },
            Self::LinuxNetworkAccess { linux_access } => match linux_access.syscall {
                LinuxNetworkSyscall::Connect => "network/connect",
                LinuxNetworkSyscall::Sendto => "network/sendto",
                LinuxNetworkSyscall::Socket => "network/socket",
            },
            Self::WindowsAuditUnavailable { .. } => "Windows Security log stream unavailable",
            Self::WindowsFileTraceAttach { .. } => "attach Windows Kernel-File collector",
            Self::MacosSandboxDenial { .. } => "Seatbelt denial",
            Self::MacosSandboxLogUnavailable => "Seatbelt denial log unavailable",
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
            Self::WindowsFileOpen { .. } => "filesystem/open (Windows Kernel-File)",
            Self::WindowsFileHandleRequest => {
                "request a file or directory handle (Windows Security 4656)"
            }
            Self::WindowsFileReadAccess => {
                "read file data or list directory (Windows Security 4663)"
            }
            Self::WindowsOutboundConnection { .. } => "outbound connection (Windows Security 5157)",
            Self::WorkloadExit(_) => "workload exit",
            Self::WorkloadTerminated => "workload terminated",
            Self::PermissionStore => "permission store",
            Self::Schema => "configuration schema",
            Self::Setup => "backend setup",
            Self::ReportFailure { .. } => "reported failure",
        }
    }
}

impl TraceExit {
    /// Whether the OS reported a nonzero exit code or termination by signal.
    pub const fn is_unsuccessful(self) -> bool {
        match self {
            Self::Code { exit_code } => exit_code != 0,
            Self::Signal { .. } => true,
            Self::Unknown {} => false,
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

/// The event domain is derived from its operation in both summary and live records.
fn serialize_operation<S: serde::Serializer>(
    operation: &TraceOperation,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Classified<'a> {
        kind: TraceEventKind,
        #[serde(flatten)]
        operation: &'a TraceOperation,
    }
    Classified {
        kind: operation.kind(),
        operation,
    }
    .serialize(serializer)
}

fn write_linux_target(
    f: &mut std::fmt::Formatter<'_>,
    tid: i32,
    target: Option<&str>,
) -> std::fmt::Result {
    write!(f, ", tid {tid}")?;
    if let Some(target) = target {
        write!(f, " {target:?}")?;
    }
    Ok(())
}

fn write_linux_result(f: &mut std::fmt::Formatter<'_>, result: i64) -> std::fmt::Result {
    if result < 0 {
        write!(f, ", errno {}", result.unsigned_abs())
    } else {
        write!(f, ", result {result}")
    }
}
