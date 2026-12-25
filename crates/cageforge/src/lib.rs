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
#[cfg(target_os = "windows")]
mod windows_setup;

pub use diagnostic::{
    diagnostic_log_open_report, gateway_config_diagnostic_report,
    owner_directory_diagnostic_report, permission_diagnostic_report, store_diagnostic_report,
};
pub use error::{
    NativeResourceError, NativeSandboxError, PreflightAccessError, PreflightError, RunError,
    RuntimeInputError,
};
pub use journal::TraceJournal;
pub use journal_launch::launch_with_journal;
pub use launch::{
    AuthorizedLaunch, Cageforge, Child, Command, LaunchPlan, Output, Sandbox, SandboxBuilder,
};
pub use native::{
    NativeDiagnosticMetadata, PackagedNativeResource, native_diagnostic_metadata,
    native_diagnostic_report, native_sandbox, packaged_sandbox, packaged_sandbox_with_backend,
};
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
pub use native::{NativeSandboxConfig, native_sandbox_with};
#[cfg(feature = "config")]
pub use native::{config_diagnostic_for_runtime_failure, native_diagnostic_report_with_source};

pub use cageforge_backend_api::*;
pub use cageforge_command::*;
#[cfg(target_os = "linux")]
pub use cageforge_linux::LinuxBackend as NativeBackend;
#[cfg(target_os = "macos")]
pub use cageforge_macos::MacosBackend as NativeBackend;
pub use cageforge_network_proxy::{GatewayConfig, GatewayConfigError};
#[cfg(feature = "network-runtime")]
pub use cageforge_network_proxy::{
    GatewayError, GatewayIngressKey, NetworkGateway, NetworkResolver, SystemResolver,
    UnsupportedNetworkRequirement,
};
pub use cageforge_path::*;
pub use cageforge_permissions::*;
pub use cageforge_policy::*;
pub use cageforge_policy_compose::*;
#[cfg(target_os = "windows")]
pub use cageforge_windows::WindowsBackend as NativeBackend;
pub use preflight::{
    AuthorizedPlan, PermissionEscalationPlan, PreflightIdentity, PreflightPlan, sha256_digest,
};
#[cfg(feature = "config")]
pub use profile::{BindingProfile, ProfileFile, ProfileInputs};
pub use session::{BackendSession, OneShot, Session};
#[cfg(target_os = "windows")]
#[doc(hidden)]
pub use windows_setup::BindingWindowsSetupStatus;

#[cfg(feature = "config")]
pub use cageforge_config::*;

#[cfg(target_os = "linux")]
pub use cageforge_linux::*;

#[cfg(target_os = "windows")]
pub use cageforge_windows::*;

#[cfg(target_os = "macos")]
pub use cageforge_macos::*;
