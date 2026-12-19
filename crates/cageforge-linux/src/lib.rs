// SPDX-License-Identifier: Apache-2.0

//! Linux-native Cageforge execution backend.
//!
//! [`LinuxBackend`] is the operating-system adapter between the portable
//! Cageforge models and a Bubblewrap process boundary. Construct it only on a
//! Linux target, pass a composed [`cageforge_policy_compose::EffectiveSandbox`]
//! through [`cageforge_backend_api::BackendRequest::prepare_for`], and launch
//! the returned backend-bound request.

#![cfg(target_os = "linux")]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

use std::ffi::OsString;
use std::process::ExitCode;

mod access_transport;
mod backend;
mod bwrap;
mod config;
mod diagnostic;
mod environment_transport;
mod error;
mod filesystem;
mod hardening;
mod hardening_error;
mod helper_protocol;
mod local_ipc;
mod network;
mod process;
mod resource_names;
mod setup_transport;
mod status_transport;

pub use backend::LinuxBackend;
pub use config::{
    BubblewrapSource, HardeningHelperSource, LinuxBackendConfig, LinuxBackendConfigError,
    ProcMountPolicy, ResourceDirectorySource, linux_minimal_runtime_aliases,
};
pub use error::{
    BubblewrapFlag, EnvironmentFrameError, ExecutableSnapshotOperation, FilesystemLoweringError,
    FilesystemMetadataOperation, LinuxBackendError, LinuxBridgeError, LinuxBridgeOperation,
    LinuxExecutable, LinuxHardeningError, LinuxHardeningOperation, LinuxHelperRuntimeFailure,
    LinuxHelperRuntimeFailureKind, LinuxHelperSetupFailure, LinuxHelperSetupFailureKind,
    LinuxNamespace, NetworkCombinationError, NetworkGatewayIngressError,
    NetworkGatewayRuntimeError, NetworkGatewayRuntimeFailure, NetworkGatewaySetupError,
    NetworkGatewayTransportError, NetworkLoweringError, PolicyLoweringExpectation,
    SeccompBuildError, SetupHandshakeError, StatusFrameError,
};
pub use local_ipc::LocalIpcFrameError;
pub use process::LinuxChild;

/// Entry point used by the packaged CLI helper binary.
#[doc(hidden)]
pub fn run_hardening_helper(args: impl Iterator<Item = OsString>) -> ExitCode {
    hardening::run_helper(args)
}
