// SPDX-License-Identifier: Apache-2.0

//! Windows-native Cageforge execution backend.
//!
//! The backend exposes versioned provisioning configuration and strict
//! read-back of dedicated Windows identities together with the native token,
//! process, filesystem, and network enforcement path. It advertises only
//! capabilities that the complete Windows boundary can enforce.

#![cfg(target_os = "windows")]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

mod account_groups;
mod account_identity;
mod acl_contract;
mod backend;
mod capability;
mod config;
mod diagnostic;
mod error;
mod filesystem;
mod firewall_contract;
mod helpers;
mod kernel_file;
mod local_ipc;
mod mxc;
mod named_capability;
mod native_strings;
mod net_api_strings;
mod network;
mod owner_identity;
mod peer_firewall;
mod process;
mod psec;
mod runner;
mod setup;
mod volume_acl;
mod wfp_condition;
mod win;

pub(crate) use setup::pinned::file as setup_pinned_file;

pub use backend::WindowsBackend;
pub use cageforge_backend_api::{
    HelperError, HelperFile, HelperManager, HelperSource, HelperStatus, NativeHelpers,
};
pub use cageforge_policy::WindowsBackendMode;
pub use config::{
    CommandRunnerSource, SetupHelperSource, WindowsBackendConfig, WindowsSetupConfig,
    WindowsStateDirectorySource,
};
pub use error::{
    SetupPinnedFileError, ValidatedPathError, WindowsAccountLookupError,
    WindowsAccountVerificationError, WindowsBackendConfigError, WindowsBackendError,
    WindowsElevationError, WindowsFilesystemShapeError, WindowsNetworkAttributionError,
    WindowsNetworkCombinationError, WindowsNetworkGatewayError, WindowsNetworkRuntimeError,
    WindowsNetworkRuntimeFailure, WindowsRunnerProtocolError, WindowsSetupError,
    WindowsSetupVerificationError, WindowsStandardStreamError,
};
pub use filesystem::path::approval_identity;
pub use filesystem::plan::windows_runtime_roots;
pub use helpers::helpers;

pub use mxc::WindowsMxcSupport;
pub use process::WindowsChild;
pub use runner::protocol::{
    WindowsRunnerFailure, WindowsRunnerFailureCode, WindowsRunnerFailureStage,
};

pub use setup::protocol::{
    SetupFailureCode as WindowsSetupFailureCode, SetupStage as WindowsSetupStage,
};
pub use setup::state::WindowsSetupTarget;
pub use setup::{
    WindowsProject, WindowsPruneReport, WindowsSandboxAccounts, WindowsSetup, WindowsSetupDetails,
    WindowsSetupStaleReason, WindowsSetupStats, WindowsSetupStatus,
};
