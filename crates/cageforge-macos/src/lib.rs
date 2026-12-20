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
    HelperError, HelperFile, HelperManager, HelperSource, HelperStatus, NativeHelpers,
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
