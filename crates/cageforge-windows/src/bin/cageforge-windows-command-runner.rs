// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

#[cfg(target_os = "windows")]
#[path = "../account_identity.rs"]
mod account_identity;
#[cfg(target_os = "windows")]
#[path = "../acl_contract.rs"]
mod acl_contract;
#[cfg(target_os = "windows")]
#[path = "../cmd.rs"]
mod cmd;
#[cfg(target_os = "windows")]
#[path = "../mxc/launch.rs"]
mod mxc_launch;
#[cfg(target_os = "windows")]
#[path = "../named_capability.rs"]
mod named_capability;
#[cfg(target_os = "windows")]
#[path = "../native_strings.rs"]
mod native_strings;
#[cfg(target_os = "windows")]
#[path = "../owner_identity.rs"]
mod owner_identity;
#[cfg(target_os = "windows")]
#[path = "../error/pinned.rs"]
mod pinned_error;
#[cfg(target_os = "windows")]
#[path = "../error/protocol.rs"]
mod protocol_error;
#[cfg(target_os = "windows")]
#[path = "../psec.rs"]
mod psec;
#[cfg(target_os = "windows")]
#[path = "../runner/installation.rs"]
mod runner_installation;
#[cfg(target_os = "windows")]
#[path = "../runner/protocol.rs"]
mod runner_protocol;
#[cfg(target_os = "windows")]
#[path = "../runner/resource_security.rs"]
mod runner_resource_security;
#[cfg(target_os = "windows")]
#[path = "../setup/pinned/file.rs"]
mod setup_pinned_file;
#[cfg(target_os = "windows")]
mod windows_runner;

#[cfg(target_os = "windows")]
use pinned_error::SetupPinnedFileError;
#[cfg(target_os = "windows")]
use protocol_error::WindowsRunnerProtocolError;
use std::process::ExitCode;

#[cfg(target_os = "windows")]
fn main() -> ExitCode {
    windows_runner::run()
}

#[cfg(not(target_os = "windows"))]
fn main() -> ExitCode {
    eprintln!("{} is only available on Windows", env!("CARGO_BIN_NAME"));
    ExitCode::from(1)
}
