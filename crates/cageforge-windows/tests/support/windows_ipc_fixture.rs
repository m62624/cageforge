// SPDX-License-Identifier: Apache-2.0

//! IPC-only image for LPAC primitive qualification. The general fixture remains
//! a separate compatibility case under the same launch and endpoint boundary.

#[cfg(target_os = "windows")]
mod pipe_client;
#[cfg(target_os = "windows")]
mod pipe_security;

use std::process::ExitCode;

#[cfg(target_os = "windows")]
fn main() -> ExitCode {
    let result = match std::env::var("CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE").as_deref() {
        Ok("named-pipe-accessible") => pipe_client::named_pipe_access_probe(false),
        Ok("app-container-ipc") => pipe_client::app_container_ipc_probe(),
        other => Err(format!("unsupported IPC fixture mode: {other:?}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cageforge-windows-ipc-fixture: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn main() -> ExitCode {
    eprintln!("IPC qualification requires Windows");
    ExitCode::FAILURE
}
