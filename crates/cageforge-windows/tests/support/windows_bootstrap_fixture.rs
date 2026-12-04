// SPDX-License-Identifier: Apache-2.0

//! Controlled startup image for the classic two-token experiment.

#[cfg(target_os = "windows")]
mod bootstrap_protocol;
#[cfg(target_os = "windows")]
mod bootstrap_worker;
#[cfg(target_os = "windows")]
mod pipe_client;
#[cfg(target_os = "windows")]
mod pipe_security;

use std::process::ExitCode;

#[cfg(target_os = "windows")]
fn main() -> ExitCode {
    let result = match std::env::var("CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE").as_deref() {
        Ok("trusted-bootstrap") => bootstrap_worker::run(),
        Ok("direct-restricted-worker") => bootstrap_worker::run_direct(),
        Ok("trusted-bootstrap-descendant") => bootstrap_worker::run_with_descendant(),
        Ok("named-pipe-accessible") => pipe_client::named_pipe_access_probe(false),
        other => Err(format!("unsupported bootstrap fixture mode: {other:?}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cageforge-windows-bootstrap-fixture: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn main() -> ExitCode {
    eprintln!("trusted bootstrap requires Windows");
    ExitCode::FAILURE
}
