// SPDX-License-Identifier: Apache-2.0

//! Select the native engine before checking the command.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{WindowsBackend, WindowsBackendMode};

    let mode = WindowsBackend::select_mode(WindowsBackendMode::Auto)?;
    println!("Auto selected {mode:?}");
    if mode == WindowsBackendMode::Acl {
        println!("ACL requires setup for every command.");
    } else {
        println!("MXC requires setup for Proxy.");
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
