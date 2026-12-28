// SPDX-License-Identifier: Apache-2.0

//! Find out which commands need setup without installing anything.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{
        WindowsBackend, WindowsBackendMode, WindowsSetup, WindowsSetupConfig, WindowsSetupStatus,
    };

    let selected = WindowsBackend::select_mode(WindowsBackendMode::Auto)?;
    println!("Auto selected {selected:?}");
    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    let installed = match setup.status()? {
        WindowsSetupStatus::Ready(info) => Some(info.backends()),
        WindowsSetupStatus::Missing { .. } => None,
        WindowsSetupStatus::Stale { reason, .. } => {
            println!("Check Windows setup ({reason:?})");
            return Ok(());
        }
    };
    if installed.is_some_and(|components| components.includes_acl()) {
        println!("ACL ready");
    } else {
        println!("ACL setup required");
    }
    if selected == WindowsBackendMode::Mxc {
        println!("MXC Offline and Direct need no setup");
        if installed.is_some_and(|components| components.includes_mxc()) {
            println!("MXC Proxy ready");
        } else {
            println!("MXC Proxy setup required");
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
