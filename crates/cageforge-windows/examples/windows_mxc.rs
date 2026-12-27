// SPDX-License-Identifier: Apache-2.0

//! Require MXC. Inspect the extra component only a proxy needs.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{
        WindowsBackend, WindowsBackendError, WindowsBackendMode, WindowsSetup, WindowsSetupConfig,
        WindowsSetupStatus,
    };

    match WindowsBackend::select_mode(WindowsBackendMode::Mxc) {
        Ok(WindowsBackendMode::Mxc) => println!("MXC available"),
        Ok(_) => return Err("a different engine was selected".into()),
        Err(WindowsBackendError::MxcUnavailable) => {
            println!("MXC unavailable");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }
    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        WindowsSetupStatus::Ready(info) if info.backends().includes_mxc() => {
            println!("Proxy ready")
        }
        WindowsSetupStatus::Stale { reason, .. } => {
            println!("Proxy inspection required {reason:?}")
        }
        WindowsSetupStatus::Missing { .. } | WindowsSetupStatus::Ready(_) => {
            println!("Proxy setup required")
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
