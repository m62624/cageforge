// SPDX-License-Identifier: Apache-2.0

//! Read the installation state without changing it.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{WindowsSetup, WindowsSetupConfig, WindowsSetupStatus};

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        WindowsSetupStatus::Ready(info) => println!("Ready {:?}", info.backends()),
        WindowsSetupStatus::Missing { .. } => println!("Missing"),
        WindowsSetupStatus::Stale { reason, .. } => println!("Stale {reason:?}"),
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
