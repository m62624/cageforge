// SPDX-License-Identifier: Apache-2.0

//! Check the ACL component before asking the installer to act.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{WindowsSetup, WindowsSetupConfig, WindowsSetupStatus};

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        WindowsSetupStatus::Ready(info) if info.backends().includes_acl() => println!("ACL ready"),
        WindowsSetupStatus::Stale { reason, .. } => println!("ACL inspection required {reason:?}"),
        WindowsSetupStatus::Missing { .. } | WindowsSetupStatus::Ready(_) => {
            println!("ACL setup required")
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
