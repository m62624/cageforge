// SPDX-License-Identifier: Apache-2.0

//! Supply an absolute directory. The status check does not change any files.
//! Prepare missing files and print their checksums. A second run reuses them.

use cageforge::{Cageforge, HelperStatus};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("supply an absolute path outside the workspace")?;
    let manager = Cageforge::helpers().directory(path);
    let files = match manager.status()? {
        HelperStatus::Missing(_) => {
            println!("Extracting the embedded helpers");
            manager.embedded()?
        }
        HelperStatus::Verified(files) => {
            println!("Reusing the verified helpers");
            files
        }
    };

    assert!(matches!(manager.status()?, HelperStatus::Verified(_)));
    println!("{} for {}", files.version(), files.target());
    println!("Directory {}", files.directory().display());
    for file in files.files() {
        println!("{}  {}", file.sha256(), file.name());
    }
    // The host can use the same verified set with a TOML policy.
    #[cfg(feature = "config")]
    {
        let sandbox = Cageforge::from_toml("[profiles.local.network]\nmode = 'disabled'")?
            .with_helpers(&files)
            .profile("local")?;
        assert_eq!(sandbox.network_route(), cageforge::NetworkRoute::Offline);
    }
    Ok(())
}
