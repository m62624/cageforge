// SPDX-License-Identifier: Apache-2.0

//! Prepare an application directory once and verify it on later runs.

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

    println!("{} for {}", files.version(), files.target());
    println!("Directory {}", files.directory().display());
    for file in files.files() {
        println!("{}  {}", file.sha256(), file.name());
    }
    Ok(())
}
