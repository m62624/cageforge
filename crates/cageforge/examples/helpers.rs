// SPDX-License-Identifier: Apache-2.0

//! Prepare an application-owned directory without launching a sandbox.

use cageforge::Cageforge;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let directory = std::env::args_os()
        .nth(1)
        .ok_or("pass an absolute helper directory")?;
    let manager = Cageforge::helpers().directory(directory);
    let installed = manager.embedded()?;
    let resolved = manager.resolve()?;
    assert_eq!(installed, resolved);
    println!(
        "{} {} {}",
        resolved.version(),
        resolved.target(),
        resolved.directory().display()
    );
    for file in resolved.files() {
        println!("{}  {}", file.sha256(), file.name());
    }
    Ok(())
}
