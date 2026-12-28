// SPDX-License-Identifier: Apache-2.0

//! Windows ARM64 consumer. Keep the shared ACL profile active across a settings race.

use std::error::Error;
use std::io::{self, Write};
use std::path::Path;

use cageforge::{Cageforge, Session, WindowsSetup, WindowsSetupConfig, WindowsSetupError};

fn check_access(session: &Session, root: &Path) -> Result<(), Box<dyn Error>> {
    let tool = root.join("app/binding-process.exe");
    for (name, code, bytes) in [
        ("app/allowed", 0, b"shared".as_slice()),
        ("private/denied", 7, b"".as_slice()),
    ] {
        let output = session
            .command(&tool)
            .arg("read")
            .arg(root.join(name))
            .output()?;
        assert_eq!(output.status.code(), Some(code), "{name}");
        assert_eq!(output.stdout, bytes, "{name}");
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::current_dir()?;
    let sandbox = Cageforge::from_file(root.join("profile.toml"))?.default_profile()?;
    let session = sandbox.start()?;
    check_access(&session, &root)?;
    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    let status = setup.maintenance()?;
    assert!(status.issue().is_none());
    assert_eq!(status.settings().unused_days(), 30);
    println!("ready");
    io::stdout().flush()?;
    let mut signal = String::new();
    io::stdin().read_line(&mut signal)?;
    assert_eq!(signal.trim(), "update");
    let result = match setup.update_maintenance(status.settings().clone().with_unused_days(11)) {
        Ok(saved) => {
            assert_eq!(saved.settings().unused_days(), 11);
            "saved"
        }
        Err(WindowsSetupError::MaintenanceConflict) => "conflict",
        Err(error) => return Err(error.into()),
    };
    check_access(&session, &root)?;
    session.shutdown()?;
    println!("{result} {}", setup.maintenance()?.settings().unused_days());
    Ok(())
}
