// SPDX-License-Identifier: Apache-2.0

//! Override the directory, environment, streams and timeout for one command.
//! Check the output and confirm that the next command uses the original settings.

mod support;

use cageforge::{Access, StdioMode};
use std::{error::Error, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project
        .builder
        .path(&project.data, Access::Read)
        .env("NOTE", "base")
        .env("HIDE", "value");
    let sandbox = support::build(builder, &project.tool)?;
    let session = sandbox.start()?;
    let show = || session.command(&project.tool).arg("show");
    let result = show()
        .current_dir(&project.data)
        .env("NOTE", "once")
        .env_remove("HIDE")
        .stdin(StdioMode::Null)
        .stdout(StdioMode::Pipe)
        .stderr(StdioMode::Pipe)
        .timeout(Duration::from_secs(30))
        .output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"reports once true");
    assert_eq!(result.stderr, b"done");
    assert_eq!(show().output()?.stdout, b"project base false");
    session.shutdown()?;
    Ok(())
}
