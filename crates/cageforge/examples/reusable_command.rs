// SPDX-License-Identifier: Apache-2.0

//! Prepare one command for two sessions. Closing the first session leaves
//! the second plan ready to run.

mod support;

use cageforge::{Access, CommandRequest, RunError, StdioMode, StdioSpec};
use std::{error::Error, ffi::OsStr, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project.builder.path(&project.data, Access::Read);
    let sandbox = support::build(builder, &project.tool)?;
    let first = sandbox.start()?;
    let second = sandbox.start()?;

    let report = project.data.join("result.txt");
    let command = CommandRequest::from_argv([
        project.tool.as_os_str(),
        OsStr::new("read"),
        report.as_os_str(),
    ])?
    .with_stdio(StdioSpec::new(
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    ))
    .with_timeout(Duration::from_secs(30));
    let a = first.plan(&command)?;
    let b = second.plan(&command)?;
    drop(command);

    first.close(Duration::ZERO)?;
    assert!(matches!(a.check(), Err(RunError::SessionClosed)));
    b.check()?;
    let mut child = b.into_authorized()?.launch()?;
    assert!(child.wait()?.success());
    second.close(Duration::from_secs(5))?;
    Ok(())
}
