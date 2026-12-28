// SPDX-License-Identifier: Apache-2.0

//! Tell a normal exit, an expired wait and a confirmed stop apart.

mod support;

use cageforge::{Access, ChildCompletion, StdioMode};
use std::{error::Error, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project.builder.path(&project.data, Access::Read);
    let session = support::build(builder, &project.tool)?.start()?;
    let reader = |mode: &str| {
        session
            .command(&project.tool)
            .arg(mode)
            .arg(project.data.join("result.txt"))
    };

    let output = reader("read").output()?;
    assert!(matches!(output.status, ChildCompletion::Exited(status) if status.success()));
    assert_eq!(output.stdout, b"passed");

    let mut child = reader("wait")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Pipe)
        .spawn()?;
    // The reader sends R, then waits for a byte on stdin.
    let mut ready = [0];
    child
        .stdout()
        .ok_or("missing output")?
        .read_exact(&mut ready)?;
    assert_eq!(ready, *b"R");
    assert!(child.wait_timeout(Duration::ZERO)?.is_none());

    session.shutdown()?;
    assert_eq!(child.wait()?, ChildCompletion::Terminated);
    Ok(())
}
