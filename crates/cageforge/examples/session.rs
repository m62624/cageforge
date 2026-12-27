// SPDX-License-Identifier: Apache-2.0

//! Run two commands with the same read permission in a temporary project.
//! Both must read `passed`. On success the program exits without output.

mod support;

use cageforge::Access;
use std::{error::Error, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project.builder.path(&project.data, Access::Read);
    let sandbox = support::build(builder, &project.tool)?;
    let session = sandbox.start()?;
    for _ in 0..2 {
        let result = session
            .command(&project.tool)
            .arg("read")
            .arg(project.data.join("result.txt"))
            .output()?;
        assert!(result.status.success());
        assert_eq!(result.stdout, b"passed");
    }
    assert!(session.wait_idle(Duration::from_secs(5))?);
    session.shutdown()?;
    Ok(())
}
