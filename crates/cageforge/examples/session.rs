// SPDX-License-Identifier: Apache-2.0

//! Run two commands with the same read permission in a temporary project.
//! Both commands read the same report.

mod support;

use cageforge::Access;
use std::{error::Error, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project.builder.path(&project.data, Access::Read);
    let sandbox = support::build(builder, &project.tool)?;
    let session = sandbox.start()?;
    for index in 1..=2 {
        let result = session
            .command(&project.tool)
            .arg("read")
            .arg(project.data.join("result.txt"))
            .output()?;
        assert!(result.status.success());
        assert_eq!(result.stdout, b"passed");
        println!("Read {index}: {}", std::str::from_utf8(&result.stdout)?);
    }
    assert!(session.wait_idle(Duration::from_secs(5))?);
    session.shutdown()?;
    Ok(())
}
