// SPDX-License-Identifier: Apache-2.0

//! Let one command read a report. The same read must fail before and after
//! the approved launch. The program checks the reader's output and exit code.

mod support;

use cageforge::{Access, GrantAuthority, PermissionScope};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let session = support::build(project.builder, &project.tool)?.start()?;
    let read = || {
        session
            .command(&project.tool)
            .arg("read")
            .arg(project.data.join("result.txt"))
    };
    assert_eq!(read().output()?.status.code(), Some(7));

    println!("Before approval: read denied");
    let request = read()
        .request()
        .path(&project.data, Access::Read)
        .reason("Read the build result")
        .build()?;
    request.check()?;
    assert_eq!(request.additional().filesystem().len(), 1);
    // The host grants this exact read for one launch.
    let grant = GrantAuthority::new().approve(&request, PermissionScope::Launch)?;
    let result = request.run(grant)?;
    assert!(result.status.success());
    assert_eq!(result.stdout, b"passed");
    println!("Approved command: report readable");
    assert_eq!(read().output()?.status.code(), Some(7));
    println!("Next command: read denied");
    session.shutdown()?;
    Ok(())
}
