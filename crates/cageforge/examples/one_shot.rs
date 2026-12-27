// SPDX-License-Identifier: Apache-2.0

//! Approve a read for the open session. A separate OneShot must still
//! reject that read. Both checks pass without output.

mod support;

use cageforge::{Access, GrantAuthority, PermissionScope};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let file = project.data.join("result.txt");
    let sandbox = support::build(project.builder, &project.tool)?;
    let session = sandbox.start()?;
    let request = session
        .request()
        .path(&project.data, Access::Read)
        .build()?;
    let host = GrantAuthority::new();
    // The host approves read access for this session only.
    session.apply(host.approve(&request, PermissionScope::Session)?)?;
    let inside = session
        .command(&project.tool)
        .arg("read")
        .arg(&file)
        .output()?;
    assert_eq!(inside.stdout, b"passed");

    let other = sandbox
        .one_shot()
        .command(&project.tool)
        .arg("read")
        .arg(&file)
        .output()?;
    assert_eq!(other.status.code(), Some(7));
    session.shutdown()?;
    Ok(())
}
