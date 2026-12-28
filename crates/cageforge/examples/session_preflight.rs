// SPDX-License-Identifier: Apache-2.0

//! Check a command in its session and ask the user before launching it.
//! Only an explicit yes approves this single read.

mod support;

use cageforge::{Access, GrantAuthority, PermissionMode, PermissionScope};
use std::{error::Error, io, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project
        .builder
        .path(&project.data, Access::Read)
        .approval(PermissionMode::Preflight);
    let session = support::build(builder, &project.tool)?.start()?;
    let plan = session
        .command(&project.tool)
        .arg("read")
        .arg(project.data.join("result.txt"))
        .plan()?;
    plan.check()?;

    // The check prepares the command without granting permission to run it.
    let request = plan.request().build()?;
    let command = request.command().command();
    println!(
        "Run {:?} with {:?} once? [yes/no]",
        command.program(),
        command.args()
    );
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() == "yes" {
        let grant = GrantAuthority::new().approve(&request, PermissionScope::Launch)?;
        let output = request.run(grant)?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"passed");
        println!("Report read");
    } else {
        println!("Skipped");
    }
    session.close(Duration::from_secs(5))?;
    Ok(())
}
