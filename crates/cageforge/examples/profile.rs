// SPDX-License-Identifier: Apache-2.0

//! Inspect the command that the log profile selects for this system.

use cageforge::Cageforge;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("supply the path to log.toml")?;
    let sandbox = Cageforge::from_file(path)?.profile("errors")?;
    let plan = sandbox.one_shot().plan(Vec::new())?;
    let program = plan.command().command();
    println!("Search program {:?}", program.program());
    println!("Network {:?}", plan.policy().network().mode());
    for root in plan.context().workspace_roots() {
        println!("Workspace {}", root.display());
    }

    let launch = plan.into_authorized(None)?;
    for capability in launch.request().required_capabilities().iter() {
        println!("Requires {capability:?}");
    }
    Ok(())
}
