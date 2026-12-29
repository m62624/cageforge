// SPDX-License-Identifier: Apache-2.0

//! Pass a TOML file and an optional profile name. Print the selected program,
//! network route and policy for this system without starting the program.

use cageforge::Cageforge;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("supply the path to log.toml")?;
    let document = Cageforge::from_file(path)?;
    for (name, description) in document.config().profile_descriptions(None) {
        println!("{name}  {}", description.unwrap_or_default());
    }
    let sandbox = match std::env::args().nth(2) {
        Some(name) => document.profile(&name)?,
        None => document.default_profile()?,
    };
    let plan = sandbox.one_shot().template_command()?.plan()?;
    let program = plan.command().command();
    println!("Search program {:?}", program.program());
    println!("Network {:?}", plan.network_route());
    // Inspect the actual limits after owner and profile policies intersect.
    println!("{}", plan.explain()?);
    for root in plan.context().workspace_roots() {
        println!("Path base {}", root.display());
    }

    Ok(())
}
