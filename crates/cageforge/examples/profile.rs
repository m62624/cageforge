// SPDX-License-Identifier: Apache-2.0

//! Resolve a policy and construct an argv override without launching a process.

use cageforge::{BackendRequest, CommandRequest, Config, ProfileInputs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = Config::from_toml(
        r#"
        [profiles.inspect]
        workspace_roots = { "." = true }
        [profiles.inspect.filesystem]
        mode = "restricted"
        rules = [{ target = "workspace-root", access = "read" }]
        [profiles.inspect.network]
        mode = "disabled"
        "#,
    )?
    .resolve("inspect")?;

    let cwd = std::env::current_dir()?;
    let inputs = ProfileInputs::resolve(&profile, &cwd, None)?;
    assert_eq!(inputs.context().workspace_roots(), &[cwd.as_path()]);
    let effective = inputs.into_base()?;

    let template = CommandRequest::from_argv(["cargo", "check"])?.with_working_directory(&cwd)?;
    let command = template.with_argv(["cargo", "metadata", "--no-deps"])?;
    assert_eq!(command.working_directory(), template.working_directory());
    let _request = BackendRequest::new(&command, &effective);
    println!(
        "Prepared a read-only workspace request for {:?}",
        command.command().program()
    );
    Ok(())
}
