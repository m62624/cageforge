// SPDX-License-Identifier: Apache-2.0

//! Bind a host policy and a fixed environment without a TOML document.
//! Check the variable in the plan and reject an unrelated workspace root.

use cageforge::{
    Access, CompositionRequest, EnvironmentSpec, FilesystemPolicy, FilesystemRule, NetworkPolicy,
    PathResolutionContext, PathSelector, PolicyCeiling, Sandbox, SandboxPolicy,
};
use std::{error::Error, ffi::OsStr};

fn main() -> Result<(), Box<dyn Error>> {
    let project = tempfile::tempdir()?;
    let context = PathResolutionContext::new()
        .with_current_directory(project.path())?
        .with_workspace_root(project.path())?;
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted([FilesystemRule::new(
            PathSelector::workspace(".")?,
            Access::Read,
        )]),
        NetworkPolicy::disabled(),
    );
    let environment = EnvironmentSpec::empty().with_var("MODE", "review")?;
    let owner = PolicyCeiling::new(policy.clone(), environment.clone());
    let input = || {
        CompositionRequest::new(&policy, &environment, &owner)
            .with_workspace_roots([project.path()])
    };

    let sandbox = Sandbox::builder().composition(input()?, &context).build()?;
    let plan = sandbox.command("reader").plan()?;
    assert!(
        plan.command()
            .environment()
            .overrides()
            .contains_key(OsStr::new("MODE"))
    );

    let other = tempfile::tempdir()?;
    let wrong = PathResolutionContext::new().with_workspace_root(other.path())?;
    assert!(
        Sandbox::builder()
            .composition(input()?, &wrong)
            .build()
            .is_err()
    );
    Ok(())
}
