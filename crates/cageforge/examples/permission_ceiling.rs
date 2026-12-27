// SPDX-License-Identifier: Apache-2.0

//! Set one owner limit for two sandboxes. Both can request read access.
//! Both must reject write access before a command starts.

use cageforge::{Access, PermissionMode, PolicyCeiling, RunError, Sandbox};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let reports = tempfile::tempdir()?;
    let limit = PolicyCeiling::builder()
        .path(reports.path(), Access::Read)
        .build()?;
    for program in ["reader", "indexer"] {
        let sandbox = Sandbox::builder()
            .ceiling(&limit)
            .approval(PermissionMode::OnDemand)
            .build()?;
        let ask = |access| {
            sandbox
                .command(program)
                .request()
                .path(reports.path(), access)
                .build()
        };
        assert_eq!(ask(Access::Read)?.additional().filesystem().len(), 1);
        assert!(matches!(
            ask(Access::ReadWrite),
            Err(RunError::CeilingExceeded { .. })
        ));
    }
    Ok(())
}
