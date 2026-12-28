// SPDX-License-Identifier: Apache-2.0

//! Combine file and network limits for two sandboxes. Both can request read access.
//! Both must reject write access before a command starts.

use cageforge::{Access, PermissionMode, PolicyCeiling, RunError, Sandbox};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let reports = tempfile::tempdir()?;
    let files = PolicyCeiling::builder()
        .path(reports.path(), Access::Read)
        .build()?;
    let network = PolicyCeiling::builder().offline().build()?;
    let limit = files.intersect(&network);

    // Inspect the two owners' declarations without flattening their rules.
    let mut layers = limit.layers();
    let file_limit = layers.next().unwrap();
    assert!(file_limit.source().filesystem());
    assert_eq!(
        file_limit.policy().filesystem().entries()[0].access(),
        Access::Read
    );
    let network_limit = layers.next().unwrap();
    assert!(network_limit.source().network());
    assert!(!network_limit.source().filesystem());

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
