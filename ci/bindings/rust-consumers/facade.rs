// SPDX-License-Identifier: Apache-2.0

#![deny(warnings)]

use cageforge::{
    Access, Cageforge, Child, CompositionRequest, DiagnosticReport, DomainAccess, GrantAuthority,
    LaunchGrant, LaunchRequest, PathResolutionContext, PermissionMode, PermissionScope,
    PolicyCeiling, RunError, Sandbox, SandboxExecutionError, Session, StdioMode,
};
use std::path::Path;
use std::process::ExitStatus;

pub fn embedded(
    request: CompositionRequest<'_>,
    paths: &PathResolutionContext,
) -> Result<Sandbox, RunError> {
    Cageforge::builder().composition(request, paths).build()
}

pub fn review(directory: &Path, owner: &PolicyCeiling) -> Result<Sandbox, RunError> {
    Sandbox::builder()
        .path(directory, Access::Read)
        .net("blocked.example", DomainAccess::Deny)
        .ceiling(owner)
        .approval(PermissionMode::OnDemand)
        .build()
}

pub fn once(host: &GrantAuthority, request: &LaunchRequest) -> Result<Child, RunError> {
    let grant: LaunchGrant = host.approve(request, PermissionScope::Launch)?;
    request.spawn(grant)
}

pub fn launch(session: &Session, program: &Path) -> Result<Child, DiagnosticReport> {
    session
        .command(program)
        .stdin(StdioMode::Null)
        .spawn()
        .map_err(|error| cageforge::native_diagnostic_report(&error))
}

pub fn finish(mut child: Child) -> Result<ExitStatus, SandboxExecutionError> {
    child.wait()
}
