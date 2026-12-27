// SPDX-License-Identifier: Apache-2.0

#![deny(warnings)]

#[cfg(target_os = "linux")]
use cageforge_linux::{
    self as native, LinuxBackend as Engine, LinuxBackendConfig as Settings,
    LinuxBackendError as Failure, LinuxChild as Process,
};
#[cfg(target_os = "macos")]
use cageforge_macos::{
    self as native, MacosBackend as Engine, MacosBackendConfig as Settings,
    MacosBackendError as Failure, MacosChild as Process,
};
#[cfg(windows)]
use cageforge_windows::{
    self as native, WindowsBackend as Engine, WindowsBackendConfig as Settings,
    WindowsBackendError as Failure, WindowsBackendMode, WindowsChild as Process, WindowsSetup,
    WindowsSetupError, WindowsSetupStatus,
};
use native::{
    Access, BackendDiagnostic, BackendRequest, CommandRequest, CompositionError,
    CompositionRequest, DiagnosticReport, DiagnosticTraceEvent, DomainAccess, EffectiveSandbox,
    GatewayError, PathResolutionContext, PolicyCeiling, PreparedBackendRequest, PreparedExecution,
    SandboxChild, SandboxPolicy, StdioMode, StdioSpec, TraceSink, compose,
};
use std::path::Path;
use std::process::ExitStatus;

#[derive(Debug)]
pub struct Events;

impl TraceSink for Events {
    fn emit(&self, _event: &DiagnosticTraceEvent) {}
    fn dropped(&self, _count: u64) {}
}

pub fn gateway_source(error: &(dyn std::error::Error + 'static)) -> bool {
    error.is::<GatewayError>()
}

#[cfg(windows)]
pub fn installation(setup: &WindowsSetup) -> Result<WindowsSetupStatus, WindowsSetupError> {
    let _ = Settings::new().with_backend(WindowsBackendMode::Auto);
    setup.status()
}

pub fn owner(path: &Path) -> Result<PolicyCeiling, CompositionError> {
    PolicyCeiling::builder()
        .path(path, Access::Read)
        .net("blocked.example", DomainAccess::Deny)
        .build()
}

pub fn policy(
    command: &CommandRequest,
    policy: &SandboxPolicy,
    owner: &PolicyCeiling,
) -> Result<EffectiveSandbox, CompositionError> {
    compose(CompositionRequest::new(
        policy,
        command.environment(),
        owner,
    ))
}

pub fn run(
    settings: Settings,
    command: CommandRequest,
    effective: &EffectiveSandbox,
    paths: &PathResolutionContext,
) -> Result<ExitStatus, Failure> {
    let engine = Engine::new(settings)?;
    let command = command.with_stdio(StdioSpec::new(
        StdioMode::Pipe,
        StdioMode::Pipe,
        StdioMode::Pipe,
    ));
    let prepared: PreparedBackendRequest<'_, Engine> =
        PreparedExecution::prepare(&engine, BackendRequest::new(&command, effective), paths)?;
    let mut process: Process = PreparedExecution::spawn(&engine, prepared)?;
    SandboxChild::wait(&mut process)
}

pub fn explain(error: &Failure) -> DiagnosticReport {
    error.diagnostic_report()
}
