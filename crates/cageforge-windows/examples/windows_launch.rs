// SPDX-License-Identifier: Apache-2.0

//! Run an offline Windows command and distinguish its exit code from a launch error.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{
        Access, BackendRequest, CommandRequest, CommandSpec, CompositionRequest, FilesystemPolicy,
        FilesystemRule, NetworkPolicy, PathResolutionContext, PathSelector, PolicyCeiling,
        SandboxPolicy, StdioMode, StdioSpec, WindowsBackend, WindowsBackendConfig,
        WindowsBackendMode, WindowsNamedPipeMode, compose, windows_runtime_roots,
    };

    let requested = match std::env::args().nth(1).as_deref() {
        None | Some("auto") => WindowsBackendMode::Auto,
        Some("acl") => WindowsBackendMode::Acl,
        Some("mxc") => WindowsBackendMode::Mxc,
        _ => return Err("choose auto, acl or mxc".into()),
    };
    let backend = WindowsBackend::new(WindowsBackendConfig::new().with_backend(requested))?;
    let system = windows_runtime_roots()
        .into_iter()
        .next()
        .ok_or("System32 unavailable")?;
    let context = PathResolutionContext::new()
        .with_minimal_path(&system)?
        .with_current_directory(&system)?;
    let filesystem =
        FilesystemPolicy::restricted([FilesystemRule::new(PathSelector::runtime(), Access::Read)]);
    // Named pipes use Windows permissions. IP and Unix sockets stay disabled.
    let network =
        NetworkPolicy::disabled().with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)?;
    let policy = SandboxPolicy::new(filesystem, network);
    let program = CommandSpec::new(system.join("cmd.exe"))?.with_args(["/d", "/c", "exit", "7"])?;
    let command = CommandRequest::new(program).with_stdio(StdioSpec::new(
        StdioMode::Pipe,
        StdioMode::Pipe,
        StdioMode::Pipe,
    ));
    let owner = PolicyCeiling::new(policy.clone(), command.environment().clone());
    let effective = compose(CompositionRequest::new(
        &policy,
        command.environment(),
        &owner,
    ))?;
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &context)?;
    let mut child = backend.spawn(prepared)?;
    let status = child.wait()?;
    if status.code() != Some(7) {
        return Err(format!("unexpected child result {status}").into());
    }
    println!("{:?} exit 7", backend.mode());
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
