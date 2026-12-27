// SPDX-License-Identifier: Apache-2.0

//! Check a real Bubblewrap read boundary with two existing files.
//! Supply a disposable directory containing public.txt and private.txt.
//! Each file must contain one line with the word demo.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_linux::{
        Access, BackendRequest, CommandRequest, CompositionRequest, FilesystemPolicy,
        FilesystemRule, LinuxBackend, LinuxBackendConfig, NetworkPolicy, PathResolutionContext,
        PathSelector, PolicyCeiling, SandboxPolicy, StdioMode, StdioSpec, compose, helpers,
    };
    use std::io::Read;
    use std::path::PathBuf;
    use std::time::Duration;

    let directory = std::env::args_os()
        .nth(1)
        .ok_or("supply the example directory")?;
    let workspace = PathBuf::from(directory).canonicalize()?;
    for file in ["public.txt", "private.txt"] {
        if std::fs::read(workspace.join(file))? != b"demo\n" {
            return Err("each example file must contain demo and a newline".into());
        }
    }

    let files = helpers().embedded()?;
    let backend = LinuxBackend::new(
        LinuxBackendConfig::new()
            .with_helpers(&files)?
            .with_bundled_bubblewrap(),
    )?;
    let mut paths = PathResolutionContext::new()
        .with_workspace_root(&workspace)?
        .with_current_directory(&workspace)?
        .with_minimal_path("/usr")?;
    for alias in cageforge_linux::linux_minimal_runtime_aliases() {
        paths = paths.with_minimal_path(alias)?;
    }

    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("private.txt")?, Access::Deny),
    ]);
    let policy = SandboxPolicy::new(filesystem, NetworkPolicy::disabled());
    let env = cageforge_linux::EnvironmentSpec::inherit_core();
    let owner = PolicyCeiling::new(policy.clone(), env.clone());
    let effective = compose(CompositionRequest::new(&policy, &env, &owner))?;

    for (file, expected) in [("public.txt", 0), ("private.txt", 1)] {
        let request = CommandRequest::from_argv(["/bin/cat", file])?
            .with_environment(env.clone())
            .with_stdio(StdioSpec::new(
                StdioMode::Null,
                StdioMode::Pipe,
                StdioMode::Null,
            ))
            .with_timeout(Duration::from_secs(15));
        let prepared = backend.prepare(BackendRequest::new(&request, &effective), &paths)?;
        let mut child = backend.spawn(prepared)?;
        let mut output = Vec::new();
        child
            .stdout()
            .ok_or("missing stdout")?
            .read_to_end(&mut output)?;
        let status = child.wait()?;
        let bytes: &[u8] = if expected == 0 { b"demo\n" } else { b"" };
        if status.code() != Some(expected) || output != bytes {
            return Err(format!("unexpected read result for {file} ({status})").into());
        }
        println!("{file} exit {expected}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Linux")
}
