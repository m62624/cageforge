// SPDX-License-Identifier: Apache-2.0

//! A temporary project and a small program for the native examples.
//! Copy this example to the project so that no shell or compiler is required.

use cageforge::{Access, PermissionMode, Sandbox, SandboxBuilder};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::{env, fs, process};

pub struct Project {
    pub tool: PathBuf,
    pub data: PathBuf,
    pub builder: SandboxBuilder,
    _root: tempfile::TempDir,
}

impl Project {
    pub fn new() -> io::Result<Self> {
        if let Some(mode) = env::args_os().nth(1) {
            run_child(mode.to_str().unwrap_or_default())?;
            process::exit(0);
        }
        let root = tempfile::tempdir()?;
        let base = root.path().canonicalize()?;
        let project = base.join("project");
        fs::create_dir(&project)?;
        let tool = project.join(format!("reader{}", env::consts::EXE_SUFFIX));
        fs::copy(env::current_exe()?, &tool)?;
        let data = base.join("reports");
        fs::create_dir(&data)?;
        fs::write(data.join("result.txt"), "passed")?;
        let builder = Sandbox::builder()
            .current_dir(&project)
            .approval(PermissionMode::OnDemand)
            .path(project, Access::Read);
        #[cfg(windows)]
        let builder = builder.windows_os_pipes();
        Ok(Self {
            tool,
            data,
            builder,
            _root: root,
        })
    }
}

// The example runs a private executable. On macOS, bind its containing
// directory separately from the permission to read the project.
pub fn build(
    builder: SandboxBuilder,
    tool: &std::path::Path,
) -> Result<Sandbox, Box<dyn std::error::Error>> {
    let sandbox = builder.build()?;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = tool;
        Ok(sandbox)
    }
    #[cfg(target_os = "macos")]
    {
        use cageforge::{
            CompositionRequest, EnvironmentSpec, FilesystemRule, PathSelector, PolicyCeiling,
            SandboxPolicy,
        };

        let project = tool.parent().ok_or("missing project")?;
        let reports = project.with_file_name("reports");
        let plan = sandbox.command(tool).plan()?;
        let context = plan.context().clone().with_executable_root(project)?;
        let policy = plan.policy();
        let limit = policy.filesystem().clone().with_rule(FilesystemRule::new(
            PathSelector::absolute(reports)?,
            Access::ReadWrite,
        ))?;
        let owner = PolicyCeiling::new(
            SandboxPolicy::new(limit, policy.network().clone()),
            EnvironmentSpec::inherit_all(),
        );
        let input = CompositionRequest::new(policy, plan.command().environment(), &owner)
            .with_workspace_roots(context.workspace_roots())?;
        Ok(Sandbox::builder()
            .composition(input, &context)
            .approval_config(plan.approval())
            .build()?)
    }
}

fn run_child(mode: &str) -> io::Result<()> {
    match mode {
        "show" => {
            let cwd = env::current_dir()?;
            let name = cwd.file_name().unwrap().to_string_lossy();
            let value = env::var("NOTE").unwrap_or_default();
            let removed = env::var_os("HIDE").is_none();
            print!("{name} {value} {removed}");
            eprint!("done");
        }
        "read" | "wait" | "open-write" => {
            if mode == "wait" {
                io::stdout().write_all(b"R")?;
                io::stdout().flush()?;
                io::stdin().read_exact(&mut [0])?;
            }
            let file = env::args_os().nth(2).expect("report path");
            let result = if mode == "open-write" {
                // Request a writable handle without truncating the report.
                fs::OpenOptions::new()
                    .write(true)
                    .open(file)
                    .map(|_| Vec::new())
            } else {
                fs::read(file)
            };
            match result {
                Ok(bytes) => io::stdout().write_all(&bytes)?,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => process::exit(7),
                // Linux uses read-only mounts and hides ungranted files.
                #[cfg(target_os = "linux")]
                Err(e) if mode == "open-write" && e.kind() == io::ErrorKind::ReadOnlyFilesystem => {
                    process::exit(7)
                }
                #[cfg(target_os = "linux")]
                Err(e) if mode != "open-write" && e.kind() == io::ErrorKind::NotFound => {
                    process::exit(7)
                }
                Err(e) => return Err(e),
            }
        }
        _ => process::exit(2),
    }
    Ok(())
}
