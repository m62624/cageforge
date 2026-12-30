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
