// SPDX-License-Identifier: Apache-2.0

//! Each include is an executable README or Rustdoc block from the facade.
//! Test inputs stay outside the published snippets.

mod command_options {
    include!("command_options.rs");

    pub(super) fn check() -> super::Outcome {
        let sandbox = super::sandbox(cageforge::PermissionMode::Disabled)?;
        let session = sandbox.start()?;
        let tool = super::tool()?;
        let output = run_tool(&session, &tool)?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"review false");
        assert!(output.stderr.is_empty());
        let next = session.command(tool).output()?;
        assert!(next.status.success());
        assert_eq!(next.stdout, b"default true");
        session.shutdown()?;
        Ok(())
    }
}

mod helpers {
    include!("helpers.rs");

    pub(super) fn check() -> super::Outcome {
        main()?;
        Ok(())
    }
}

mod journal {
    include!("journal.rs");

    pub(super) fn check() -> super::Outcome {
        let sandbox = super::sandbox(cageforge::PermissionMode::Disabled)?;
        let session = sandbox.start()?;
        let project = std::env::current_dir()?;
        let log = project.parent().unwrap().join("trace.jsonl");
        let status = trace_version(&session, &super::tool()?, &log)?;
        assert!(status.success(), "version check: {status:?}");
        session.shutdown()?;
        Ok(())
    }
}

mod one_shot {
    include!("one_shot.rs");

    pub(super) fn check() -> super::Outcome {
        main()?;
        Ok(())
    }
}

mod paths {
    include!("paths.rs");

    pub(super) fn check() -> super::Outcome {
        use cageforge::{FilesystemDecision, Temp};

        let project = std::env::current_dir()?;
        let sandbox = project_sandbox()?;
        let plan = sandbox.command(super::tool()?).plan()?;
        assert_eq!(plan.temp(), Temp::Private);
        let policy = plan.effective_policy()?;
        let context = policy.path_context(plan.context())?;
        let access = |path: &std::path::Path| policy.filesystem().access_for_path(path, &context);
        assert_eq!(access(&project)?, FilesystemDecision::Write);
        assert_eq!(
            access(&project.join("secrets/token"))?,
            FilesystemDecision::Deny
        );
        #[cfg(windows)]
        let shared = [r"C:\Tools\sdk", r"D:\shared"];
        #[cfg(unix)]
        let shared = ["/opt/sdk", "/data/shared"];
        for path in shared {
            assert_eq!(
                access(std::path::Path::new(path))?,
                FilesystemDecision::Read
            );
        }
        Ok(())
    }
}

mod permission_launch {
    include!("permission_launch.rs");

    pub(super) fn check() -> super::Outcome {
        use std::cell::Cell;

        let sandbox = super::sandbox(cageforge::PermissionMode::Preflight)?;
        let session = sandbox.start()?;
        let index = Cell::new(0);
        // A queued request keeps its original deadline. On Linux the
        // debug harness can take longer to fingerprint than that deadline.
        // Use a small absolute executable and keep all approval checks.
        #[cfg(target_os = "linux")]
        let tool = std::path::PathBuf::from("/bin/echo");
        #[cfg(not(target_os = "linux"))]
        let tool = super::tool()?;
        review(&session, &tool, |request| {
            assert_eq!(request.command().command().program(), tool.as_os_str());
            let expected = ["first", "second"][index.get()];
            assert_eq!(
                request.command().command().args(),
                [std::ffi::OsStr::new(expected)]
            );
            index.set(index.get() + 1);
            true
        })?;
        assert_eq!(index.get(), 2);
        session.shutdown()?;
        Ok(())
    }
}

mod permission_session {
    include!("permission_session.rs");

    pub(super) fn check() -> super::Outcome {
        let sandbox = super::sandbox(cageforge::PermissionMode::OnDemand)?;
        let session = sandbox.start()?;
        let host = GrantAuthority::new();
        let reports = std::env::current_dir()?.parent().unwrap().join("reports");
        let data = reports.join("result.txt");
        assert_eq!(std::fs::read(&data)?, b"confirmed");
        let tool = super::tool()?;
        let read = || session.command(&tool).arg("read").arg(&data).output();
        allow_reports(&session, &host, &reports, |_| false)?;
        assert_eq!(read()?.status.code(), Some(7));
        allow_reports(&session, &host, &reports, |_| true)?;
        let output = read()?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"confirmed");
        session.shutdown()?;
        Ok(())
    }
}

mod plan {
    include!("plan.rs");

    pub(super) fn check() -> super::Outcome {
        print_log()
    }
}

#[cfg(windows)]
mod proxy {
    include!("proxy.rs");

    pub(super) fn check() -> super::Outcome {
        use cageforge::{WindowsBackend, WindowsBackendMode};

        let mode = WindowsBackend::select_mode(WindowsBackendMode::Mxc)?;
        assert_eq!(mode, WindowsBackendMode::Mxc);
        run(&std::env::args().nth(2).ok_or("missing local endpoint")?)
    }
}

mod session {
    include!("session.rs");

    pub(super) fn check() -> super::Outcome {
        main()?;
        Ok(())
    }
}

#[cfg(windows)]
mod setup {
    include!("setup.rs");

    pub(super) fn check() -> super::Outcome {
        use cageforge::{
            Access, DomainAccess,
            NetworkRoute::{Offline, Proxy},
            Sandbox,
            WindowsBackendMode::{Acl, Auto, Mxc},
            WindowsSetup, WindowsSetupConfig, WindowsSetupStatus, WindowsSetupTarget,
        };

        // Provisioning runs separately. Never approve an install in a README check.
        let setup = WindowsSetup::new(WindowsSetupConfig::new());
        if !matches!(setup.status()?, WindowsSetupStatus::Ready(info)
                     if info.backends() == WindowsSetupTarget::Both)
        {
            return Err("the example requires the two installed components".into());
        }
        for (mode, route) in [
            (Auto, Offline),
            (Acl, Offline),
            (Mxc, Offline),
            (Mxc, Proxy),
        ] {
            let mut builder = Sandbox::builder()
                .windows_backend(mode)
                .windows_os_pipes()
                .path(".", Access::Read);
            if route == Proxy {
                builder = builder
                    .windows_os_sockets()
                    .net("example.org:443", DomainAccess::Allow);
            }
            let plan = builder.build()?.command(super::tool()?).plan()?;
            assert_eq!(plan.windows_backend(), mode);
            assert_eq!(plan.network_route(), route);
            ensure_setup(&plan, |_| false)?;
        }
        Ok(())
    }
}

use cageforge::{PermissionMode, Sandbox};
use std::env;
use std::io::{self, Write};
use std::path::PathBuf;

type Outcome = Result<(), Box<dyn std::error::Error>>;

#[cfg(not(target_os = "macos"))]
fn sandbox(mode: PermissionMode) -> Result<Sandbox, Box<dyn std::error::Error>> {
    let builder = Sandbox::builder().path(".", cageforge::Access::Read);
    #[cfg(windows)]
    let builder = builder.windows_os_pipes();
    Ok(builder.approval(mode).env("DEBUG", "present").build()?)
}

#[cfg(target_os = "macos")]
fn sandbox(mode: PermissionMode) -> Result<Sandbox, Box<dyn std::error::Error>> {
    // The copied probe needs an explicit executable root on macOS.
    let project = env::current_dir()?.canonicalize()?;
    let mode = match mode {
        PermissionMode::Disabled => "disabled",
        PermissionMode::Preflight => "preflight",
        PermissionMode::OnDemand => "on-demand",
        _ => return Err("unexpected approval mode".into()),
    };
    let source = format!(
        r#"
default_profile = "probe"
[profiles.probe.filesystem]
paths = [{{ path = ".", access = "read" }}]
[profiles.probe.command]
program = "readme-probe"
environment.set = {{ DEBUG = "present" }}
[profiles.probe.approval]
mode = "{mode}"
[profiles.probe.platforms.macos.runtime]
executable_roots = [{project:?}]
"#
    );
    Ok(cageforge::Cageforge::from_toml(&source)?
        .with_base(project)?
        .default_profile()?)
}

fn tool() -> io::Result<PathBuf> {
    Ok(env::current_dir()?.join(format!("readme-probe{}", env::consts::EXE_SUFFIX)))
}

fn probe() -> Outcome {
    match env::args().nth(1).as_deref() {
        None => print!(
            "{} {}",
            env::var("MODE").unwrap_or_else(|_| "default".into()),
            env::var_os("DEBUG").is_some()
        ),
        Some("--version") => println!("readme-probe 1.0"),
        Some("read") => match std::fs::read(env::args_os().nth(2).ok_or("missing report")?) {
            Ok(data) => io::stdout().write_all(&data)?,
            Err(_) => std::process::exit(7),
        },
        Some("first" | "second") => {}
        _ => return Err("unexpected probe mode".into()),
    }
    Ok(())
}

fn main() -> Outcome {
    if env::current_exe()?.file_stem() == Some(std::ffi::OsStr::new("readme-probe")) {
        return probe();
    }
    match env::args().nth(1).as_deref() {
        Some("--source-digest") => {
            println!("{}", include_str!("input.sha256"));
            Ok(())
        }
        Some("session") => session::check(),
        Some("one_shot") => one_shot::check(),
        Some("command_options") => command_options::check(),
        Some("permission_session") => permission_session::check(),
        Some("permission_launch") => permission_launch::check(),
        Some("paths") => paths::check(),
        Some("plan") => plan::check(),
        Some("helpers") => helpers::check(),
        Some("journal") => journal::check(),
        #[cfg(windows)]
        Some("setup") => setup::check(),
        #[cfg(windows)]
        Some("proxy") => proxy::check(),
        _ => Err("unknown README or Rustdoc example".into()),
    }
}
