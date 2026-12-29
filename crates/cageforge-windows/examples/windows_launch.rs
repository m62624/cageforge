// SPDX-License-Identifier: Apache-2.0

//! Give a reader access to a directory except for private.txt.
//! Run with a disposable directory containing public.txt and private.txt.
//! The host opens both files first. Only the sandboxed reader should fail.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{
        Access, Backend, BackendRequest, CommandRequest, CompositionRequest,
        DiagnosticTraceRecorder, FilesystemPolicy, FilesystemRule, NetworkPolicy,
        PathResolutionContext, PathSelector, PolicyCeiling, SandboxPolicy, TraceBackend,
        TraceOperation, WindowsBackend, WindowsBackendConfig, WindowsBackendMode,
        WindowsNamedPipeMode, compose, windows_runtime_roots,
    };
    use std::{env, fs, io, path::Path, time::Duration};

    let mut args = env::args_os().skip(1);
    let directory = args
        .next()
        .ok_or("supply a directory with public.txt and private.txt")?;
    // Run this same executable as the reader so we can distinguish access
    // denied from a missing file without parsing a localized shell message.
    if directory == "--read" {
        fs::read("public.txt")?;
        match fs::File::open("private.txt") {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => return Err("private.txt was readable".into()),
        }
    }
    let mode = match args.next().as_deref() {
        None => WindowsBackendMode::Auto,
        Some(name) if name == "auto" => WindowsBackendMode::Auto,
        Some(name) if name == "acl" => WindowsBackendMode::Acl,
        Some(name) if name == "mxc" => WindowsBackendMode::Mxc,
        _ => return Err("choose auto, acl or mxc".into()),
    };
    let trace = match args.next() {
        None => false,
        Some(flag) if flag == "--trace" && args.next().is_none() => true,
        _ => return Err("expected only --trace after the backend".into()),
    };
    let folder = std::path::absolute(directory)?;
    let private = folder.join("private.txt");
    fs::File::open(folder.join("public.txt"))?;
    fs::File::open(&private)?;

    let backend = WindowsBackend::new(WindowsBackendConfig::new().with_backend(mode))?;
    let system = windows_runtime_roots()
        .into_iter()
        .next()
        .ok_or("Missing System32")?;
    let paths = PathResolutionContext::new()
        .with_minimal_path(system)?
        .with_current_directory(&folder)?
        .with_workspace_root(&folder)?;
    let reader = env::current_exe()?;
    let files = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::absolute(&reader)?, Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("private.txt")?, Access::Deny),
    ]);
    // Windows controls named pipes. IP and Unix sockets stay disabled.
    let network =
        NetworkPolicy::disabled().with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)?;
    let policy = SandboxPolicy::new(files, network);
    let command = CommandRequest::from_argv([reader.as_os_str(), "--read".as_ref()])?
        .with_working_directory(&folder)?
        .with_timeout(Duration::from_secs(30));
    let env = command.environment();
    let owner = PolicyCeiling::new(policy.clone(), env.clone());
    let effective = compose(CompositionRequest::new(&policy, env, &owner))?;
    let request = BackendRequest::new(&command, &effective);

    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let mut child = if trace {
        recorder.set_backend(TraceBackend::Windows);
        backend.launch_with_trace(request, &paths, &mut recorder)?
    } else {
        backend.launch(request, &paths)?
    };
    let pid = child.id();
    let status = child.wait()?;
    if trace {
        child.collect_completed_trace(&mut recorder);
        recorder.record_workload_exit(status);
        // Windows may not supply a matching file-open event. Check the
        // reader's result independently of diagnostic availability.
        let report = recorder.finish();
        let denial = report.events.iter().find(|event| {
            matches!(&event.operation, TraceOperation::WindowsFileOpen { windows_file_open: open }
                if open.pid == pid && Path::new(&open.path) == private && open.ntstatus == 0xc000_0022)
        });
        match denial {
            Some(event) => eprintln!("{event}"),
            None => eprintln!("No matching Windows file-open event was captured."),
        }
    }
    if !status.success() {
        return Err(format!("reader failed ({status})").into());
    }
    println!(
        "{:?}: public.txt readable, private.txt denied",
        backend.mode()
    );
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), &'static str> {
    Err("this example requires Windows")
}
