// SPDX-License-Identifier: Apache-2.0

//! Exercise executable lookup and file grants through alternating shell and native parents.
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::Command;

const LAST_LEVEL: u8 = 8;

pub(super) fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let level = args
        .next()
        .and_then(|s| s.to_str()?.parse::<u8>().ok())
        .filter(|n| *n <= LAST_LEVEL)
        .ok_or("invalid nesting level")?;
    let private = args.next().ok_or("missing private file")?;
    let url = args.next().ok_or("missing test URL")?;
    let names = match args.next().as_deref() {
        None => false,
        Some(arg) if arg == "--shell-names" => true,
        _ => return Err("invalid shell lookup mode".into()),
    };
    check(level, &private, &url, names)
        .map_err(|error| format!("nested cmd level {level}: {error}"))?;
    if level == 0 {
        println!("verified");
    }
    Ok(())
}

fn check(level: u8, private: &OsStr, url: &OsStr, names: bool) -> io::Result<()> {
    let windows =
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
    let root = Path::new(&windows)
        .ancestors()
        .last()
        .ok_or_else(|| io::Error::other("missing volume root"))?;
    let listing = std::fs::read_dir(root).and_then(|mut entries| entries.next().transpose());
    if !denied(listing)
        || !denied(std::fs::read(private))
        || std::fs::read("approved.txt")? != b"permitted"
    {
        return Err(io::Error::other("unexpected filesystem permissions"));
    }
    let system = Path::new(&windows).join("System32");
    let cmd = system.join("cmd.exe");
    // Only the disposable test workspace contains the staged executable.
    // MXC supports shell lookup by name. Keep absolute shell paths for ACL.
    let curl = system.join("curl.exe");
    let response = Command::new(&cmd)
        .args(["/d", "/c"])
        .arg(if names { Path::new("curl.exe") } else { &curl })
        .args(["-q", "--noproxy", "*", "-fsS", "--max-time", "5"])
        .arg(url)
        .output()?;
    if !response.status.success() || response.stdout != b"verified" {
        return Err(io::Error::other(format!(
            "unexpected curl response: {response:?}"
        )));
    }
    if level == LAST_LEVEL {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let mut child = if level.is_multiple_of(2) {
        let mut shell = Command::new(cmd);
        let target = if names {
            exe.file_name()
                .ok_or_else(|| io::Error::other("no fixture name"))?
        } else {
            exe.as_os_str()
        };
        shell.args(["/d", "/c"]).arg(target);
        shell
    } else {
        Command::new(exe)
    };
    child
        .arg("--nested-cmd")
        .arg((level + 1).to_string())
        .arg(private)
        .arg(url);
    if names {
        child.arg("--shell-names");
    }
    let status = child.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("nested child exited {status}")));
    }
    Ok(())
}

fn denied<T>(result: io::Result<T>) -> bool {
    result.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
}
