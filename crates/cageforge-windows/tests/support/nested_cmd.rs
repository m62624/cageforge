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
    check(level, &private, &url).map_err(|error| format!("nested cmd level {level}: {error}"))?;
    if level == 0 {
        println!("verified");
    }
    Ok(())
}

fn check(level: u8, private: &OsStr, url: &OsStr) -> io::Result<()> {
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
    let response = Command::new(&cmd)
        .args(["/d", "/c"])
        .arg(system.join("curl.exe"))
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
        shell.args(["/d", "/c"]).arg(exe);
        shell
    } else {
        Command::new(exe)
    };
    let status = child
        .arg("--nested-cmd")
        .arg((level + 1).to_string())
        .arg(private)
        .arg(url)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("nested child exited {status}")));
    }
    Ok(())
}

fn denied<T>(result: io::Result<T>) -> bool {
    result.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
}
