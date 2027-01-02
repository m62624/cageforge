// SPDX-License-Identifier: Apache-2.0

//! Windows sets TEMP and TMP to the AppContainer profile on entry. This
//! adapter runs inside the same sandbox as its child. It passes arguments
//! directly and retains the job, restricted token, cwd and standard handles.

mod inherited;

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    // This slot is supplied by the native launch, never consumed from the
    // program's arguments. Modes 2 and 3 carry one preformatted cmd.exe tail.
    let (preserve, formatted) = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("0") => (false, false),
        Some("1") => (true, false),
        Some("2") => (false, true),
        Some("3") => (true, true),
        _ => return ExitCode::FAILURE,
    };
    let (Some(program), Some(temp)) = (args.next(), std::env::var_os("TMPDIR")) else {
        return ExitCode::FAILURE;
    };
    if !Path::new(&temp).is_absolute() {
        return ExitCode::FAILURE;
    }

    // Command can implicitly start a shell for batch files. Keep shell
    // selection explicit, as it is on the direct launch path.
    if Path::new(&program)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
    {
        eprintln!("To run a .bat or .cmd file, use cmd.exe /d /c script.bat");
        return ExitCode::from(126);
    }
    let tail = if formatted {
        if args.len() != 1
            || !Path::new(&program)
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("cmd.exe"))
        {
            return ExitCode::FAILURE;
        }
        args.next()
    } else {
        None
    };
    let status = if preserve && let Some(streams) = inherited::redirected(&program) {
        // SAFETY: This is the dedicated adapter process inside the sandbox.
        // No host process or other launch shares its environment.
        unsafe {
            std::env::set_var("TEMP", &temp);
            std::env::set_var("TMP", &temp);
        }
        streams.run(&program, args, tail.as_deref())
    } else {
        let mut command = Command::new(program);
        if let Some(tail) = tail {
            command.raw_arg(tail);
        } else {
            command.args(args);
        }
        command.env("TEMP", &temp).env("TMP", &temp).status()
    };
    match status {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("Cannot start the command with private temp: {error}");
            ExitCode::from(126)
        }
    }
}
