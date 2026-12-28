// SPDX-License-Identifier: Apache-2.0

//! Windows sets TEMP and TMP to the AppContainer profile on entry. This
//! adapter runs inside the same sandbox as its child. It passes arguments
//! directly and retains the job, restricted token, cwd and standard handles.

use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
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
    match Command::new(program)
        .args(args)
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .status()
    {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("Cannot start the command with private temp: {error}");
            ExitCode::from(126)
        }
    }
}
