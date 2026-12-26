// SPDX-License-Identifier: Apache-2.0

//! Own one SDK process and its streams until the command or its deadline ends.

use cageforge_command::{StdioMode, StdioSpec};
use mxc_sdk::v1;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;

use super::{Error, text};

pub(crate) struct Child {
    process: v1::MxcProcess,
    pub(crate) stdin: Option<Box<dyn Write + Send>>,
    pub(crate) stdout: Option<Box<dyn Read + Send>>,
    pub(crate) stderr: Option<Box<dyn Read + Send>>,
    status: Option<v1::WaitResult>,
    proxy: Option<super::proxy::Active>,
}

impl Child {
    pub(super) fn new(
        mut process: v1::MxcProcess,
        stdio: StdioSpec,
        proxy: Option<super::proxy::Active>,
    ) -> Result<Self, Error> {
        if !process.warnings().is_empty() {
            let _ = process.kill();
            return Err(failure(std::io::Error::other(
                "Windows reported an MXC compatibility warning.",
            )));
        }
        if let Some(active) = &proxy
            && let Err(error) = active.route.register_mxc(&mut process)
        {
            let _ = process.kill();
            return Err(failure(error));
        }
        let stdin = process
            .take_stdin()
            .filter(|_| stdio.stdin() == StdioMode::Pipe);
        let stdout = if stdio.stdout() == StdioMode::Pipe {
            process.take_stdout()
        } else {
            None
        };
        let stderr = if stdio.stderr() == StdioMode::Pipe {
            process.take_stderr()
        } else {
            None
        };
        if (stdio.stdin() == StdioMode::Pipe && stdin.is_none())
            || (stdio.stdout() == StdioMode::Pipe && stdout.is_none())
            || (stdio.stderr() == StdioMode::Pipe && stderr.is_none())
        {
            let _ = process.kill();
            return Err(failure(std::io::Error::other(
                "MXC did not supply the requested streams.",
            )));
        }
        Ok(Self {
            process,
            stdin,
            stdout,
            stderr,
            status: None,
            proxy,
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.process.id()
    }

    pub(crate) fn kill(&mut self) -> Result<(), Error> {
        if self.status.is_none() {
            self.process.kill().map_err(failure)?;
        }
        Ok(())
    }

    pub(crate) fn wait(&mut self) -> Result<ExitStatus, Error> {
        drop(self.stdin.take());
        if self.status.is_none() {
            self.status = Some(self.process.wait().map_err(failure)?);
        }
        self.result()?
            .ok_or_else(|| failure(std::io::Error::other("MXC returned no exit status.")))
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<ExitStatus>, Error> {
        if self.status.is_none() {
            self.status = self.process.try_wait_detailed().map_err(failure)?;
        }
        self.result()
    }

    fn result(&self) -> Result<Option<ExitStatus>, Error> {
        if let Some(active) = &self.proxy {
            active.route.check_health()?;
        }
        match &self.status {
            None => Ok(None),
            Some(v1::WaitResult::Exited(code)) => Ok(Some(ExitStatus::from_raw(*code as u32))),
            Some(_) => Err(Error::ProcessTimedOut),
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.process.kill();
        }
    }
}

pub(super) fn failure(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::MxcProcess(Box::new(error))
}

// MXC takes one command line, including argv[0]. Preserve empty arguments
// and double backslashes before quotes and the closing delimiter.
pub(super) fn command_line(program: &OsStr, args: &[OsString]) -> Result<String, Error> {
    let program = text(program)?;
    if program.is_empty() || program.contains('"') {
        return Err(Error::MxcPolicy("Specify a valid executable name."));
    }
    let mut line = format!("\"{program}\"");
    for arg in args {
        let value = text(arg)?;
        line.push(' ');
        if !value.is_empty() && !value.contains([' ', '\t', '"']) {
            line.push_str(value);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for c in value.chars() {
            if c == '\\' {
                slashes += 1;
                continue;
            }
            let count = if c == '"' { slashes * 2 + 1 } else { slashes };
            line.extend(std::iter::repeat_n('\\', count));
            slashes = 0;
            line.push(c);
        }
        line.extend(std::iter::repeat_n('\\', slashes * 2));
        line.push('"');
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_arguments() {
        let args = ["", "ab", "ends with\\", "a\"b"].map(OsString::from);
        assert_eq!(
            command_line(OsStr::new("a b.exe"), &args).unwrap(),
            r#""a b.exe" "" ab "ends with\\" "a\"b""#
        );
    }
}
