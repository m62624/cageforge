// SPDX-License-Identifier: Apache-2.0

//! Own one SDK process and its streams until the command or its deadline ends.

use cageforge_command::{StdioMode, StdioSpec};
use mxc_sdk::v1;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{Error, text};
use crate::ChildCompletion;
use crate::process::Completion;

pub(crate) struct Child {
    id: u32,
    execution: Execution,
    completed: Option<Completion>,
    finisher: Option<Finisher>,
    drains: Vec<Discard>,
    pub(crate) stdin: Option<Box<dyn Write + Send>>,
    pub(crate) stdout: Option<Box<dyn Read + Send>>,
    pub(crate) stderr: Option<Box<dyn Read + Send>>,
}

enum Execution {
    Local(Arc<Mutex<Process>>),
    Proxy(Box<super::broker::Broker>),
}

struct Process {
    inner: v1::MxcProcess,
    status: Option<Completion>,
    finish_error: Option<Arc<Error>>,
}

struct Finisher {
    exited: mpsc::SyncSender<()>,
    worker: JoinHandle<()>,
}

struct Discard {
    closer: Option<v1::StreamCloser>,
    worker: Option<JoinHandle<()>>,
}

impl Child {
    pub(super) fn new(
        mut process: v1::MxcProcess,
        stdio: StdioSpec,
        timeout_ms: Option<u32>,
    ) -> Result<Self, Error> {
        let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms.into()));
        if !process.warnings().is_empty() {
            let _ = process.kill();
            return Err(failure(std::io::Error::other(
                "Windows reported an MXC compatibility warning.",
            )));
        }
        let stdin = process
            .take_stdin()
            .filter(|_| stdio.stdin() == StdioMode::Pipe);
        let mut drains = Vec::new();
        let stdout = output_stream(
            process.take_stdout(),
            stdio.stdout(),
            process.stdout_closer(),
            &mut drains,
        )?;
        let stderr = output_stream(
            process.take_stderr(),
            stdio.stderr(),
            process.stderr_closer(),
            &mut drains,
        )?;
        if (stdio.stdin() == StdioMode::Pipe && stdin.is_none())
            || (stdio.stdout() == StdioMode::Pipe && stdout.is_none())
            || (stdio.stderr() == StdioMode::Pipe && stderr.is_none())
        {
            let _ = process.kill();
            return Err(failure(std::io::Error::other(
                "MXC did not supply the requested streams.",
            )));
        }
        let id = process.id();
        let process = Arc::new(Mutex::new(Process {
            inner: process,
            status: None,
            finish_error: None,
        }));
        let finisher = Finisher::start(deadline, Arc::clone(&process))?;
        Ok(Self {
            id,
            execution: Execution::Local(process),
            completed: None,
            finisher: Some(finisher),
            drains,
            stdin,
            stdout,
            stderr,
        })
    }

    pub(super) fn from_broker(
        broker: super::broker::Broker,
        stdio: StdioSpec,
    ) -> Result<Self, Error> {
        // On a partial drain setup failure, terminate the Job before
        // joining a worker that might still be waiting for EOF.
        let mut drains = Vec::new();
        let mut broker = broker;
        let [input, output, error] = std::mem::take(&mut broker.streams);
        let mut stream = |file: Option<std::fs::File>,
                          mode: StdioMode|
         -> Result<Option<Box<dyn Read + Send>>, Error> {
            let Some(mut file) = file else {
                return Ok(None);
            };
            if mode == StdioMode::Pipe {
                return Ok(Some(Box::new(file)));
            }
            let worker = thread::Builder::new()
                .name("cageforge-mxc-discard".into())
                .spawn(move || {
                    let _ = std::io::copy(&mut file, &mut std::io::sink());
                })
                .map_err(failure)?;
            drains.push(Discard {
                closer: None,
                worker: Some(worker),
            });
            Ok(None)
        };
        let stdout = stream(output, stdio.stdout())?;
        let stderr = stream(error, stdio.stderr())?;
        Ok(Self {
            id: broker.pid,
            execution: Execution::Proxy(Box::new(broker)),
            completed: None,
            finisher: None,
            drains,
            stdin: input
                .filter(|_| stdio.stdin() == StdioMode::Pipe)
                .map(|file| Box::new(file) as Box<dyn Write + Send>),
            stdout,
            stderr,
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn kill(&mut self) -> Result<(), Error> {
        if self.completed.is_some() {
            return Ok(());
        }
        match &mut self.execution {
            Execution::Proxy(broker) => self.completed = Some(broker.kill().map_err(failure)?),
            Execution::Local(process) => {
                let mut process = process
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if process.status.is_none() {
                    process.inner.kill().map_err(failure)?;
                    process.status = Some(match process.inner.wait().map_err(failure)? {
                        v1::WaitResult::TimedOut => Completion::TimedOut,
                        v1::WaitResult::Exited(_) => {
                            Completion::Complete(ChildCompletion::Terminated)
                        }
                    });
                }
            }
        }
        self.join_workers()
    }

    pub(crate) fn wait(&mut self) -> Result<ChildCompletion, Error> {
        drop(self.stdin.take());
        // Never hold the watchdog's lock across a blocking wait on a live child.
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<ChildCompletion>, Error> {
        if let Some(completed) = self.completed {
            return completed.result(Error::ProcessTimedOut).map(Some);
        }
        let status = match &mut self.execution {
            Execution::Proxy(broker) => {
                broker.active.route.check_health()?;
                broker.poll().map_err(failure)?
            }
            Execution::Local(process) => {
                let mut process = match process.try_lock() {
                    Ok(process) => process,
                    Err(TryLockError::WouldBlock) => return Ok(None),
                    Err(TryLockError::Poisoned(error)) => error.into_inner(),
                };
                if let Some(error) = &process.finish_error {
                    return Err(failure(Arc::clone(error)));
                }
                // SDK polling reports only the root. Signal the worker to reap
                // descendants without blocking a caller that polls the session.
                if process.status.is_none() {
                    let finisher = self.finisher.as_ref().ok_or_else(worker_failure)?;
                    if finisher.worker.is_finished() {
                        return Err(worker_failure());
                    }
                    if process
                        .inner
                        .try_wait_detailed()
                        .map_err(failure)?
                        .is_some()
                    {
                        let _ = finisher.exited.try_send(());
                    }
                }
                process.status
            }
        };
        if status.is_some() {
            self.join_workers()?;
        }
        // Publish once the tree, drain workers and route have been checked.
        self.completed = status;
        status
            .map(|result| result.result(Error::ProcessTimedOut))
            .transpose()
    }

    fn join_workers(&mut self) -> Result<(), Error> {
        if let Some(finisher) = self.finisher.take() {
            drop(finisher.exited);
            finisher.worker.join().map_err(|_| worker_failure())?;
        }
        self.drains.clear();
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.kill().is_err() && matches!(self.execution, Execution::Proxy(_)) {
            // Field order drops the Job before the drains. A failed kill may
            // leave their writers open until the last Job handle is closed.
            return;
        }
        let _ = self.join_workers();
    }
}

impl Process {
    fn finish(&mut self, expired: bool) -> Result<(), Error> {
        if self.status.is_some() {
            return Ok(());
        }
        // An unpolled command can have exited before the deadline. Preserve
        // its status. Only publish timeout after SDK tree cleanup succeeds.
        let running = expired && self.inner.try_wait_detailed().map_err(failure)?.is_none();
        if running {
            self.inner.kill().map_err(failure)?;
        }
        let status = self.inner.wait().map_err(failure)?;
        self.status = Some(match status {
            v1::WaitResult::Exited(code) if !running => {
                Completion::Complete(ChildCompletion::Exited(ExitStatus::from_raw(code as u32)))
            }
            _ => Completion::TimedOut,
        });
        Ok(())
    }
}

impl Finisher {
    fn start(deadline: Option<Instant>, process: Arc<Mutex<Process>>) -> Result<Self, Error> {
        // The SDK counts time inside wait(). Sessions use try_wait(), and
        // a caller may hold a pipe without polling the command at all.
        let (exited, receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("cageforge-mxc-finish".into())
            .spawn(move || {
                let expired = match deadline {
                    Some(at) => {
                        match receiver.recv_timeout(at.saturating_duration_since(Instant::now())) {
                            Ok(()) => false,
                            Err(mpsc::RecvTimeoutError::Timeout) => true,
                            Err(mpsc::RecvTimeoutError::Disconnected) => return,
                        }
                    }
                    None if receiver.recv().is_ok() => false,
                    None => return,
                };
                let mut process = process
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Err(error) = process.finish(expired) {
                    // Failed teardown is not a timeout. Preserve the failure
                    // on every poll and let explicit cleanup retry termination.
                    let _ = process.inner.kill();
                    process.finish_error = Some(Arc::new(error));
                }
            })
            .map_err(failure)?;
        Ok(Self { exited, worker })
    }
}

impl Drop for Discard {
    fn drop(&mut self) {
        if let Some(closer) = &self.closer {
            closer.close();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn worker_failure() -> Error {
    failure(std::io::Error::other(
        "MXC process worker stopped unexpectedly.",
    ))
}

// MXC provides pipes for null output. Drain them while the process runs
// because a polling caller never starts the SDK's blocking wait drains.
fn output_stream(
    stream: Option<Box<dyn Read + Send>>,
    mode: StdioMode,
    closer: Option<v1::StreamCloser>,
    drains: &mut Vec<Discard>,
) -> Result<Option<Box<dyn Read + Send>>, Error> {
    if mode == StdioMode::Pipe {
        return Ok(stream);
    }
    if let Some(mut stream) = stream {
        let closer = closer
            .ok_or_else(|| failure(std::io::Error::other("MXC did not supply a stream closer.")))?;
        let worker = thread::Builder::new()
            .name("cageforge-mxc-discard".into())
            .spawn(move || {
                let _ = std::io::copy(&mut stream, &mut std::io::sink());
            })
            .map_err(failure)?;
        drains.push(Discard {
            closer: Some(closer),
            worker: Some(worker),
        });
    }
    Ok(None)
}

pub(super) fn failure(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::MxcProcess(Box::new(error))
}

// MXC takes one command line, including argv[0]. Preserve empty arguments
// and double backslashes before quotes and the closing delimiter.
pub(super) fn command_line(
    program: &OsStr,
    args: &[OsString],
    entry: Option<StdioSpec>,
) -> Result<String, Error> {
    let program = text(program)?;
    if program.is_empty() || program.contains('"') {
        return Err(Error::MxcPolicy("Specify a valid executable name."));
    }
    let mut line = format!("\"{program}\"");
    if entry.is_none()
        && let Some(tail) = crate::cmd::literal_tail(OsStr::new(program), args)
    {
        line.push(' ');
        line.push_str(&tail);
        return Ok(line);
    }
    // The prepared request, not the contents of argv, selects this protocol.
    // Replace only the reserved adapter mode, never a caller argument.
    let inherit = entry == Some(StdioSpec::inherited());
    let formatted = entry.and_then(|_| crate::backend::private_cmd(args, inherit));
    let args = if let Some(formatted) = &formatted {
        formatted.as_slice()
    } else if inherit {
        let [mode, tail @ ..] = args else {
            return Err(Error::MxcPolicy("Missing private Temp entry mode."));
        };
        if mode != "0" || tail.is_empty() {
            return Err(Error::MxcPolicy("Invalid private Temp entry command."));
        }
        line.push_str(" 1");
        tail
    } else {
        args
    };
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
            command_line(OsStr::new("a b.exe"), &args, None).unwrap(),
            r#""a b.exe" "" ab "ends with\\" "a\"b""#
        );
    }

    #[test]
    fn explicit_cmd_tail_survives_the_private_temp_transport() {
        let cmd = OsStr::new("cmd.exe");
        let args = ["/d", "/c", r"C:\a b\tool.exe", "two words"].map(OsString::from);
        assert_eq!(
            command_line(cmd, &args, None).unwrap(),
            r#""cmd.exe" /d /s /c ""C:\a b\tool.exe" "two words"""#
        );
        let mut bound = vec!["0".into(), cmd.to_owned()];
        bound.extend(args);
        let adapter = OsStr::new("adapter.exe");
        for (stdio, mode) in [(StdioSpec::captured(), "2"), (StdioSpec::inherited(), "3")] {
            assert_eq!(
                command_line(adapter, &bound, Some(stdio)).unwrap(),
                format!(
                    r#""adapter.exe" {mode} cmd.exe "/d /s /c \"\"C:\a b\tool.exe\" \"two words\"\"""#
                )
            );
        }
        assert_eq!(
            command_line(adapter, &bound, None).unwrap(),
            r#""adapter.exe" 0 cmd.exe /d /c "C:\a b\tool.exe" "two words""#
        );
    }

    #[test]
    fn only_a_bound_entry_consumes_the_mode_slot() {
        let program = OsStr::new("app.exe");
        let args = ["0", "user tool.exe", "0", "1", ""].map(OsString::from);
        assert_eq!(
            command_line(program, &args, None).unwrap(),
            r#""app.exe" 0 "user tool.exe" 0 1 """#
        );
        assert_eq!(
            command_line(program, &args, Some(StdioSpec::inherited())).unwrap(),
            r#""app.exe" 1 "user tool.exe" 0 1 """#
        );
        for invalid in [&args[..0], &args[..1], &args[1..]] {
            assert!(command_line(program, invalid, Some(StdioSpec::inherited())).is_err());
        }
    }
}
