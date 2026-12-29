// SPDX-License-Identifier: Apache-2.0

//! Forward only explicitly piped streams. The caller owns the child and its
//! timeout. Each worker owns one detached pipe and a bounded transfer buffer.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(target_os = "windows")]
mod windows;

use crate::CliError;
use cageforge::{Child, ChildCompletion, StdioMode, StdioSpec, TimeoutPolicy};
use std::{
    io::{self, Read, Write},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as host;
#[cfg(target_os = "windows")]
use windows as host;

struct Worker {
    input: bool,
    interrupt: host::Interrupt,
    thread: JoinHandle<()>,
}

enum Pipe {
    Input(Box<dyn Write + Send>),
    Output(Box<dyn Read + Send>),
}

impl Worker {
    fn start(
        pipe: Pipe,
        (interrupt, stop): (host::Interrupt, host::Stop),
        done: mpsc::Sender<io::Result<()>>,
    ) -> io::Result<Self> {
        let input = matches!(pipe, Pipe::Input(_));
        let thread = thread::Builder::new().spawn(move || {
            let result = pipe.forward(stop);
            let _ = done.send(result);
        })?;
        Ok(Self {
            input,
            interrupt,
            thread,
        })
    }
}

impl Pipe {
    fn forward(self, stop: host::Stop) -> io::Result<()> {
        let mut buffer = [0u8; 16 * 1024];
        match self {
            Self::Input(mut pipe) => {
                loop {
                    let count = stop.read(&mut buffer)?;
                    if count == 0 {
                        return Ok(());
                    }
                    match pipe.write_all(&buffer[..count]) {
                        // The child can exit or deliberately close stdin early.
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                        result => result?,
                    }
                }
            }
            Self::Output(mut pipe) => loop {
                match pipe.read(&mut buffer) {
                    Ok(0) => return Ok(()),
                    Ok(count) => stop.write(&buffer[..count])?,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
        }
    }
}

/// Finish and join the terminal reader before the program can use stdin.
/// An embedded CLI can outlive a failed or timed-out approval.
pub(crate) fn approval(timeout_ms: u64) -> Result<bool, CliError> {
    let channel = host::channel(&io::stdin())?;
    timed_answer(channel, Duration::from_millis(timeout_ms))
}

fn timed_answer(
    (mut interrupt, stop): (host::Interrupt, host::Stop),
    timeout: Duration,
) -> Result<bool, CliError> {
    let (sender, receiver) = mpsc::channel();
    let reader = thread::Builder::new().spawn(move || {
        let _ = sender.send(read_answer(stop));
    })?;
    let reply = receiver.recv_timeout(timeout);
    if reply.is_err() {
        interrupt.stop(&reader);
    }
    reader
        .join()
        .map_err(|_| CliError::PermissionApprovalUnavailable)?;
    match reply {
        Ok(Ok(answer)) => Ok(answer),
        Err(RecvTimeoutError::Timeout) => Err(CliError::Preflight(
            cageforge::PreflightError::ApprovalTimeout,
        )),
        _ => Err(CliError::PermissionApprovalUnavailable),
    }
}

fn read_answer(stop: host::Stop) -> io::Result<bool> {
    // Never buffer bytes belonging to the program after the line ending.
    let mut answer = [0; 256];
    for i in 0..answer.len() {
        if stop.read(&mut answer[i..=i])? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if answer[i] == b'\n' {
            return Ok(matches!(
                std::str::from_utf8(&answer[..i]).map(str::trim),
                Ok("y" | "Y" | "yes" | "YES")
            ));
        }
    }
    Ok(false)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn check_mxc(modes: StdioSpec) -> Result<(), CliError> {
    if modes == StdioSpec::inherited()
        || ![modes.stdin(), modes.stdout(), modes.stderr()].contains(&StdioMode::Inherit)
    {
        Ok(())
    } else {
        Err(CliError::MxcStreams(modes))
    }
}

pub(crate) fn wait(
    child: &mut Child,
    modes: StdioSpec,
    timeout: TimeoutPolicy,
) -> Result<ChildCompletion, CliError> {
    use StdioMode::Pipe as Piped;

    if ![modes.stdin(), modes.stdout(), modes.stderr()].contains(&Piped) {
        return Ok(child.wait()?);
    }

    // The native backend enforces the command deadline. Also bound the
    // final drain in case a downstream consumer stops reading after exit.
    let deadline = match timeout {
        TimeoutPolicy::Disabled => None,
        TimeoutPolicy::BackendDefault => Instant::now().checked_add(Duration::from_secs(300)),
        TimeoutPolicy::Limit(limit) => Instant::now().checked_add(limit),
    };
    let mut workers = Vec::with_capacity(3);
    let (done, events) = mpsc::channel();
    let start = (|| -> io::Result<()> {
        let missing = || io::Error::other("Missing standard stream pipe");
        let mut stdout = (modes.stdout() == Piped)
            .then(|| host::channel(&io::stdout()))
            .transpose()?;
        let mut stderr = (modes.stderr() == Piped)
            .then(|| host::channel(&io::stderr()))
            .transpose()?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let (Some((_, out)), Some((_, err))) = (&mut stdout, &mut stderr) {
            host::coordinate_shared_pipe(out, err)?;
        }
        if let Some(sink) = stdout.take() {
            let pipe = Pipe::Output(child.take_stdout().ok_or_else(missing)?);
            workers.push(Worker::start(pipe, sink, done.clone())?);
        }
        if let Some(sink) = stderr.take() {
            let pipe = Pipe::Output(child.take_stderr().ok_or_else(missing)?);
            workers.push(Worker::start(pipe, sink, done.clone())?);
        }
        if modes.stdin() == Piped {
            let pipe = Pipe::Input(child.take_stdin().ok_or_else(missing)?);
            workers.push(Worker::start(
                pipe,
                host::channel(&io::stdin())?,
                done.clone(),
            )?);
        }
        Ok(())
    })();
    drop(done);

    let mut result = start
        .map_err(CliError::Stream)
        .and_then(|()| supervise(child, &events));
    if result.is_err() {
        // Close the workload side before joining a blocked pipe reader or writer.
        let _ = child.kill();
    }
    for worker in &mut workers {
        if worker.input {
            worker.interrupt.stop(&worker.thread);
        }
    }
    if result.is_ok()
        && let Err(error) = drain(events, deadline)
    {
        result = Err(CliError::Stream(error));
    }
    if result.is_err() {
        // Wake both writers before joining either one. With 2>&1 they can
        // be waiting for each other as well as the downstream reader.
        for worker in workers.iter_mut().filter(|worker| !worker.input) {
            worker.interrupt.stop(&worker.thread);
        }
    }
    for worker in workers {
        if worker.thread.join().is_err() && result.is_ok() {
            result = Err(CliError::Stream(io::Error::other("Stream worker failed")));
        }
    }
    result
}

fn supervise(
    child: &mut Child,
    events: &Receiver<io::Result<()>>,
) -> Result<ChildCompletion, CliError> {
    // Wake on I/O failure even when a live program is no longer writing.
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        match events.recv_timeout(Duration::from_millis(10)) {
            Ok(result) => result.map_err(CliError::Stream)?,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(child.wait()?),
        }
    }
}

fn drain(events: Receiver<io::Result<()>>, deadline: Option<Instant>) -> io::Result<()> {
    if let Some(deadline) = deadline {
        loop {
            match events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(result) => result?,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        }
    }
    for result in events {
        result?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_approval_releases_input_and_a_fresh_review_leaves_the_payload() {
        let (mut input, mut sender) = io::pipe().unwrap();
        let expired = timed_answer(host::channel(&input).unwrap(), Duration::from_millis(20));
        assert!(matches!(
            expired,
            Err(CliError::Preflight(
                cageforge::PreflightError::ApprovalTimeout
            ))
        ));
        sender.write_all(b"yes\r\npayload\n").unwrap();
        drop(sender);
        assert!(timed_answer(host::channel(&input).unwrap(), Duration::from_secs(5)).unwrap());
        let mut payload = Vec::new();
        input.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"payload\n");
    }
}
