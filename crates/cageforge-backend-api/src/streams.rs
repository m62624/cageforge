// SPDX-License-Identifier: Apache-2.0

//! Detachable pipes for callers that share a child across threads.

use std::io::{Read, Write};
use std::sync::Mutex;

use crate::{ProcessAccessError, SandboxChild};

/// Standard streams detached from one child. Blocking I/O holds no mutex
/// and does not prevent another thread from terminating the child.
/// Each pipe accepts one operation at a time.
pub struct ChildStreams {
    stdin: Pipe<Box<dyn Write + Send>>,
    stdout: Pipe<Box<dyn Read + Send>>,
    stderr: Pipe<Box<dyn Read + Send>>,
}

struct Pipe<T>(Mutex<State<T>>);

enum State<T> {
    Ready(T),
    Busy,
    Closed,
}

impl ChildStreams {
    /// Transfers all detachable streams out of the child. Missing or
    /// inherited streams remain unavailable.
    pub fn take(child: &mut (impl SandboxChild + ?Sized)) -> Self {
        Self {
            stdin: Pipe::new(child.take_stdin()),
            stdout: Pipe::new(child.take_stdout()),
            stderr: Pipe::new(child.take_stderr()),
        }
    }

    /// Returns whether stdin is currently available for a write.
    pub fn has_stdin(&self) -> Result<bool, ProcessAccessError> {
        self.stdin.available()
    }

    /// Returns whether stdout is currently available for a read.
    pub fn has_stdout(&self) -> Result<bool, ProcessAccessError> {
        self.stdout.available()
    }

    /// Returns whether stderr is currently available for a read.
    pub fn has_stderr(&self) -> Result<bool, ProcessAccessError> {
        self.stderr.available()
    }

    /// Writes once and returns the number of bytes accepted.
    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, ProcessAccessError> {
        self.stdin.with_stream(|stream| {
            stream
                .write(data)
                .map_err(|source| ProcessAccessError::WriteFailed { source })
        })
    }

    /// Writes the complete buffer in one exclusive operation.
    pub fn write_all_stdin(&self, data: &[u8]) -> Result<(), ProcessAccessError> {
        self.stdin.with_stream(|stream| {
            stream
                .write_all(data)
                .map_err(|source| ProcessAccessError::WriteFailed { source })
        })
    }

    /// Reads stdout into the supplied buffer.
    pub fn read_stdout(&self, buffer: &mut [u8]) -> Result<usize, ProcessAccessError> {
        self.stdout.with_stream(|stream| {
            stream
                .read(buffer)
                .map_err(|source| ProcessAccessError::ReadFailed { source })
        })
    }

    /// Reads stderr into the supplied buffer.
    pub fn read_stderr(&self, buffer: &mut [u8]) -> Result<usize, ProcessAccessError> {
        self.stderr.with_stream(|stream| {
            stream
                .read(buffer)
                .map_err(|source| ProcessAccessError::ReadFailed { source })
        })
    }

    /// Closes stdin after any current write returns. Later writes fail.
    pub fn close_stdin(&self) {
        self.stdin.close();
    }

    /// Stops new I/O and releases each pipe after its current operation.
    /// Terminate the child separately to interrupt blocked pipe operations.
    pub fn close(&self) {
        self.stdin.close();
        self.stdout.close();
        self.stderr.close();
    }
}

impl<T> Pipe<T> {
    fn new(stream: Option<T>) -> Self {
        Self(Mutex::new(stream.map_or(State::Closed, State::Ready)))
    }

    fn available(&self) -> Result<bool, ProcessAccessError> {
        let state = self
            .0
            .lock()
            .map_err(|_| ProcessAccessError::StreamStateUnavailable)?;
        Ok(matches!(*state, State::Ready(_)))
    }

    fn with_stream<R>(
        &self,
        operation: impl FnOnce(&mut T) -> Result<R, ProcessAccessError>,
    ) -> Result<R, ProcessAccessError> {
        let mut stream = {
            let mut state = self
                .0
                .lock()
                .map_err(|_| ProcessAccessError::StreamStateUnavailable)?;
            match std::mem::replace(&mut *state, State::Busy) {
                State::Ready(stream) => stream,
                unavailable => {
                    *state = unavailable;
                    return Err(ProcessAccessError::StreamUnavailable);
                }
            }
        };
        let result = operation(&mut stream);
        let mut state = self
            .0
            .lock()
            .map_err(|_| ProcessAccessError::StreamStateUnavailable)?;
        // A concurrent close has priority over restoring the detached endpoint.
        if matches!(*state, State::Busy) {
            *state = State::Ready(stream);
        }
        result
    }

    fn close(&self) {
        let previous = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *state, State::Closed)
        };
        drop(previous);
    }
}
