// SPDX-License-Identifier: Apache-2.0

//! A private wakeup descriptor interrupts an idle input or a blocked sink.
//! Never change file status flags shared with the invoking shell.

use rustix::event::{PollFd, PollFlags, poll};
use std::{
    fs::File,
    io,
    os::{
        fd::AsFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    sync::{Arc, Mutex},
    thread::JoinHandle,
};

pub(super) struct Interrupt(Option<io::PipeWriter>);

pub(super) struct Stop {
    interrupt: io::PipeReader,
    stream: File,
    shared_pipe: Option<Arc<Mutex<()>>>,
}

pub(super) fn channel(stream: &impl AsFd) -> io::Result<(Interrupt, Stop)> {
    let (receiver, sender) = io::pipe()?;
    let stream = stream.as_fd().try_clone_to_owned()?;
    Ok((
        Interrupt(Some(sender)),
        Stop {
            interrupt: receiver,
            stream: File::from(stream),
            shared_pipe: None,
        },
    ))
}

pub(super) fn coordinate_shared_pipe(stdout: &mut Stop, stderr: &mut Stop) -> io::Result<()> {
    // With 2>&1 both polls can report the same free slot. Limit the poll
    // and write pair to one writer only for this invocation's shared pipe.
    let a = stdout.stream.metadata()?;
    let b = stderr.stream.metadata()?;
    if a.file_type().is_fifo()
        && b.file_type().is_fifo()
        && a.dev() == b.dev()
        && a.ino() == b.ino()
    {
        let gate = Arc::new(Mutex::new(()));
        stdout.shared_pipe = Some(Arc::clone(&gate));
        stderr.shared_pipe = Some(gate);
    }
    Ok(())
}

impl Interrupt {
    pub(super) fn stop(&mut self, _: &JoinHandle<()>) {
        // Closing the only writer wakes poll even if the caller runs
        // inside a sandbox which disallows socket operations.
        drop(self.0.take());
    }
}

impl Stop {
    fn ready(&self, interest: PollFlags) -> io::Result<bool> {
        let mut fds = [
            PollFd::new(&self.stream, interest),
            PollFd::new(&self.interrupt, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Ok(_) => return Ok(fds[1].revents().is_empty()),
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub(super) fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.ready(PollFlags::IN)? {
            match rustix::io::read(&self.stream, &mut *buffer) {
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                result => return Ok(result?),
            }
        }
        Ok(0)
    }

    pub(super) fn write(&self, mut bytes: &[u8]) -> io::Result<()> {
        // Limit each blocking write after POLLOUT to the platform's PIPE_BUF.
        #[cfg(target_os = "linux")]
        const CHUNK: usize = 4096;
        #[cfg(target_os = "macos")]
        const CHUNK: usize = 512;
        while !bytes.is_empty() {
            let _guard = self
                .shared_pipe
                .as_ref()
                .map(|gate| gate.lock().unwrap_or_else(|e| e.into_inner()));
            if !self.ready(PollFlags::OUT)? {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match rustix::io::write(&self.stream, &bytes[..bytes.len().min(CHUNK)]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => bytes = &bytes[count..],
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_writers_of_the_same_pipe_compete_for_a_single_slot() {
        let (_reader, writer) = io::pipe().unwrap();
        let (_other_reader, other_writer) = io::pipe().unwrap();
        let (_a, mut out) = channel(&writer).unwrap();
        let (_b, mut separate) = channel(&other_writer).unwrap();
        let (_c, mut merged) = channel(&writer.try_clone().unwrap()).unwrap();

        coordinate_shared_pipe(&mut out, &mut separate).unwrap();
        assert!(out.shared_pipe.is_none() && separate.shared_pipe.is_none());
        coordinate_shared_pipe(&mut out, &mut merged).unwrap();
        assert!(Arc::ptr_eq(
            out.shared_pipe.as_ref().unwrap(),
            merged.shared_pipe.as_ref().unwrap()
        ));
    }
}
