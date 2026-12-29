// SPDX-License-Identifier: Apache-2.0

//! Concurrent access to a dynamically dispatched sandbox child.

use std::fmt;
use std::process::ExitStatus;
use std::sync::{Condvar, Mutex, OnceLock, TryLockError};
use std::time::Duration;

use crate::{ChildStreams, LaunchWarning, SandboxChild, SandboxExecutionError};

// The slot is empty only while a lease owns the child. No backend method,
// pipe operation or diagnostic callback runs under the slot mutex.
struct Lease<'a> {
    owner: &'a SharedChild,
    control: Option<Control>,
}

/// A child that supports concurrent waits, termination and pipe I/O.
/// Share it with `Arc`. Waiting polls the backend so a second thread can
/// terminate the child even when the backend needs exclusive access.
pub struct SharedChild {
    id: u32,
    warnings: Box<[LaunchWarning]>,
    streams: ChildStreams,
    control: Mutex<Slot>,
    available: Condvar,
    completed: OnceLock<ChildCompletion>,
}

struct Slot {
    child: Option<Control>,
    waiting_kills: usize,
}

struct Control {
    child: Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>,
    kill_confirmed: bool,
}

/// The first confirmed completion of a command and its process tree.
/// A wait or cleanup error is never a completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildCompletion {
    /// The backend reported a native status, including nonzero exits and signals.
    Exited(ExitStatus),
    /// A successful explicit kill confirmed termination without an exit status.
    Terminated,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.owner
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .child = self.control.take();
        self.owner.available.notify_one();
    }
}

impl SharedChild {
    /// Takes ownership of a child returned by [`crate::Backend`].
    pub fn new(mut child: Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>) -> Self {
        Self {
            id: child.id(),
            warnings: child.warnings().into(),
            streams: ChildStreams::take(child.as_mut()),
            control: Mutex::new(Slot {
                child: Some(Control {
                    child,
                    kill_confirmed: false,
                }),
                waiting_kills: 0,
            }),
            available: Condvar::new(),
            completed: OnceLock::new(),
        }
    }

    /// Returns the identifier recorded at launch.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Returns launch warnings in reporting order.
    pub fn warnings(&self) -> &[LaunchWarning] {
        &self.warnings
    }

    /// Returns the independently synchronized standard streams.
    pub fn streams(&self) -> &ChildStreams {
        &self.streams
    }

    /// Checks for exit without waiting for another poll or kill. While that
    /// operation is pending, returns the last confirmed result or `None`.
    pub fn try_wait(&self) -> Result<Option<ChildCompletion>, SandboxExecutionError> {
        if let Some(&completion) = self.completed.get() {
            return Ok(Some(completion));
        }
        let child = {
            let mut slot = match self.control.try_lock() {
                Ok(slot) => slot,
                Err(TryLockError::Poisoned(error)) => error.into_inner(),
                Err(TryLockError::WouldBlock) => return Ok(self.completed.get().copied()),
            };
            // A busy poller must not keep taking the child from a waiting kill.
            if slot.waiting_kills != 0 {
                return Ok(self.completed.get().copied());
            }
            slot.child.take()
        };
        if let Some(child) = child {
            self.with_control(child, |control| {
                // The session may already have observed an exit or command
                // timeout before an outer shared handle asked to stop it.
                // A nested handle can still be busy publishing that result.
                control.child.try_wait()
            })?;
        }
        Ok(self.completed.get().copied())
    }

    /// Poll once at zero. An expired wait leaves the command and its deadline unchanged.
    pub fn wait_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<ChildCompletion>, SandboxExecutionError> {
        crate::execution::wait_for(timeout, Duration::from_millis(5), || self.try_wait())
    }

    /// Waits for exit or termination without monopolizing the child.
    pub fn wait(&self) -> Result<ChildCompletion, SandboxExecutionError> {
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Confirms termination once. A failed operation can be retried.
    pub fn kill(&self) -> Result<(), SandboxExecutionError> {
        let child = {
            let mut slot = self
                .control
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.waiting_kills += 1;
            slot = self
                .available
                .wait_while(slot, |held| held.child.is_none())
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.waiting_kills -= 1;
            slot.child.take().expect("wait returned with a child")
        };
        self.with_control(child, |control| {
            if !control.kill_confirmed {
                control.child.kill()?;
                control.kill_confirmed = true;
            }
            Ok(None)
        })
    }

    fn with_control(
        &self,
        child: Control,
        run: impl FnOnce(&mut Control) -> Result<Option<ChildCompletion>, SandboxExecutionError>,
    ) -> Result<(), SandboxExecutionError> {
        let mut lease = Lease {
            owner: self,
            control: Some(child),
        };
        // Another operation may have finished just before we took the slot.
        if self.completed.get().is_none()
            && let Some(result) = run(lease.control.as_mut().expect("lease owns a child"))?
        {
            self.completed.set(result).expect("exclusive lease");
        }
        Ok(())
    }
}

impl ChildCompletion {
    /// True only when the program exited successfully.
    pub fn success(self) -> bool {
        matches!(self, Self::Exited(status) if status.success())
    }

    /// Returns the Unix termination signal, when one was reported.
    /// Windows and confirmed stops without a native status return `None`.
    pub fn signal(self) -> Option<i32> {
        #[cfg(unix)]
        if let Self::Exited(status) = self {
            use std::os::unix::process::ExitStatusExt;
            return status.signal();
        }
        None
    }

    /// Returns the numeric exit code when the backend supplied one.
    pub fn code(self) -> Option<i32> {
        match self {
            Self::Exited(status) => status.code(),
            Self::Terminated => None,
        }
    }
}

impl fmt::Display for ChildCompletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(status) => status.fmt(f),
            Self::Terminated => f.write_str("terminated"),
        }
    }
}
