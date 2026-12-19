// SPDX-License-Identifier: Apache-2.0

//! Concurrent access to a dynamically dispatched sandbox child.

use std::process::ExitStatus;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::{ChildStreams, LaunchWarning, SandboxChild, SandboxExecutionError};

/// A child that supports concurrent waits, termination and pipe I/O.
/// Share it with `Arc`. Waiting polls the backend so a second thread can
/// terminate the child even when the backend needs exclusive access.
pub struct SharedChild {
    id: u32,
    warnings: Box<[LaunchWarning]>,
    streams: ChildStreams,
    control: Mutex<Option<Control>>,
    available: Condvar,
}

// The slot is empty only while a lease owns the child. No backend method,
// pipe operation or diagnostic callback runs under the slot mutex.
struct Lease<'a> {
    owner: &'a SharedChild,
    control: Option<Control>,
}

struct Control {
    child: Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>,
    completed: Option<ChildCompletion>,
}

/// The first confirmed terminal result of a shared child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildCompletion {
    /// The backend reported a native exit status.
    Exited(ExitStatus),
    /// A successful explicit kill confirmed termination without an exit status.
    Terminated,
}

impl SharedChild {
    /// Takes ownership of a child returned by [`crate::DynSandbox`].
    pub fn new(mut child: Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>) -> Self {
        Self {
            id: child.id(),
            warnings: child.warnings().into(),
            streams: ChildStreams::take(child.as_mut()),
            control: Mutex::new(Some(Control {
                child,
                completed: None,
            })),
            available: Condvar::new(),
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

    /// Checks for exit. Concurrent control operations run one at a time.
    pub fn try_wait(&self) -> Result<Option<ChildCompletion>, SandboxExecutionError> {
        self.with_control(|control| {
            if control.completed.is_none() {
                control.completed = control.child.try_wait()?.map(ChildCompletion::Exited);
            }
            Ok(control.completed)
        })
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
        self.with_control(|control| {
            if control.completed.is_none() {
                control.child.kill()?;
                control.completed = Some(ChildCompletion::Terminated);
            }
            Ok(())
        })
    }

    fn with_control<T>(&self, run: impl FnOnce(&mut Control) -> T) -> T {
        let control = {
            let slot = self
                .control
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.available
                .wait_while(slot, |held| held.is_none())
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        };
        let mut lease = Lease {
            owner: self,
            control,
        };
        run(lease.control.as_mut().expect("wait returned with a child"))
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        *self
            .owner
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.control.take();
        self.owner.available.notify_one();
    }
}

impl ChildCompletion {
    /// Returns the numeric exit code when the backend supplied one.
    pub fn code(self) -> Option<i32> {
        match self {
            Self::Exited(status) => status.code(),
            Self::Terminated => None,
        }
    }
}
