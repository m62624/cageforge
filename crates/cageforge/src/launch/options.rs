// SPDX-License-Identifier: Apache-2.0

//! A command can override invocation parameters without acquiring a new
//! session version. Resolve these values before checking or signing the plan.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use super::{Command, LaunchPlan};
use crate::{
    EffectiveSandbox, RunError, RuntimeInputError, StdioMode, StdioSpec, TimeoutPolicy,
    resolve_lexical_path,
};

#[derive(Default)]
pub(crate) struct Options {
    pub cwd: Option<PathBuf>,
    pub env: Vec<(OsString, Option<OsString>)>,
    pub streams: Streams,
    pub timeout: Option<TimeoutPolicy>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Streams {
    pub stdin: Option<StdioMode>,
    pub stdout: Option<StdioMode>,
    pub stderr: Option<StdioMode>,
}

impl Command {
    /// Set the working directory for this process. A relative path uses the
    /// fixed sandbox base. This setting grants no filesystem access.
    pub fn current_dir(mut self, path: impl AsRef<Path>) -> Self {
        self.options.cwd = Some(path.as_ref().to_owned());
        self
    }

    /// Set a variable for this command within the owner's limits.
    pub fn env(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.options.env.push((name.into(), Some(value.into())));
        self
    }

    /// Remove a variable for this command. The last operation on a name wins.
    pub fn env_remove(mut self, name: impl Into<OsString>) -> Self {
        self.options.env.push((name.into(), None));
        self
    }

    /// Set standard input before launch or approval.
    pub fn stdin(mut self, mode: StdioMode) -> Self {
        self.options.streams.stdin = Some(mode);
        self
    }

    /// Set standard output before launch or approval.
    pub fn stdout(mut self, mode: StdioMode) -> Self {
        self.options.streams.stdout = Some(mode);
        self
    }

    /// Set standard error before launch or approval.
    pub fn stderr(mut self, mode: StdioMode) -> Self {
        self.options.streams.stderr = Some(mode);
        self
    }

    /// Limit this process tree to a positive number of whole milliseconds.
    pub fn timeout(self, duration: Duration) -> Self {
        self.timeout_policy(TimeoutPolicy::Limit(duration))
    }

    /// Replace the template time limit. This does not change approval deadlines.
    pub fn timeout_policy(mut self, policy: TimeoutPolicy) -> Self {
        self.options.timeout = Some(policy);
        self
    }
}

impl LaunchPlan {
    fn resolve_directory(&mut self) -> Result<(), RunError> {
        if let Some(path) = self.command.working_directory().filter(|p| p.is_relative()) {
            let [base] = self.runtime.0.context.workspace_roots() else {
                return Err(RunError::MissingBase);
            };
            let absolute = resolve_lexical_path(base, path).map_err(RuntimeInputError::from)?;
            self.command = self.command.clone().with_working_directory(absolute)?;
        }
        Ok(())
    }

    pub(super) fn configure(mut self, options: Options) -> Result<Self, RunError> {
        if let Some(path) = options.cwd {
            self.command = self.command.with_working_directory(path)?;
        }
        if !options.env.is_empty() {
            let mut env = self.command.environment().clone();
            for (name, value) in options.env {
                env = match value {
                    Some(value) => env.with_var(name, value)?,
                    None => env.without_var(name)?,
                };
            }
            self.command = self.command.with_environment(env);
        }
        let stdio = self.streams.override_modes(self.command.stdio());
        self.command = self.command.with_stdio(stdio);
        if let Some(timeout) = options.timeout {
            self.command = self.command.with_timeout_policy(timeout);
        }

        // Check the final invocation, including template assignments that were
        // not replaced or removed by the caller.
        check_timeout(self.command.timeout_policy())?;
        self.runtime
            .0
            .ceiling
            .check_environment(self.command.environment())
            .map_err(RuntimeInputError::from)?;
        self.resolve_directory()?;
        Ok(self)
    }

    pub(crate) fn capture(mut self) -> Result<Self, RunError> {
        let captured = StdioSpec::captured();
        if self.streams.override_modes(captured) != captured {
            return Err(RunError::IncompatibleStreams);
        }
        self.command = self.command.with_stdio(captured);
        Ok(self)
    }

    pub(crate) fn for_status(mut self) -> Result<Self, RunError> {
        let stdio = self.streams.override_modes(self.terminal_streams());
        if [stdio.stdin(), stdio.stdout(), stdio.stderr()].contains(&StdioMode::Pipe) {
            return Err(RunError::IncompatibleStreams);
        }
        self.command = self.command.with_stdio(stdio);
        Ok(self)
    }

    pub(super) fn terminal_streams(&self) -> StdioSpec {
        let streams = StdioSpec::inherited();
        let closed_input = match self.streams.stdin {
            Some(mode) => mode == StdioMode::Null,
            None => self.runtime.0.closed_input,
        };
        if closed_input {
            streams.with_stdin(StdioMode::Null)
        } else {
            streams
        }
    }

    pub(super) fn effective(&self) -> Result<EffectiveSandbox, RunError> {
        self.effective_for(&self.runtime)
    }

    pub(super) fn effective_for(
        &self,
        runtime: &crate::Sandbox,
    ) -> Result<EffectiveSandbox, RunError> {
        let effective = runtime.0.for_environment(self.command.environment())?;
        // A cached backend can serve different sessions. Carry the meter on
        // the command, including isolated approvals and adapter handoffs.
        if let Some(session) = &self.session {
            let scope = session.upgrade().ok_or(RunError::SessionClosed)?;
            return Ok(effective.with_network_meter(scope.network_meter()));
        }
        Ok(effective)
    }
}

impl Streams {
    fn override_modes(self, base: StdioSpec) -> StdioSpec {
        StdioSpec::new(
            self.stdin.unwrap_or_else(|| base.stdin()),
            self.stdout.unwrap_or_else(|| base.stdout()),
            self.stderr.unwrap_or_else(|| base.stderr()),
        )
    }
}

fn check_timeout(timeout: TimeoutPolicy) -> Result<(), RunError> {
    if let TimeoutPolicy::Limit(duration) = timeout
        && (duration.is_zero()
            || !duration.subsec_nanos().is_multiple_of(1_000_000)
            || u64::try_from(duration.as_millis()).is_err()
            || std::time::Instant::now().checked_add(duration).is_none())
    {
        return Err(RunError::InvalidTimeout);
    }
    Ok(())
}
