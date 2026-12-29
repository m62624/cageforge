// SPDX-License-Identifier: Apache-2.0

//! The final command-intent value passed from builders to an execution
//! adapter.
//!
//! [`crate::CommandRequest`] intentionally contains no sandbox policy value or
//! process handle. Policy composition and native process ownership happen in
//! adjacent layers.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::command::contains_nul;
use crate::{CommandError, CommandSpec, EnvironmentSpec, StdioMode, StdioSpec};
use cageforge_path::contains_parent_traversal;

/// A complete portable request to execute one command.
///
/// This type describes execution intent only. It does not contain a sandbox
/// policy because policy is a separate Cageforge concern and will be composed
/// by the backend API. It also does not expose PTY handles, inherited file
/// descriptors, process ids, or OS-specific user/token settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    command: Arc<CommandSpec>,
    working_directory: Option<Arc<Path>>,
    environment: EnvironmentSpec,
    stdio: StdioSpec,
    timeout: TimeoutPolicy,
}

/// Timeout intent for one command request.
///
/// The three variants preserve the distinction used by the execution
/// boundary: use the backend's configured default, impose an explicit limit,
/// or run without an automatic timeout. Cancellation is a separate lifecycle
/// concern and may still terminate a command in any variant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TimeoutPolicy {
    /// Use the default timeout selected by the backend or resolved profile.
    #[default]
    BackendDefault,
    /// Terminate the command after the given duration.
    Limit(Duration),
    /// Do not apply an automatic timeout.
    Disabled,
}

impl CommandRequest {
    /// Create a request with captured output, null input and the core environment.
    /// Cloning a request shares its immutable arguments, directory and environment.
    /// Replacing a field leaves earlier plans unchanged.
    pub fn new(command: CommandSpec) -> Self {
        Self {
            command: Arc::new(command),
            working_directory: None,
            environment: EnvironmentSpec::default(),
            stdio: StdioSpec::default(),
            timeout: TimeoutPolicy::default(),
        }
    }

    /// Builds a request from an executable followed by its arguments.
    /// Empty arguments are preserved. No shell parsing takes place.
    pub fn from_argv<I, S>(argv: I) -> Result<Self, CommandError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        command_from_argv(argv).map(Self::new)
    }

    /// Replaces the executable and arguments. Keeps the working directory,
    /// environment, stream routing and timeout of this request.
    pub fn with_argv<I, S>(&self, argv: I) -> Result<Self, CommandError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Ok(Self {
            command: Arc::new(command_from_argv(argv)?),
            working_directory: self.working_directory.clone(),
            environment: self.environment.clone(),
            stdio: self.stdio,
            timeout: self.timeout,
        })
    }

    /// Sets the working directory.
    ///
    /// The path is kept in the caller's native representation. Relative paths
    /// are resolved by the backend, but lexical parent traversal is rejected
    /// here so a request cannot escape its later execution context by using
    /// parent components.
    pub fn with_working_directory(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, CommandError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(CommandError::EmptyWorkingDirectory);
        }
        if contains_nul(path.as_os_str()) {
            return Err(CommandError::WorkingDirectoryContainsNul);
        }
        if contains_parent_traversal(&path) {
            return Err(CommandError::WorkingDirectoryParentTraversal { path });
        }
        self.working_directory = Some(path.into());
        Ok(self)
    }

    /// Removes an explicitly configured working directory.
    pub fn without_working_directory(mut self) -> Self {
        self.working_directory = None;
        self
    }

    /// Replaces the environment construction rules.
    pub fn with_environment(mut self, environment: EnvironmentSpec) -> Self {
        self.environment = environment;
        self
    }

    /// Replaces standard stream routing.
    pub fn with_stdio(mut self, stdio: StdioSpec) -> Self {
        self.stdio = stdio;
        self
    }

    /// Connects the child's standard input to the null device. Reads return EOF.
    ///
    /// New requests already use null stdin. Call this after selecting inherited
    /// streams or loading a profile if the child must not read host input through
    /// stdin. This leaves stdout and stderr unchanged. [`Self::with_argv`]
    /// keeps the setting. A later [`Self::with_stdio`] replaces all three modes.
    ///
    /// ```
    /// use cageforge_command::{CommandRequest, StdioMode, StdioSpec};
    ///
    /// let request = CommandRequest::from_argv(["build"])?
    ///     .with_stdio(StdioSpec::inherited())
    ///     .without_stdin();
    /// assert_eq!(request.stdio().stdin(), StdioMode::Null);
    /// assert_eq!(request.stdio().stdout(), StdioMode::Inherit);
    /// assert_eq!(request.stdio().stderr(), StdioMode::Inherit);
    /// # Ok::<(), cageforge_command::CommandError>(())
    /// ```
    #[must_use]
    pub fn without_stdin(mut self) -> Self {
        self.stdio = self.stdio.with_stdin(StdioMode::Null);
        self
    }

    /// Sets an explicit maximum execution duration.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = TimeoutPolicy::Limit(timeout);
        self
    }

    /// Replaces the timeout intent with an explicit policy.
    pub fn with_timeout_policy(mut self, timeout: TimeoutPolicy) -> Self {
        self.timeout = timeout;
        self
    }

    /// Uses the timeout selected by the backend or resolved profile.
    pub fn use_backend_timeout(mut self) -> Self {
        self.timeout = TimeoutPolicy::BackendDefault;
        self
    }

    /// Disables the automatic timeout while leaving cancellation available to
    /// the execution lifecycle.
    pub fn disable_timeout(mut self) -> Self {
        self.timeout = TimeoutPolicy::Disabled;
        self
    }

    /// Returns the command line.
    pub fn command(&self) -> &CommandSpec {
        &self.command
    }

    /// Returns the optional working directory.
    pub fn working_directory(&self) -> Option<&Path> {
        self.working_directory.as_deref()
    }

    /// Returns environment construction rules.
    pub fn environment(&self) -> &EnvironmentSpec {
        &self.environment
    }

    /// Returns standard stream routing.
    pub fn stdio(&self) -> StdioSpec {
        self.stdio
    }

    /// Returns the timeout intent.
    pub fn timeout_policy(&self) -> TimeoutPolicy {
        self.timeout
    }
}

fn command_from_argv<I, S>(argv: I) -> Result<CommandSpec, CommandError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut parts = argv.into_iter();
    CommandSpec::new(parts.next().ok_or(CommandError::EmptyProgram)?)?.with_args(parts)
}
