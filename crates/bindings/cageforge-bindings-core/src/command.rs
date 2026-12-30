// SPDX-License-Identifier: Apache-2.0

//! Map managed command snapshots to the public host API. An explicit
//! command owns its environment and streams. A template inherits defaults.

use super::{Owner, Runtime};
use cageforge::{Child, LaunchPlan, RunError, StdioMode, StdioSpec, TraceJournal};
use std::path::PathBuf;

#[derive(Clone, Default)]
pub struct CommandOptions {
    pub argv: Vec<String>,
    pub native_argv: Option<Vec<std::ffi::OsString>>,
    pub command: Option<cageforge::CommandRequest>,
    pub base: Option<cageforge::EnvironmentBase>,
    pub filters: Vec<(String, cageforge::EnvironmentFilterAction)>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, Option<String>)>,
    pub stdin: Option<cageforge::StdioMode>,
    pub stdout: Option<cageforge::StdioMode>,
    pub stderr: Option<cageforge::StdioMode>,
    pub timeout: Option<cageforge::TimeoutPolicy>,
}

/// A managed command pairs its stream contract with the corresponding
/// result. The language adapter retains the command for error reporting.
pub struct Operation<T> {
    streams: fn(&Runtime, &mut CommandOptions) -> Result<(), RunError>,
    finish: fn(Child) -> Result<T, RunError>,
}

pub const SPAWN: Operation<Child> = Operation {
    streams: |_, _| Ok(()),
    finish: Ok,
};

pub const OUTPUT: Operation<cageforge::Output> = Operation {
    streams: |_, options| {
        if options.stdin.is_some_and(|mode| mode != StdioMode::Null)
            || options.stdout.is_some_and(|mode| mode != StdioMode::Pipe)
            || options.stderr.is_some_and(|mode| mode != StdioMode::Pipe)
        {
            return Err(RunError::IncompatibleStreams);
        }
        options.stdin = Some(StdioMode::Null);
        options.stdout = Some(StdioMode::Pipe);
        options.stderr = Some(StdioMode::Pipe);
        Ok(())
    },
    finish: cageforge::Output::capture,
};

pub const STATUS: Operation<(cageforge::ChildCompletion, Vec<cageforge::LaunchWarning>)> =
    Operation {
        streams: |runtime, options| {
            if [options.stdin, options.stdout, options.stderr].contains(&Some(StdioMode::Pipe)) {
                return Err(RunError::IncompatibleStreams);
            }
            options.stdin.get_or_insert(if runtime.closed_input {
                StdioMode::Null
            } else {
                StdioMode::Inherit
            });
            options.stdout.get_or_insert(StdioMode::Inherit);
            options.stderr.get_or_insert(StdioMode::Inherit);
            Ok(())
        },
        finish: |mut child| {
            let warnings = child.warnings().to_vec();
            Ok((child.wait()?, warnings))
        },
    };

impl<T> Operation<T> {
    pub fn plan(
        &self,
        runtime: &Runtime,
        mut options: CommandOptions,
    ) -> Result<LaunchPlan, RunError> {
        (self.streams)(runtime, &mut options)?;
        runtime.plan(options)
    }

    pub fn run(self, plan: LaunchPlan, journal: Option<TraceJournal>) -> Result<T, RunError> {
        let launch = plan.into_authorized()?;
        let child = match journal {
            Some(journal) => launch.launch_with_journal(journal)?,
            None => launch.launch()?,
        };
        (self.finish)(child)
    }
}

impl Runtime {
    pub fn plan(&self, mut options: CommandOptions) -> Result<LaunchPlan, RunError> {
        let argv = options.native_argv.take().unwrap_or_else(|| {
            std::mem::take(&mut options.argv)
                .into_iter()
                .map(Into::into)
                .collect()
        });
        let mut command = if let Some(command) = options.command.take() {
            command
        } else if let Some(base) = options.base {
            let mut env = match base {
                cageforge::EnvironmentBase::All => cageforge::EnvironmentSpec::inherit_all(),
                cageforge::EnvironmentBase::Core => cageforge::EnvironmentSpec::inherit_core(),
                cageforge::EnvironmentBase::None => cageforge::EnvironmentSpec::empty(),
            };
            for (pattern, action) in options.filters {
                env = env.with_filter(pattern, action)?;
            }
            cageforge::CommandRequest::from_argv(argv)?.with_environment(env)
        } else {
            let mut argv = argv.into_iter();
            let builder = match (&self.owner, argv.next()) {
                (Owner::Session(s), Some(program)) => s.command(program),
                (Owner::Session(s), None) => s.template_command()?,
                (Owner::Sandbox(s), Some(program)) => s.one_shot().command(program),
                (Owner::Sandbox(s), None) => s.one_shot().template_command()?,
            };
            let mut builder = builder.args(argv);
            if let Some(path) = options.cwd {
                builder = builder.current_dir(path);
            }
            for (name, value) in options.env {
                builder = match value {
                    Some(value) => builder.env(name, value),
                    None => builder.env_remove(name),
                };
            }
            if let Some(input) = options.stdin {
                builder = builder.stdin(input);
            }
            if let Some(output) = options.stdout {
                builder = builder.stdout(output);
            }
            if let Some(error) = options.stderr {
                builder = builder.stderr(error);
            }
            if let Some(timeout) = options.timeout {
                builder = builder.timeout_policy(timeout);
            }
            return builder.plan();
        };
        if let Some(path) = options.cwd {
            command = command.with_working_directory(path)?;
        }
        let mut env = command.environment().clone();
        for (name, value) in options.env {
            env = match value {
                Some(value) => env.with_var(name, value)?,
                None => env.without_var(name)?,
            };
        }
        let stdio = command.stdio();
        command = command.with_environment(env).with_stdio(StdioSpec::new(
            options.stdin.unwrap_or(stdio.stdin()),
            options.stdout.unwrap_or(stdio.stdout()),
            options.stderr.unwrap_or(stdio.stderr()),
        ));
        if let Some(timeout) = options.timeout {
            command = command.with_timeout_policy(timeout);
        }
        match &self.owner {
            Owner::Session(s) => s.plan(&command),
            Owner::Sandbox(s) => s.one_shot().plan(&command),
        }
    }
}
