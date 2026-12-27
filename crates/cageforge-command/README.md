> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-command

Build a command for [Cageforge](https://github.com/m62624/cageforge) without starting a process.
To set options for a command in a session, use the [Rust facade](https://docs.rs/cageforge/latest/cageforge/#set-options-for-one-command).

## Keep arguments separate

Use one item for each argument. A file name with spaces stays in one item.

```rust
use cageforge_command::{CommandError, CommandRequest};

fn main() -> Result<(), CommandError> {
    let request = CommandRequest::from_argv(["git", "diff", "--", "release notes.md"])?;
    assert_eq!(request.command().args()[2], "release notes.md");
    Ok(())
}
```

## Reuse execution settings

Show the output in the terminal. Close the child's input so that it cannot read a prompt.
Set a limit of 30 seconds for each command.

```rust
use cageforge_command::{CommandError, CommandRequest, EnvironmentSpec, StdioMode, StdioSpec};
use std::time::Duration;

fn main() -> Result<(), CommandError> {
    let list = CommandRequest::from_argv(["git", "ls-files"])?
        .with_environment(EnvironmentSpec::inherit_core().with_var("GIT_OPTIONAL_LOCKS", "0")?)
        .with_stdio(StdioSpec::inherited())
        .without_stdin()
        .with_timeout(Duration::from_secs(30));
    let status = list.with_argv(["git", "status", "--short"])?;

    assert_eq!(status.stdio().stdin(), StdioMode::Null);
    assert_eq!(status.timeout_policy(), list.timeout_policy());
    Ok(())
}
```

## How it works

[`with_argv`](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#commandrequest) replaces the program and arguments.
It keeps the working directory, environment, streams and timeout.
[`without_stdin`](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#stdiospec) disconnects input and keeps both output streams.
The constructor checks the values. The backend checks access when you [run the command](https://docs.rs/cageforge/latest/cageforge/#run-a-command).
