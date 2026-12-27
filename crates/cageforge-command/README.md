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

Prepare `git ls-files` and `git status` with the same settings.
[`without_stdin`](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#stdiospec) closes input and keeps the output settings.
[`with_argv`](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#commandrequest) changes only the program and its arguments.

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

Both commands have a 30-second timeout. [Run a command in a sandbox](https://docs.rs/cageforge/latest/cageforge/#run-a-command) to apply access rules.
