> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge

Run a program in a native sandbox from Rust with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a policy before you write code.

## Run a command

Add [cageforge](https://crates.io/crates/cageforge) to your application with `cargo add cageforge`.
The default features include the [native helpers](https://github.com/m62624/cageforge/blob/main/INSTALL.md#native-helpers).
On Windows, [check setup](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup) first.

Start in the directory with [job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
The command can read the directory. It cannot change the files or use the network.
On Windows, check the path to System32. Use `windows_os_pipes` only if you accept Windows pipe permissions.

```rust,no_run
use cageforge::{Cageforge, RunError};

fn main() -> Result<(), RunError> {
    #[cfg(unix)]
    let search = Cageforge::command("/usr/bin/grep").arg("-n");
    #[cfg(windows)]
    let search = Cageforge::command(r"C:\Windows\System32\findstr.exe")
        .windows_os_pipes()
        .arg("/n");

    let result = search.args(["error", "job.log"]).output()?;
    print!("{}", String::from_utf8_lossy(&result.stdout));
    if !result.status.success() {
        eprintln!("Search exited with {}", result.status);
    }
    Ok(())
}
```

Expect `2:error: missing input`. A search with no matches returns a nonzero status.
An invalid request or a launch failure returns `RunError`.

| Method | Use |
| --- | --- |
| `output()` | Close input and capture up to 1 MiB per output stream. Check `stdout_truncated` and `stderr_truncated`. |
| `status()` | Use the terminal and wait for the exit status. |
| `spawn()` | Manage the pipes and the child. For large results, read both output streams concurrently. |

For a single command, use `.read(path)` for an extra input or `.write(path)` for an output directory.
Create the directory first. Use `.net("example.org:443")` to allow one destination.
On Windows, [check the network and socket requirements](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access) first.

## Reuse a policy

A runtime can start several commands. Each launch has a separate sandbox.
This example checks two commands without starting them.

```rust
use cageforge::{Cageforge, RunError};

fn main() -> Result<(), RunError> {
    let runtime = Cageforge::builder().env("GIT_OPTIONAL_LOCKS", "0").build()?;
    let files = runtime.command("git").arg("ls-files").plan()?;
    let changes = runtime.command("git").args(["diff", "--stat"]).plan()?;
    assert_eq!(files.policy(), changes.policy());
    Ok(())
}
```

Set permissions on the builder. A command from a runtime cannot add new permissions.
For [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml), enable the `config` feature.
Use `Cageforge::from_file("log.toml")?.profile("errors")?` to make the runtime.
The [profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs) shows how to inspect the selected command.

## Unified execution API

Use a launch plan to inspect a request before you start the program.
The following example uses the same log and the terminal.
If a profile requires approval, supply the [host grant](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application).
`None` cannot approve a request.

```rust,no_run
use cageforge::Cageforge;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    let command = Cageforge::command("/usr/bin/wc").args(["-l", "job.log"]);
    #[cfg(windows)]
    let command = Cageforge::command(r"C:\Windows\System32\cmd.exe")
        .windows_os_pipes()
        .args(["/d", "/c", "type", "job.log"]);

    let plan = command.plan()?.terminal();
    println!("Program {:?}", plan.command().command().program());
    let mut child = plan.into_authorized(None)?.launch()?;
    println!("Result {}", child.wait()?);
    Ok(())
}
```

For a custom backend, use [cageforge-backend-api](https://crates.io/crates/cageforge-backend-api).

## How it works

A [runtime](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#one-command-or-a-reusable-policy) holds the permissions you can reuse.
A launch plan pairs those permissions with one command and its streams.
At [launch](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#execution), the native backend checks the request and takes control of the process tree.

## Native helpers

With `embedded-helpers`, the application carries its own executables.
Disable the default features to omit those bytes from your executable.
The downloaded crate still contains the resources.

Use `Cageforge::helpers().resolve()` to check existing files without creating any.
For another source, [select a helper set in Rust](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust) and pass it to the builder.
See the [custom directory example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/helpers.rs)
and the [helper guide](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#managing-helpers)
for downloads, local builds and verification.
