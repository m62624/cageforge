> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge

Run a program in a native sandbox from Rust with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a policy before you write code.

## Run a command

Add [cageforge](https://crates.io/crates/cageforge) to your application with `cargo add cageforge`.
The default features include the [native helpers](https://github.com/m62624/cageforge/blob/main/INSTALL.md#native-helpers).
For the Windows ACL backend, [check setup](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup) first.

Start in the directory with [job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
The command can read the directory. It cannot change the files or use the network.
On Windows, check the path to System32. Use `windows_os_pipes` only if you accept Windows pipe permissions.

Use a `Session` for commands that share a policy. Each command has its own process tree and streams.

```rust,no_run
use cageforge::{RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let builder = Sandbox::builder();
    #[cfg(windows)]
    let builder = builder.windows_os_pipes();
    let sandbox = builder.build()?;
    let session = sandbox.start()?;
    #[cfg(windows)]
    let (tool, flag) = (r"C:\Windows\System32\findstr.exe", "/n");
    #[cfg(not(windows))]
    let (tool, flag) = ("/usr/bin/grep", "-n");

    for term in ["error", "stop"] {
        let result = session.command(tool).args([flag, term, "job.log"]).output()?;
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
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

## Run one command

Use `OneShot` for a single command. It can run while a session is open.

```rust,no_run
use cageforge::{RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let builder = Sandbox::builder();
    #[cfg(windows)]
    let builder = builder.windows_os_pipes();
    let sandbox = builder.build()?;
    #[cfg(windows)]
    let tool = r"C:\Windows\System32\findstr.exe";
    #[cfg(not(windows))]
    let tool = "/usr/bin/grep";
    let result = sandbox.one_shot().command(tool).args(["error", "job.log"]).output()?;
    assert!(result.status.success());
    Ok(())
}
```

The default `SystemAccess::Standard` includes system tools and libraries.
Use `Minimal` for fewer paths or `Custom` to select all paths yourself.
Add a read path with `.system_read(path)` in any mode.
With the `config` feature, use `Preset::configured_toml` to export a preset with these settings.
On Windows, `.windows_backend(WindowsBackendMode::Auto)` selects MXC when available.
ACL and the MXC proxy require setup. Each engine rejects unsupported policies before launch.

With `config`, load [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml) on Windows.
Use `mxc-proxy` for a direct client or `acl-proxy` if a child needs the proxy.

```rust,no_run
# #[cfg(all(target_os = "windows", feature = "config"))]
# fn run() -> Result<(), Box<dyn std::error::Error>> {
let sandbox = cageforge::Cageforge::from_file("network.toml")?.profile("mxc-proxy")?;
let session = sandbox.start()?;
let curl = cageforge::windows_runtime_roots()[0].join("curl.exe");
let result = session.command(curl).args(["-q", "-fsS", "http://127.0.0.1:8080/probe"]).output()?;
session.shutdown()?;
assert!(result.status.success());
# Ok(())
# }
```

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

A [sandbox configuration](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#one-command-or-a-reusable-policy) holds the permissions you can reuse.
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
