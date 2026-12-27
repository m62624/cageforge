> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge

Run a program in a native sandbox from Rust with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a policy before you write code.

## Run a command

Add [cageforge](https://crates.io/crates/cageforge) to your application with `cargo add cageforge`.
The default features include the [native helpers](https://github.com/m62624/cageforge/blob/main/INSTALL.md#native-helpers).
On Linux, only [offline Unix socket grants](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets) need Landlock `RESOLVE_UNIX`. Check support with `cageforge-cli doctor`.
On Windows, [check setup](https://docs.rs/cageforge/latest/cageforge/#check-windows-setup) before you use ACL or MXC Proxy.

Start in the directory with [job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
The command can read the directory. It cannot change the files or use the network.
For the Windows examples, check the path to System32. Use `windows_os_pipes` only if you accept Windows pipe permissions.

Use a `Session` for commands that share a policy. Call `search_log()` to run both searches. Each command has its own process tree and streams.

### Session on Linux and macOS

```rust,no_run
#[cfg(unix)]
fn search_log() -> Result<(), cageforge::RunError> {
    use cageforge::{Access, Sandbox};

    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let session = sandbox.start()?;
    for term in ["error", "stop"] {
        let result = session
            .command("/usr/bin/grep")
            .args(["-n", term, "job.log"])
            .output()?;
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
    Ok(())
}
```

### Session on Windows

```rust,no_run
#[cfg(windows)]
fn search_log() -> Result<(), cageforge::RunError> {
    use cageforge::{Access, Sandbox};

    let sandbox = Sandbox::builder()
        .path(".", Access::Read)
        .windows_os_pipes()
        .build()?;
    let session = sandbox.start()?;
    for term in ["error", "stop"] {
        let result = session
            .command(r"C:\Windows\System32\findstr.exe")
            .args(["/n", term, "job.log"])
            .output()?;
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
    Ok(())
}
```

Expect `2:error: missing input` and `3:stop`. A search with no matches returns a nonzero status.
An invalid request or a launch failure returns `RunError`.

| Method | Use |
| --- | --- |
| `output()` | Close input and capture up to 1 MiB per output stream. Check `stdout_truncated` and `stderr_truncated`. |
| `status()` | Use the terminal and wait for the exit status. |
| `spawn()` | Manage the pipes and the child. For large results, read both output streams concurrently. |

Use `.path(path, Access::Read)` for input or `.path(path, Access::ReadWrite)` for output.
Create the directory first. Use `.net("example.org:443", cageforge::DomainAccess::Allow)` to allow one destination.
On Windows, [check the network and socket requirements](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access) first.

### Set options for one command

The next command keeps the session defaults. Read the [complete example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/command_options.rs).

```rust,no_run
fn run_tool(session: &cageforge::Session, tool: &std::path::Path)
    -> Result<cageforge::Output, cageforge::RunError>
{
    session.command(tool)
        .env("MODE", "review")
        .env_remove("DEBUG")
        .timeout(std::time::Duration::from_secs(30))
        .output()
}
```

A command timeout stops the process tree. Use `child.wait_timeout(duration)`
to limit only the wait. An idle check preserves the command result.

## Approve a permission change

Set `.approval(PermissionMode::OnDemand)` on the builder before `build()`.
Ask the user before calling `approve`. This example changes one session.
Use [a ceiling](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_ceiling.rs)
to set a limit that approval cannot exceed. Use `Access::Read` to remove write
access or `Access::Deny` to block the path for [future commands](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_session.rs).

```rust,no_run
use cageforge::{Access, GrantAuthority, PermissionScope, RunError, Session};

fn allow_reports(session: &Session, host: &GrantAuthority, reports: &std::path::Path,
                 confirm: impl FnOnce(&cageforge::SessionRequest) -> bool) -> Result<(), RunError> {
    let request = session.request().path(reports, Access::Read).build()?;
    if confirm(&request) {
        session.apply(host.approve(&request, PermissionScope::Session)?)?;
    }
    Ok(())
}
```

`session.apply(grant)` keeps the session open. It does not wait for commands to exit.
If a script exits after a denial, run it again only if it is safe to repeat the work.
A script waiting for a signal is still active. It keeps its original rights, even
for children it starts later. To give a running service the new rights, stop it
when safe and start it again with `session.command(...)`.

| Scope | Wait for completion | Stop remaining work |
| --- | --- | --- |
| One command | `child.wait()` | `child.kill()` |
| The whole session | `session.close(timeout)` | `session.shutdown()` |

Use [`session.wait_idle(timeout)`](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime) to wait and keep accepting commands.
`close` rejects new commands immediately. If it times out, active commands
continue. Retry `close` or call `shutdown`.

For [one command](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approve-one-command), use `command.request()` and `PermissionScope::Launch`.

### Review each command before it starts

Use `PermissionMode::Preflight`, or `PreflightAndOnDemand` if the user can also
grant more access. Keep pending requests in your application. A request starts
no process. Discard a declined request. Ask again if it expires or the policy changes.

```rust
use cageforge::{GrantAuthority, LaunchRequest, PermissionScope, RunError, Session};

fn review(session: &Session, tool: &std::path::Path,
          confirm: impl Fn(&LaunchRequest) -> bool) -> Result<(), RunError> {
    let host = GrantAuthority::new();
    let mut pending = Vec::new();
    for arg in ["first", "second"] {
        pending.push(session.command(tool).arg(arg).request().build()?);
    }
    for request in pending {
        if confirm(&request) {
            let grant = host.approve(&request, PermissionScope::Launch)?;
            let output = request.run(grant)?;
            assert!(output.status.success());
        }
    }
    Ok(())
}
```

To remember one exact command in this session, use an absolute executable path
and approve its preflight with `PermissionScope::Session`. Run the first command
with the grant. Later calls to `session.command(...)` can reuse that decision
with the same arguments, environment and policy. The profile must permit this scope.

## Run one command

Use `OneShot` for a single command. It can run while a session is open.

### OneShot on Linux and macOS

```rust,no_run
#[cfg(unix)]
fn find_error() -> Result<(), cageforge::RunError> {
    use cageforge::{Access, Sandbox};

    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let result = sandbox
        .one_shot()
        .command("/usr/bin/grep")
        .args(["error", "job.log"])
        .output()?;
    assert!(result.status.success());
    Ok(())
}
```

### OneShot on Windows

[ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
For repeated commands with the same permissions, reuse one `Session`.

```rust,no_run
#[cfg(windows)]
fn find_error() -> Result<(), cageforge::RunError> {
    use cageforge::{Access, Sandbox};

    let sandbox = Sandbox::builder()
        .path(".", Access::Read)
        .windows_os_pipes()
        .build()?;
    let result = sandbox
        .one_shot()
        .command(r"C:\Windows\System32\findstr.exe")
        .args(["error", "job.log"])
        .output()?;
    assert!(result.status.success());
    Ok(())
}
```

## Select paths

The default `SystemPaths::Standard` grants read access to system tools and libraries.
`Minimal` uses a smaller set. Neither grants project access.
Use `SystemPaths::custom(paths)` to supply your own read-only system paths.
An empty list removes optional system paths. Each program still needs its runtime.

### Paths on Linux and macOS

```rust,no_run
#[cfg(unix)]
fn project_sandbox() -> Result<cageforge::Sandbox, cageforge::RunError> {
    use cageforge::{Access, Sandbox, SystemPaths, Temp};

    Sandbox::builder()
        .system(SystemPaths::Standard)
        .path(".", Access::ReadWrite)
        .path("secrets", Access::Deny)
        .paths(["/opt/sdk", "/data/shared"], Access::Read)
        .temp(Temp::Private)
        .build()
}
```

### Paths on Windows

MXC requires `.windows_os_sockets()` for writable paths, including private temp.
Use ACL for [Proxy with private temp](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
An unsupported policy stops the launch.

```rust,no_run
#[cfg(windows)]
fn project_sandbox() -> Result<cageforge::Sandbox, cageforge::RunError> {
    use cageforge::{Access, Sandbox, SystemPaths, Temp};

    Sandbox::builder()
        .system(SystemPaths::Standard)
        .path(".", Access::ReadWrite)
        .path("secrets", Access::Deny)
        .paths([r"C:\Tools\sdk", r"D:\shared"], Access::Read)
        .temp(Temp::Private)
        .windows_os_pipes()
        .windows_os_sockets()
        .build()
}
```

A relative path uses the launch base. A command's working directory cannot change that base.
A deny rule also blocks descendants. Each path is one value, even if it contains spaces.
Private storage sets `TEMP`, `TMP` and `TMPDIR`. Each session or standalone command gets its own directory.
If a tool always uses `/tmp`, you can grant `.path("/tmp", Access::ReadWrite)` instead.
This exposes other files there. Prefer a dedicated directory.

## Check Windows setup

Pass the same backend mode to `ensure_setup` and `.windows_backend()`.
Set `uses_proxy` to `true` only for Proxy. MXC Offline and Direct skip setup.
ACL needs setup for all network modes. It uses two local users.

Call this from your installer with the user's approval. `status()` is read-only.
A ready installation may contain only the other backend. Add the missing
component before you start a session. Stop on a stale installation or an error.
On upgrade, check `status()` even if MXC needs no setup. For
[`WindowsSetupStaleReason::LegacyAcl`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`install()` keeps ACL. Only call `uninstall()` if the user requests removal.

```rust,no_run
#[cfg(windows)]
fn ensure_setup(
    requested: cageforge::WindowsBackendMode,
    uses_proxy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use cageforge::{
        WindowsBackend, WindowsBackendMode::{Acl, Auto, Mxc}, WindowsSetup,
        WindowsSetupConfig, WindowsSetupStatus::{Missing, Ready, Stale}, WindowsSetupTarget,
    };

    let selected = WindowsBackend::select_mode(requested)?;
    if selected == Mxc && !uses_proxy {
        return Ok(());
    }

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        Ready(info) if selected == Acl && info.backends().includes_acl() => return Ok(()),
        Ready(info) if selected == Mxc && info.backends().includes_mxc() => return Ok(()),
        Stale { reason, .. } => return Err(format!("Check Windows setup ({reason:?})").into()),
        Missing { .. } | Ready(_) => {}
    }

    match requested {
        Auto => setup.install()?,
        Acl => setup.install_for(WindowsSetupTarget::Acl)?,
        Mxc => setup.install_for(WindowsSetupTarget::Mxc)?,
    };
    Ok(())
}
```

For the offline examples, call `ensure_setup(WindowsBackendMode::Auto, false)?`.
For the MXC proxy profile below, call `ensure_setup(WindowsBackendMode::Mxc, true)?`.
See [setup options](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection).

### Windows proxy profile

With `config`, load [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml) on Windows.
Use `mxc-proxy` for a direct client or `acl-proxy` if a child needs the proxy.
Set `url` to the test service, for example `http://127.0.0.1:8080/probe`.
Use the same address and port in `network.toml`.

```rust,no_run
# #[cfg(all(target_os = "windows", feature = "config"))]
# fn run(url: &str) -> Result<(), Box<dyn std::error::Error>> {
let sandbox = cageforge::Cageforge::from_file("network.toml")?.profile("mxc-proxy")?;
let session = sandbox.start()?;
let curl = cageforge::windows_runtime_roots()[0].join("curl.exe");
let result = session
    .command(curl)
    .args(["-q", "-fsS", url])
    .output()?;
session.shutdown()?;
assert!(result.status.success());
# Ok(())
# }
```

### Load a log profile

For [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml), enable the `config` feature.
Use `Cageforge::from_file("log.toml")?.default_profile()?` to load `errors`.
On Windows, this file selects ACL. Call `ensure_setup(WindowsBackendMode::Acl, false)?`.
The [profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs) shows how to inspect the selected command.

## Unified execution API

Use a launch plan to inspect a request before you start the program.
Both examples print the log in the terminal.
If a profile requires approval, supply the [host grant](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application).
Use `plan.request().build()?` for a new decision.
For a single extra file, use [Command::request](https://docs.rs/cageforge/latest/cageforge/struct.Command.html#method.request).

### Launch plan on Linux and macOS

```rust,no_run
#[cfg(unix)]
fn print_log() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge::{Access, Cageforge};

    let plan = Cageforge::command("/bin/cat")
        .arg("job.log")
        .path(".", Access::Read)
        .plan()?
        .terminal();
    println!("Program {:?}", plan.command().command().program());
    let mut child = plan.into_authorized()?.launch()?;
    println!("Result {}", child.wait()?);
    Ok(())
}
```

### Launch plan on Windows

```rust,no_run
#[cfg(windows)]
fn print_log() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge::{Access, Cageforge};

    let plan = Cageforge::command(r"C:\Windows\System32\cmd.exe")
        .windows_os_pipes()
        .args(["/d", "/c", "type", "job.log"])
        .path(".", Access::Read)
        .plan()?
        .terminal();
    println!("Program {:?}", plan.command().command().program());
    let mut child = plan.into_authorized()?.launch()?;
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

The [cageforge](https://crates.io/crates/cageforge) facade enables `embedded-helpers` by default.
It includes the native programs for your target. Cageforge extracts missing files
on first use and reuses verified files. It does not download them at launch.

If you ship the files separately, set `default-features = false`.
The [Linux](https://crates.io/crates/cageforge-linux), [macOS](https://crates.io/crates/cageforge-macos)
and [Windows](https://crates.io/crates/cageforge-windows) crates leave embedding off by default.
The CLI embeds the helpers. Python wheels and JVM packages carry them as separate files.

Use `Cageforge::helpers().resolve()` to check existing files without creating any.
For another source, [select a helper set in Rust](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust) and pass it to the builder.
See the [custom directory example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/helpers.rs)
and the [helper guide](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#managing-helpers)
for downloads, local builds and verification.
