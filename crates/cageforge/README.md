> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.

Use a [Session](https://docs.rs/cageforge/latest/cageforge/struct.Session.html) for related commands
or [OneShot](https://docs.rs/cageforge/latest/cageforge/#run-one-command) for a single command.
See the [Rust examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/README.md)
or [try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file).

## Run a command

Run `cargo add cageforge`. The [crate](https://crates.io/crates/cageforge) includes
[native helpers](https://github.com/m62624/cageforge/blob/main/INSTALL.md#native-helpers) by default.
On Windows, [check setup](https://docs.rs/cageforge/latest/cageforge/#check-windows-setup) for ACL or MXC Proxy.
MXC needs no setup for this offline search.

This example uses your installed copy of `grep` or `findstr`.
If you grant write access, changes to those files persist.

Create `job.log` in an empty directory with `start`, `ready` and `done` on separate lines.
Run the example from that directory. It searches the file twice in one session.

`build()` checks the rules. `start()` opens the session.
`Access::Read` on `.` lets both commands read the whole directory.
The system search tool is available by default. Network access is off.

### Session on Linux and macOS

```rust,no_run
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let session = sandbox.start()?;
    for term in ["ready", "done"] {
        let result = session
            .command("/usr/bin/grep")
            .args(["-n", term, "job.log"])
            .output()?;
        assert!(result.status.success());
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
    Ok(())
}
```

### Session on Windows

Check the path to System32. Use `windows_os_pipes()` only if you accept
[Windows named pipe permissions](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-named-pipes).
The command can open any pipe that permits its token.

```rust,no_run
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let builder = Sandbox::builder().path(".", Access::Read);
    #[cfg(windows)]
    let builder = builder.windows_os_pipes();
    let sandbox = builder.build()?;
    let session = sandbox.start()?;
    for term in ["ready", "done"] {
        let result = session
            .command(r"C:\Windows\System32\findstr.exe")
            .args(["/n", term, "job.log"])
            .output()?;
        assert!(result.status.success());
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
    Ok(())
}
```

The two searches print `2:ready` and `3:done`. Both exit with code 0.
Each command starts its own process tree in the same session.
A nonzero child status can mean no match. Check `result.stderr` for file access errors.
A failed launch returns `RunError`. See the [diagnostic guide](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md).
For a [live trace](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace),
use `command.spawn_with_journal(journal)?` or `request.spawn_with_journal(grant, journal)?`.

| Method | Use |
| --- | --- |
| `output()` | Close input and capture up to 1 MiB per output stream. Check `stdout_truncated` and `stderr_truncated`. |
| `status()` | [Inherit the caller's streams](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#standard-stream-compatibility) by default and wait for the exit status. |
| `spawn()` | Manage the pipes and the child. For large results, read both output streams concurrently. |

Use `.path(path, Access::Read)` for input or `.path(path, Access::ReadWrite)` for output.
Create the directory first. Use `.net("example.org:443", cageforge::DomainAccess::Allow)` to allow one destination.
To allow a subnet, use `192.168.0.0/24:443`. To exclude one machine,
deny `192.168.0.42/32:443`. The [network example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs)
shows how to review [CIDR rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
and change access during a session.
On Windows, [check the network and socket requirements](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access) first.

## Run one command

Run the example in the same directory as `job.log`. Expect `2:ready` with exit code 0.
A [OneShot](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/one_shot.rs)
uses the original sandbox policy even if an open session has received more access.

### OneShot on Linux and macOS

```rust,no_run
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let result = sandbox
        .one_shot()
        .command("/usr/bin/grep")
        .args(["-n", "ready", "job.log"])
        .output()?;
    assert!(result.status.success());
    print!("{}", String::from_utf8_lossy(&result.stdout));
    Ok(())
}
```

### OneShot on Windows

[ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
Reuse one `Session` for repeated commands. Use `windows_os_pipes()` only if
you accept Windows named pipe permissions.

```rust,no_run
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let builder = Sandbox::builder().path(".", Access::Read);
    #[cfg(windows)]
    let builder = builder.windows_os_pipes();
    let sandbox = builder.build()?;
    let result = sandbox
        .one_shot()
        .command(r"C:\Windows\System32\findstr.exe")
        .args(["/n", "ready", "job.log"])
        .output()?;
    assert!(result.status.success());
    print!("{}", String::from_utf8_lossy(&result.stdout));
    Ok(())
}
```

## Set options for one command

Call `run_tool(&session, tool)?` with a path to an allowed program.
Only this command uses the new environment and timeout.
See the [complete example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/command_options.rs).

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

A command timeout stops the process tree. `child.wait_timeout(duration)`
returns `None` if the command is still running when the wait ends.

`child.wait()`, `command.status()` and `output.status` give you a
[ChildCompletion](https://docs.rs/cageforge/latest/cageforge/enum.ChildCompletion.html).
`Exited(status)` preserves the exit code or Unix signal.
After a [confirmed stop](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session_lifecycle.rs)
without a native status, you get `Terminated`.

## Approve a permission change

Set `.approval(PermissionMode::OnDemand)` on the builder before `build()`.
This [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes) allows commands within the current policy without a prompt.
Call `allow_reports(&session, &host, reports, confirm)?` with the directory and your approval function.
The host calls `approve` only after confirmation.
An optional [ceiling](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_ceiling.rs)
limits [what the host can approve](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change). Use `Access::Read` to remove write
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

[`session.apply(grant)`](https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply) changes access for new commands.
It keeps the session open and does not wait for commands to exit.
A command builder uses the current policy when you plan or run it.
After a change, rebuild any plans and approval requests you saved earlier.
If a script exits after a denial, run it again only if it is safe to repeat the work.
A script waiting for a signal is still active. It keeps its original rights, even
for children it starts later. To give a running service the new rights, stop it
when safe and start it again with `session.command(...)`.

| Scope | Wait for completion | Stop remaining work |
| --- | --- | --- |
| One command | `child.wait()` | `child.kill()` |
| The whole session | `session.close(timeout)` | `session.shutdown()` |

Check `session.is_idle()` now or use `session.wait_idle(timeout)` to keep accepting commands while you wait.
The wait returns `false` on timeout. `close` rejects new commands immediately.
If it times out, active commands continue. Retry `close` or call `shutdown`.
See [what happens to a waiting script](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

For [one command](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_launch.rs), use `command.request()` and `PermissionScope::Launch`.

### Can I reopen a port?

With on-demand approval, even an offline session can request `api.example.org:443`.
Check the current network route with `session.network_route()?`.
If you closed it with `apply()`, [request it again](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs)
and apply a fresh grant. Approval alone leaves it closed.
An [initial deny or owner limit](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#changing-access)
that blocks the port makes `build()` fail before approval. The same distinction applies to files.

To share a [network budget](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#session-network-limits)
across commands, set `network_limits` and check `session.network_usage()?`.
An approved increase keeps the bytes already spent. Read the separate
gateway settings with `session.gateway()?`.
Set timeouts in the [profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml)
or [in Rust](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/embedded_gateway.rs) when you build the sandbox.

### Review each command before it starts

Use `PermissionMode::Preflight`, or `PreflightAndOnDemand` if the user can also
grant more access. Call `review(&session, tool, confirm)?` with the tool path and your approval function.
Keep pending requests in your application. A request starts no process. Discard a declined request. Ask again if it expires or the policy changes.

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

## Select paths

The default `SystemPaths::Standard` grants read access to system tools and libraries.
`Minimal` uses a smaller set. Neither grants project access.
Use `SystemPaths::custom(paths)` to supply your own read-only system paths.
An empty list removes optional system paths. Each program still needs its runtime.
Call `project_sandbox()?` to build these rules. Before launch, replace the sample paths with
your own test directories. Both examples permit changes outside `secrets` in the project.
Project changes persist. Ordinary commands share private temp until the session
[changes policy or ends](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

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
Both Windows backends support [Proxy with private temp](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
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

The inline rules above use the directory where you started the application.
Changing a command's working directory does not move the rules. Writes to allowed files persist.
A deny rule also blocks descendants. Each path is one value, even if it contains spaces.
Private storage sets `TEMP`, `TMP` and `TMPDIR`.
If a tool always uses `/tmp`, you can grant `.path("/tmp", Access::ReadWrite)` instead.
This exposes other files there. Prefer a dedicated directory.

## Check Windows setup

ACL requires at least Windows 10 or Windows Server 2016.
MXC requires build 26100.9278 or later on Windows 11 24H2.
Check the [minimum build for your Windows release](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements).

Before `sandbox.start()`, use `let plan = sandbox.command(tool).plan()?;` to
check the backend and network route without starting the program. ACL needs
setup even for the offline search above. It creates two local users.
MXC needs setup only for Proxy.

Call `ensure_setup(&plan, confirm)?` with a function that asks the user before
installing the missing component. `status()` is read-only. A ready installation
can contain just the other backend. Windows requires administrator approval
to install, update or remove components.

```rust,no_run
#[cfg(windows)]
fn ensure_setup(
    plan: &cageforge::LaunchPlan,
    confirm: impl FnOnce(cageforge::WindowsSetupTarget) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use cageforge::{
        NetworkRoute, WindowsBackend, WindowsBackendMode, WindowsSetup, WindowsSetupConfig,
        WindowsSetupStatus::{Missing, Ready, Stale}, WindowsSetupTarget::{Acl, Both, Mxc},
    };

    let selected = WindowsBackend::select_mode(plan.windows_backend())?;
    let target = if selected == WindowsBackendMode::Acl {
        Acl
    } else if plan.network_route() == NetworkRoute::Proxy {
        Mxc
    } else {
        return Ok(());
    };

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        Ready(info) if info.backends() == target || info.backends() == Both => return Ok(()),
        Stale { reason, .. } => return Err(format!("Check Windows setup ({reason:?})").into()),
        Missing { .. } | Ready(_) => {}
    }
    if !confirm(target) {
        return Err("Windows setup declined".into());
    }
    setup.install_for(target)?;
    Ok(())
}
```

On upgrade, check `status()` even if MXC needs no setup. For
[`WindowsSetupStaleReason::LegacyAcl`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`install()` keeps ACL. See [setup options](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection)
and [which files and accounts remain after removal](https://github.com/m62624/cageforge/blob/main/INSTALL.md#1-remove-windows-setup).

If the user requests [removal](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#setup-removal),
stop all sessions and call `let report = setup.uninstall()?;`. This removes
all installed backends. Only if `report.unresolved > 0`, offer to retry with
`setup.prune_recovery(false, false)?` when the original files are available.
This keeps any new installation.

### Check ACL maintenance

For ACL or Both, call `let status = setup.maintenance()?;` to read the
[cleanup settings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance).
All projects under this Windows user and installation share them.
If `status.issue()` reports a problem, cleanup pauses. Check the file at
`status.path()` before you save changes.

To set the normal retention period to 14 days, call
`setup.update_maintenance(status.settings().clone().with_unused_days(14))?;`.
If another app saved changes first, read the settings again and review your edit.

### Windows proxy profile

With `config`, load [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml) on Windows.
Choose `mxc-proxy` or `acl-proxy` for your installed backend.
Both profiles restrict the command and its children to the same destination.
Set `url` to your local test service, for example `http://127.0.0.1:8080/probe`.
Use the same address and port in `network.toml`. The example checks that `curl` succeeds.
Call `run(url)?` with the server running. Enable a local `config` feature that includes `cageforge/config`.

```rust,no_run
#[cfg(all(target_os = "windows", feature = "config"))]
fn run(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let sandbox = cageforge::Cageforge::from_file("network.toml")?.profile("mxc-proxy")?;
    let session = sandbox.start()?;
    let curl = cageforge::windows_runtime_roots()[0].join("curl.exe");
    let result = session
        .command(curl)
        .args(["-q", "-fsS", url])
        .output()?;
    session.shutdown()?;
    assert!(result.status.success());
    Ok(())
}
```

## Load a log profile

Enable `config` with `cargo add cageforge --features config`.
To start from one of the [shared examples](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples),
look up its name in [`cageforge::CONFIG_TEMPLATES`](https://docs.rs/cageforge/latest/cageforge/constant.CONFIG_TEMPLATES.html).
Each entry holds the name and the complete TOML. For export alone, enable `config-templates`.

Save [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml) beside `job.log`.
From that directory, use `cageforge::Cageforge::from_file("search.toml")?.default_profile()?` to load `search`.
Start a session and call `session.template_command()?.output()?` to run the configured search.
Paths in the profile start at the file's directory.
Use [platform settings](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#profiles-and-platform-settings)
to adapt one profile to Linux, macOS and Windows.

Use the [profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs) to inspect a command without starting it.
The separate [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) profile `errors` closes stdin and selects ACL on Windows.
For the [Windows setup check](https://docs.rs/cageforge/latest/cageforge/#check-windows-setup),
use `let plan = sandbox.template_command()?.plan()?;`.

## Unified execution API

A launch plan lets you inspect one command, its streams and its
[permissions](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#one-command-or-a-reusable-policy) before [launch](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#execution).
Call `print_log()?` in the directory with `job.log` to print the program path, the file contents and the exit status.
If a profile requires approval, supply the [host grant](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application).
`into_authorized()` uses the current permissions and any saved approval.
For a new decision, use `plan.request().build()?`, then `approve()` and `request.spawn(grant)?`.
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
    plan.check()?;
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
    plan.check()?;
    println!("Program {:?}", plan.command().command().program());
    let mut child = plan.into_authorized()?.launch()?;
    println!("Result {}", child.wait()?);
    Ok(())
}
```

For a [Windows batch file](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#cmd-and-batch-files),
use `Cageforge::command("cmd.exe").args(["/d", "/c"]).arg(script)`.

To [reuse a complete command](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/reusable_command.rs)
in two sessions, pass the same `&CommandRequest` to each session's `plan`.
Use `template_command()` to keep the profile's program and arguments.
[Check a request](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session_preflight.rs)
with `request.check()?` before asking for approval.

For a custom backend, use [cageforge-backend-api](https://crates.io/crates/cageforge-backend-api).

## Platform requirements

See the native guides for
[Linux](https://docs.rs/cageforge-linux/latest/cageforge_linux/#linux-requirements),
[macOS](https://docs.rs/cageforge-macos/latest/cageforge_macos/#macos-requirements) and
[Windows](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup).
On Linux, only [offline Unix socket grants](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets) need Landlock `RESOLVE_UNIX`.

For a Linux application, set `.linux_gui(LinuxGuiMode::Auto)` on the
sandbox builder. Each command gets a [private display](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#private-display-boundary)
shared with its children. Keep the default offline policy or add
`.net("api.example.org:443", DomainAccess::Allow)` to reach that destination
through the proxy. A private display excludes direct networking and external
local IPC. Use `plan.check()?` to check desktop support without
opening a window. [Approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#private-linux-displays)
covers the selected mode. The default is `Disabled`. Check the
[Linux desktop requirements](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux)
or [compare display isolation and network modes across platforms](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#graphical-applications).

## Native helpers

The [cageforge](https://crates.io/crates/cageforge) facade enables `embedded-helpers` by default.
It includes the native programs for your target. Cageforge extracts missing files
on first use and reuses verified files. It does not download them at launch.

If you ship the files separately, set `default-features = false`.
The [Linux](https://crates.io/crates/cageforge-linux), [macOS](https://crates.io/crates/cageforge-macos)
and [Windows](https://crates.io/crates/cageforge-windows) crates leave embedding off by default.
The CLI embeds the helpers. Python wheels and JVM packages carry them as separate files.

Use `Cageforge::helpers().resolve()` to check existing files without creating any.
For another source, [select a helper set in Rust](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust).
Use `builder.helpers(&set)` or `Cageforge::from_file(path)?.with_helpers(&set).default_profile()?`.
See the [custom directory example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/helpers.rs)
and the [helper guide](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#managing-helpers)
for downloads, local builds and verification.
