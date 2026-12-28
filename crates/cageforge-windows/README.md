> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

Run commands on Windows with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a Windows system program.

Use this crate to check setup and [run a command directly](https://docs.rs/cageforge-windows/latest/cageforge_windows/#run-an-offline-command).
For [sessions](https://docs.rs/cageforge-windows/latest/cageforge_windows/#run-a-session), use the Rust facade.

If you have the CLI, use `cageforge-cli doctor` to see the selected backend.
The default `Auto` selects MXC when available and ACL otherwise.
MXC starts a ProcessContainer for each command under the current account.
It uses exact paths and leaves NTFS permissions in place. Only ACL supports filesystem globs.
A policy error stops the launch. Cageforge never retries on another backend.

Use `windows_os_pipes()` only if you accept Windows pipe permissions.
With MXC, writable paths also require `windows_os_sockets()`. This includes `Temp::Private`.
Use ACL for private temp with Unix sockets disabled. IP access stays separate.
Use ACL for Proxy with private temp. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
ACL uses two local users and can start large projects more slowly than MXC.
See [setup options](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection) and [how to disable CLI warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).

[Setup](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup) is required for ACL and MXC Proxy.
MXC Offline and Direct do not need setup.

## Check the installation

The [cageforge-windows](https://crates.io/crates/cageforge-windows) crate leaves embedding off by default.
Its default `bundled-helpers` feature selects the location of separate files.
To include the setup program and the runner in your application, run
`cargo add cageforge-windows --features embedded-helpers`.
If you already use the facade, import the setup types from `cageforge`.

This [status check](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_status.rs) reads the installation state without elevation, extraction or repair.

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{WindowsSetup, WindowsSetupConfig, WindowsSetupStatus};

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        WindowsSetupStatus::Ready(info) => println!("Ready {:?}", info.backends()),
        WindowsSetupStatus::Missing { .. } => println!("Missing"),
        WindowsSetupStatus::Stale { reason, .. } => println!("Stale {reason:?}"),
    }
    Ok(())
}
```

Expect `Missing` on a fresh machine. `Ready` lists installed components.
For `Stale`, inspect the reason before you change the installation.
If the selected component is missing, follow [Windows setup](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup).

## Check ACL maintenance

ACL and Both share [automatic cleanup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance)
across all projects for the same Windows user and installation. MXC launches
skip it. On an ACL installation, read the settings without changing them.

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{WindowsSetup, WindowsSetupConfig};

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    let status = setup.maintenance()?;
    let enabled = status.settings().enabled() && status.issue().is_none();
    println!("ACL maintenance {}", if enabled { "enabled" } else { "disabled" });
    assert!(status.path().is_absolute());
    if let Some(issue) = status.issue() {
        println!("{issue}");
    }
    Ok(())
}
```

Use `status.path()` to locate `maintenance.toml`. To change the retention period, pass
`status.settings().clone().with_unused_days(14)` to
`setup.update_maintenance()`. If another app saved changes, read the
settings again before applying your edit.

## Run a session

Run `cargo add cageforge` for `Session` and `OneShot`.
The [cageforge](https://crates.io/crates/cageforge) crate includes the helpers by default.

Create `job.log` in an empty directory with `start`, `ready` and `done` on separate lines.
Run the examples from that directory. Both can read the whole directory and run offline.
Check the path to System32. Run the examples only if you accept
[Windows named pipe permissions](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-named-pipes).

```rust,ignore
use cageforge::{Access, RunError, Sandbox};
use std::time::Duration;

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder()
        .path(".", Access::Read)
        .windows_os_pipes()
        .build()?;
    let session = sandbox.start()?;
    for word in ["ready", "done"] {
        let result = session
            .command(r"C:\Windows\System32\findstr.exe")
            .args(["/n", word, "job.log"])
            .timeout(Duration::from_secs(30))
            .output()?;
        assert!(result.status.success());
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    session.shutdown()?;
    Ok(())
}
```

Expect `2:ready` and `3:done` with exit code 0. The numbers identify the matching lines.
The 30-second limit applies to each search.

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md),
[`session.apply(grant)`](https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply) changes access for new commands in the same session.
On MXC and ACL, a running script and any children it starts later keep their original rights.
If a service needs the new access, stop it when safe and restart it with `session.command(...)`.

A [script that waits for a signal](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime) is still active.
Use `session.wait_idle(timeout)` to wait and keep the session open.
To end it, use `session.close(timeout)` to wait or `session.shutdown()` to stop the remaining commands.

## Run one command

[ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow a launch on a large tree.
Reuse a `Session` for repeated commands. This search uses Windows named pipe permissions.

```rust,ignore
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder()
        .path(".", Access::Read)
        .windows_os_pipes()
        .build()?;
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

Expect `2:ready` with exit code 0.

Pass the executable path directly to `command`. With MXC, `cmd /c` can fail when it starts a program by its full path.
Windows PowerShell 5.1 can start at the drive root. Use `[Environment]::CurrentDirectory` to resolve paths inside the project.
Keep the drive root private.

`findstr` can fail if you allow one file but it also needs to list the parent directory.
In PowerShell, use `[IO.File]::ReadAllText($path)` with the exact path.

## Windows requirements and setup

ACL requires at least Windows 10 or Windows Server 2016.
MXC requires build 26100.9278 or later on Windows 11 24H2.
Check the [minimum build for your Windows release](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements).

MXC requires setup only for Proxy. ACL requires setup for every network mode.
Windows requires administrator approval to install, update or remove components.
You can check status and run commands as a regular user.

A ready installation can refer to a different component.
On upgrade, check `status()` separately even if MXC needs no setup. For
[`WindowsSetupStaleReason::LegacyAcl`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`install()` keeps ACL. For MXC alone, wait for `uninstall()` to succeed before
you call `install_for(WindowsSetupTarget::Mxc)`.

Set `requested` to the same mode you pass to `WindowsBackendConfig::with_backend`.
Set `uses_proxy` to `true` only for Proxy. The example checks the selected component.
If it is missing, pass `--install` to this example only with the user's approval.
An ACL installation creates two local accounts. MXC setup installs the proxy receiver
and its firewall rule.

```rust,no_run
use cageforge_windows::{
    WindowsBackend, WindowsBackendMode::{Acl, Auto, Mxc}, WindowsSetup,
    WindowsSetupConfig, WindowsSetupStatus::{Missing, Ready, Stale}, WindowsSetupTarget,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let requested = Auto;
    let uses_proxy = false;
    let selected = WindowsBackend::select_mode(requested)?;
    if selected == Mxc && !uses_proxy {
        println!("Mxc needs no setup");
        return Ok(());
    }

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    let ready = match setup.status()? {
        Ready(info) if selected == Acl => info.backends().includes_acl(),
        Ready(info) => info.backends().includes_mxc(),
        Stale { reason, .. } => return Err(format!("Check Windows setup ({reason:?})").into()),
        Missing { .. } => false,
    };
    if !ready {
        if std::env::args().nth(1).as_deref() != Some("--install") {
            return Err(format!("{selected:?} requires setup").into());
        }
        match requested {
            Auto => setup.install()?,
            Acl => setup.install_for(WindowsSetupTarget::Acl)?,
            Mxc => setup.install_for(WindowsSetupTarget::Mxc)?,
        };
    }
    println!("{selected:?} ready");
    Ok(())
}
```

Expect `Mxc needs no setup` or `Acl ready` if the offline examples can proceed.
With `embedded-helpers`, `install()` prepares both files automatically.
For a [custom helper pair](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust), pass the verified files to `WindowsSetupConfig::with_helpers`.

Use `stats()` to list projects. Stop active sessions before cleanup.
Preview with `prune(Some(id), true)`. Pass `false` to restore permissions.
Use `prune(None, false)` to release all projects and keep the installation.

To [remove all installed backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#setup-removal),
call `let report = setup.uninstall()?;` or use `setup.uninstall_with_progress(callback)?`
for progress. Offer a retry only when `report.unresolved > 0`. For example,
a user can reconnect a drive or move a file back to its original location.
Use `setup.prune_recovery(false, true)?` to count saved records and
`setup.prune_recovery(false, false)?` to retry without removing a new setup.
`setup.prune_recovery(true, false)?` permanently deletes the saved
records without restoring permissions.

Use `verify()` only when you want to allow recovery of interrupted state updates.
Stop all commands and close the backends before you repeat `install`.
Each user has one [setup directory](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#owner-setup). Use that directory again for repairs.
Windows can ask for approval again.
See [Windows setup and removal](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) for the accounts, helpers and firewall rules.

## Check the installed runner

Use this check only if you installed ACL. It verifies the runner without elevation.
MXC does not use the ACL runner.

```rust,no_run
use cageforge_windows::{WindowsBackend, WindowsBackendConfig, WindowsBackendMode};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = WindowsBackendConfig::new().with_backend(WindowsBackendMode::Acl);
    let backend = WindowsBackend::new(config)?;
    let path = backend.command_runner_path().ok_or("Missing ACL runner")?;
    eprintln!("Verified runner {}", path.display());
    println!("ACL runner ready");
    Ok(())
}
```

## Run an offline command

Use only `cageforge-windows`. This example lets `cmd.exe` read System32.
It uses Windows pipe permissions and disables IP and Unix sockets.

```rust,no_run
use cageforge_windows::{
    Access, BackendRequest, CommandRequest, CommandSpec, CompositionRequest, FilesystemPolicy,
    FilesystemRule, NetworkPolicy, PathResolutionContext, PathSelector, PolicyCeiling,
    SandboxPolicy, StdioMode, StdioSpec, WindowsBackend, WindowsBackendConfig,
    WindowsNamedPipeMode, compose, windows_runtime_roots,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = WindowsBackend::new(WindowsBackendConfig::new())?;
    let system = windows_runtime_roots().into_iter().next().ok_or("Missing System32")?;
    let paths = PathResolutionContext::new()
        .with_minimal_path(&system)?
        .with_current_directory(&system)?;
    let files = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
    ]);
    let network = NetworkPolicy::disabled()
        .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)?;
    let policy = SandboxPolicy::new(files, network);
    let program = CommandSpec::new(system.join("cmd.exe"))?.with_args(["/d", "/c", "exit", "7"])?;
    let command = CommandRequest::new(program)
        .with_stdio(StdioSpec::new(StdioMode::Pipe, StdioMode::Pipe, StdioMode::Pipe));
    let env = command.environment();
    let owner = PolicyCeiling::new(policy.clone(), env.clone());
    let effective = compose(CompositionRequest::new(&policy, env, &owner))?;
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &paths)?;
    let mut child = backend.spawn(prepared)?;
    let status = child.wait()?;
    assert_eq!(status.code(), Some(7));
    println!("{:?} exit 7", backend.mode());
    Ok(())
}
```

Expect `Acl exit 7` or `Mxc exit 7`. The command sets this exit code.
A launch failure returns an error before the exit check.

## More examples

From a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md),
run `cargo run -p cageforge-windows --features embedded-helpers --example windows_auto`.
Replace the example name to run a different check.

| Example | Expected result |
| --- | --- |
| [windows_auto](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_auto.rs) | Prints the selected engine and the setup requirement. |
| [windows_acl](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_acl.rs) | Checks if the ACL component is ready. |
| [windows_mxc](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_mxc.rs) | Reports MXC availability and checks its proxy component on a supported host. |
| [windows_launch](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_launch.rs) | Runs `cmd.exe` offline. Expects `Acl exit 7` or `Mxc exit 7`. Pass `-- acl` or `-- mxc` to require one engine. |

None of these programs changes the installation. Complete the required setup in a dedicated environment before launch.

## Windows isolation and network access

The ACL runner starts each command with a [restricted token](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
A [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) controls the process tree.
Cageforge records changes to [file permissions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#filesystem-transaction) so it can restore them after use.

### Windows named pipes

The default [`strict` mode](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) blocks launch even when IP networking is off.
Cageforge cannot isolate all user-created pipes on Windows.
If you accept Windows pipe permissions, set `windows_named_pipe_mode = "os_policy"`
in the [Windows profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml) or call `windows_os_pipes()` on the [Rust command](https://docs.rs/cageforge/latest/cageforge/#run-a-command).
The command can then open any pipe that allows its token.

### Windows builds for network access

Use `WindowsBackend::probe_mxc_support()` or `cageforge-cli doctor` to check the host.
For [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml), pass the resolved preference to
`WindowsBackendConfig::new().with_backend(profile.windows_backend())`.

| IP access | MXC | ACL |
| --- | --- | --- |
| Offline | No IP access. Writable paths require Windows control of Unix sockets. | Offline account. No process security environment (PSEC) required. |
| Proxy | Start the client directly. Only that process can use the proxy. | The Offline account and PSEC support a verified route for the client and its children. |
| Direct | All IP destinations. Private network traffic can flow in both directions. | Online account. Requires PSEC 1.x (at least 1.1) with host loopback support. |

Proxy clients must use HTTP or SOCKS5. The MXC receiver runs in a separate AppContainer.
Windows Firewall and Windows Filtering Platform block direct connections from the ACL Offline account.

Proxy and Direct also require Windows to control [Unix domain sockets](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#first-launch-and-local-ipc) separately from named pipes.
Set `unix_socket_mode = "enabled"` in the Windows network settings or call `windows_os_sockets()` on the Rust command.

If you get `windows_psec_unavailable`, check the [ACL network requirements](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-features-for-acl).
Use Offline if the command needs no network.

## Windows diagnostic auditing

With ACL, use `--diagnostic-trace=full` before `run` to see file paths and open results when Kernel-File is available.
For [file auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing), check both File System and Handle Manipulation for denied opens.
The Security log can also show reads and [blocked connections](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#outbound-connection-denials).
