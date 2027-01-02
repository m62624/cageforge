> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

Run commands on Windows with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a Windows system program.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.
The examples use tools installed on your PC to read local files.
If you grant write access, changes to those files persist.

Use this crate to check setup and [run a command directly](https://docs.rs/cageforge-windows/latest/cageforge_windows/#run-an-offline-command).
For [sessions](https://docs.rs/cageforge-windows/latest/cageforge_windows/#run-a-session), use the Rust facade.

If you have the CLI, use `cageforge-cli doctor` to see the selected backend.
The default `Auto` selects MXC when available and ACL otherwise.
MXC starts a ProcessContainer for each command under the current account.
It uses exact paths and leaves NTFS permissions in place. Only ACL supports filesystem globs.
A policy error stops the launch. Cageforge never retries on another backend.

Use `windows_os_pipes()` only if you accept Windows pipe permissions.
With MXC, writable paths also require `windows_os_sockets()`. This includes `Temp::Private`.
For offline private temp with Unix sockets disabled, use ACL.
Both engines support Proxy with private temp. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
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

This check reads the installation state without elevation, extraction or repair.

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

On both ACL and MXC, `Access::Read` can also let a command
[run executables from the directory](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution).

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes),
[`session.apply(grant)`](https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply) changes access for new commands in the same session.
A new grant can [reopen a port](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs) closed by `apply()`.
[Initial denies and owner limits](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) still apply.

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

For an offline command, check whether Auto selected ACL before offering setup.
Run this example without arguments to see if you need setup. Pass `--install`
only if the user agrees to create two local ACL accounts.
For MXC Proxy, check `info.backends().includes_mxc()` instead. Installing
`WindowsSetupTarget::Mxc` prepares the runner and the receiver's firewall rule.
If the installed runner is stale after an upgrade, stop all sandboxes and
rerun `install_for(WindowsSetupTarget::Mxc)` with user approval.

```rust,no_run
use cageforge_windows::{
    WindowsBackend, WindowsBackendMode, WindowsSetup, WindowsSetupConfig,
    WindowsSetupStatus, WindowsSetupTarget,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let selected = WindowsBackend::select_mode(WindowsBackendMode::Auto)?;
    if selected == WindowsBackendMode::Mxc {
        println!("MXC needs no setup for offline commands");
        return Ok(());
    }

    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    match setup.status()? {
        WindowsSetupStatus::Ready(info) if info.backends().includes_acl() => {}
        WindowsSetupStatus::Stale { reason, .. } => {
            return Err(format!("Check Windows setup ({reason:?})").into());
        }
        WindowsSetupStatus::Missing { .. } | WindowsSetupStatus::Ready(_) => {
            if std::env::args().nth(1).as_deref() != Some("--install") {
                return Err("Offline commands need ACL setup on this PC".into());
            }
            setup.install_for(WindowsSetupTarget::Acl)?;
        }
    }
    println!("ACL ready");
    Ok(())
}
```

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

Run `cmd.exe` in a test directory with two files. Let it read the directory
except for `private.txt`. First check that your own account can open both
files. This way a missing file cannot pass for a blocked read.

In PowerShell, create the files in an empty directory. Run the Rust program
from that directory. It uses Windows pipe permissions and disables networking.

```powershell
Set-Content public.txt demo -Encoding ascii
Set-Content private.txt demo -Encoding ascii
```

```rust,no_run
use cageforge_windows::{
    Access, BackendRequest, CommandRequest, CommandSpec, CompositionRequest, FilesystemPolicy,
    FilesystemRule, NetworkPolicy, PathResolutionContext, PathSelector, PolicyCeiling,
    SandboxPolicy, WindowsBackend, WindowsBackendConfig, WindowsNamedPipeMode,
    compose, windows_runtime_roots,
};
use std::{env, fs::File};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    File::open("public.txt")?;
    File::open("private.txt")?;
    let backend = WindowsBackend::new(WindowsBackendConfig::new())?;
    let system = windows_runtime_roots().into_iter().next().ok_or("Missing System32")?;
    let folder = env::current_dir()?;
    let paths = PathResolutionContext::new()
        .with_minimal_path(&system)?
        .with_current_directory(&folder)?
        .with_workspace_root(&folder)?;
    let files = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("private.txt")?, Access::Deny),
    ]);
    let network = NetworkPolicy::disabled()
        .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)?;
    let policy = SandboxPolicy::new(files, network);
    let program = system.join("cmd.exe");
    for file in ["public.txt", "private.txt"] {
        let reader = CommandSpec::new(&program)?.with_args(["/d", "/c", "type", file])?;
        let command = CommandRequest::new(reader);
        let env = command.environment();
        let owner = PolicyCeiling::new(policy.clone(), env.clone());
        let effective = compose(CompositionRequest::new(&policy, env, &owner))?;
        let prepared = backend.prepare(BackendRequest::new(&command, &effective), &paths)?;
        let mut child = backend.spawn(prepared)?;
        let mut text = String::new();
        child.stdout().ok_or("missing output")?.read_to_string(&mut text)?;
        let status = child.wait()?;
        if file == "public.txt" {
            assert!(status.success());
            assert_eq!(text.trim(), "demo");
            println!("{}", text.trim());
        } else {
            assert_eq!(status.code(), Some(1));
            assert!(text.is_empty());
        }
    }
    Ok(())
}
```

This example reads stdout through a pipe. Both engines support the default
[stream settings](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#standard-stream-compatibility).
Only the first command prints `demo`. The second exits with code 1.
To check the exact reason for the failure, use the reader below.

## Check which file Windows denied

From a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md),
pass the directory containing both files to the [reader](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_launch.rs).
Replace `.\demo` with the path to your test directory.
The reader runs a copy of itself in the sandbox and checks for `PermissionDenied`.
The [status example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_status.rs) shows which components you need.
Neither example installs anything.

```powershell
cargo run -p cageforge-windows --features embedded-helpers --example windows_status
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo acl --trace
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo mxc
```

Expect `Acl: public.txt readable, private.txt denied` or the same result with `Mxc`.
The first launch uses Auto. Choose `acl` or `mxc` to require that backend.
On ACL, `--trace` also looks for the reader's failed open of `private.txt`.
A matching event shows the file path and `NTSTATUS 0xc0000022` (access denied).
Windows can omit the event. The reader still checks both files.
See [Windows diagnostic auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing).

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
| Proxy | The command and its verified children share a restricted route. | The Offline account and PSEC support a verified route for the client and its children. |
| Direct | All IP destinations. Private network traffic can flow in both directions. | Online account. Requires PSEC 1.x (at least 1.1) with host loopback support. |

[CIDR rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules) use Proxy on both engines. Its IPv4 listener
accepts requests for IPv4 and IPv6 destinations. If `cmd.exe` starts
`curl.exe`, the same rules apply to both processes.

If a batch file gets `Access is denied` on MXC, try
[quoting the executable path inside the script](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#cmd-and-batch-files)
even when the path has no spaces.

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
