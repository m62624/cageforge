> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

Run commands on Windows with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a Windows system program.
The [cageforge](https://crates.io/crates/cageforge) facade embeds the helpers by default.

Use `cageforge-cli doctor` to see the selected backend.
The default `Auto` selects MXC on supported hosts and ACL elsewhere.
MXC starts a ProcessContainer for each command under the current account.
It uses exact paths and leaves NTFS permissions in place. Only ACL supports filesystem globs.
A policy error stops the launch. Cageforge never retries on another backend.

Use `windows_os_pipes()` only if you accept Windows pipe permissions.
With MXC, writable paths also require `windows_os_sockets()`. This includes `Temp::Private`.
Use ACL for private temp with Unix sockets disabled. IP access stays separate.
Use ACL for Proxy with private temp. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
ACL uses two local users and can start large projects more slowly than MXC.
See [setup options](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection) and [how to disable CLI warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).

On ACL and MXC, `session.extend(grant)` applies to future commands only.
A running service and its children keep their original rights. If the service needs
the new access, restart it from the updated session when safe.

Use the `cageforge` crate for both examples. Start in a directory that contains `job.log`.

1. Start a `Session` for repeated commands. The path rule grants access to this directory.

```rust,ignore
let sandbox = cageforge::Sandbox::builder()
    .path(".", cageforge::Access::Read)
    .windows_os_pipes()
    .build()?;
let session = sandbox.start()?;
for word in ["error", "stop"] {
    session.command(r"C:\Windows\System32\findstr.exe").args([word, "job.log"]).status()?;
}
session.shutdown()?;
```

2. Use `OneShot` for a single command with the same settings.

```rust,ignore
sandbox.one_shot().command(r"C:\Windows\System32\findstr.exe").args(["error", "job.log"]).status()?;
```

Pass the full path of the program directly to `command`.
With MXC, `cmd /c` can fail when it starts a program by its full path.

Windows PowerShell 5.1 can start its file provider at the drive root.
Use `[Environment]::CurrentDirectory` to resolve paths inside the workspace.
Keep the drive root private.

Some tools also list the parent directory. For a single file outside the
workspace, `findstr` can fail even with read access. In PowerShell, use
`[IO.File]::ReadAllText($path)` with the exact path.

## Windows requirements and setup

ACL and the MXC proxy require installation. If you use [cageforge-windows](https://crates.io/crates/cageforge-windows) directly, embedding is off by default.
For these examples, run `cargo add cageforge-windows --features embedded-helpers`.
The default `bundled-helpers` feature tells the backend where to find separate files.
If you already use the facade, import the setup types from `cageforge` instead.
For a [custom helper pair](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust), pass the verified files to `WindowsSetupConfig::with_helpers`.

Use `stats()` to list projects. Stop active sessions before cleanup.
Preview with `prune(Some(id), true)`. Pass `false` to restore permissions.
Use `prune(None, false)` to release all projects and keep the installation.

Use the mode you pass to `WindowsBackendConfig::with_backend`.
Set `uses_proxy` to `true` only for Proxy. MXC Offline and Direct skip setup.
ACL requires setup for every network mode.

Run this check from your installer with the user's approval. `status()` reads
the installation without elevation or recovery. `Ready` can refer to a different
backend. Add only the missing component. Check the reason for `Stale` before
you repair the installation.
On upgrade, check `status()` even if MXC needs no setup. For
[`WindowsSetupStaleReason::LegacyAcl`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`install()` keeps ACL. For MXC alone, wait for `uninstall()` to succeed before
you call `install_for(WindowsSetupTarget::Mxc)`.

```rust,no_run
#[cfg(windows)]
fn ensure_setup(
    requested: cageforge_windows::WindowsBackendMode,
    uses_proxy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use cageforge_windows::{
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

For the ACL runner below, call `ensure_setup(WindowsBackendMode::Acl, false)?`.
Use `verify()` only when you want to allow recovery of interrupted state updates.
Stop all commands and close the backends before you repeat `install`.
Each user has one [setup directory](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#owner-setup). Use that directory again for repairs.
Windows can ask for approval again.
See [Windows setup and removal](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) for the accounts, helpers and firewall rules.

## Check the installed runner

Create a backend after setup. This step checks the protected installation without requesting elevation.

```rust,no_run
use cageforge_windows::{WindowsBackend, WindowsBackendConfig, WindowsBackendMode};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = WindowsBackend::new(WindowsBackendConfig::new().with_backend(WindowsBackendMode::Acl))?;
    if let Some(path) = backend.command_runner_path() {
        println!("Verified runner {}", path.display());
    }
    Ok(())
}
```

## How it works

The ACL runner starts each command with a [restricted token](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
A [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) controls the process tree.
Cageforge records changes to [file permissions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#filesystem-transaction) so it can restore them after use.

### Windows named pipes

The default [`strict` mode](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) blocks launch even when IP networking is off.
Cageforge cannot isolate all user-created pipes on Windows.
If you accept Windows pipe permissions, set `windows_named_pipe_mode = "os_policy"`
in the [Windows profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) or call `windows_os_pipes()` on the [Rust command](https://docs.rs/cageforge/latest/cageforge/#run-a-command).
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

The backend checks the [required functions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements) before launch.
If you get `windows_psec_unavailable`, check Microsoft's
[Windows build table](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md)
and [network requirements](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/networking.md).

## Windows diagnostic auditing

With ACL, use `--diagnostic-trace=full` before `run` to see file paths and open results when Kernel-File is available.
For [file auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing), check both File System and Handle Manipulation for denied opens.
The Security log can also show reads and [blocked connections](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#outbound-connection-denials).
