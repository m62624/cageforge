> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

Run commands under a dedicated Windows account with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a Windows system program.
The [cageforge](https://crates.io/crates/cageforge) facade embeds the helpers by default.

An offline `Session` can reuse its runner. Each command gets a new process
tree and permissions check. Use `OneShot` for an independent launch.

## Windows requirements and setup

If you use [cageforge-windows](https://crates.io/crates/cageforge-windows) directly, embedding is off by default.
For these examples, run `cargo add cageforge-windows --features embedded-helpers`.
The default `bundled-helpers` feature tells the backend where to find separate files.
If you already use the facade, import the setup types from `cageforge` instead.
For a [custom helper pair](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#supplying-helpers-from-rust), pass the verified files to `WindowsSetupConfig::with_helpers`.

Use `stats()` to list projects. Stop active sessions before cleanup.
Preview with `prune(Some(id), true)`. Pass `false` to restore permissions.
Use `prune(None, false)` to release all projects and keep the installation.

Use `status()` for a read-only report. Use `verify()` when you need a ready
installation and want to allow recovery after an interrupted state update.
If you used `status()` to restore a missing primary file from a protected
backup, switch that call to `verify()`. A read-only check reports the missing
primary as an error even when a valid backup exists.

```rust,no_run
use cageforge_windows::{WindowsSetup, WindowsSetupConfig, WindowsSetupError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    let details = match setup.verify() {
        Err(WindowsSetupError::Missing { .. }) => setup.install()?,
        result => result?,
    };
    println!("Setup directory {}", details.state_directory().display());
    Ok(())
}
```

`status()` returns `Missing`, `Stale` or `Ready` on success. If setup is stale,
`verify()` returns an error.
Stop all commands and close the backends before you repeat `install`.
Each user has one [setup directory](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#owner-setup). Use that directory again for repairs.
Windows can ask for approval again.
See [Windows setup and removal](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) for the accounts, helpers and firewall rules.

## Check the installed runner

Create a backend after setup. This step checks the protected installation without requesting elevation.

```rust,no_run
use cageforge_windows::{WindowsBackend, WindowsBackendConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = WindowsBackend::new(WindowsBackendConfig::new())?;
    println!("Verified runner {}", backend.command_runner_path().display());
    Ok(())
}
```

## How it works

The runner starts each command with a [restricted token](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
A [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) controls the process tree.
Cageforge records changes to [file permissions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#filesystem-transaction) so it can restore them after use.

### Windows named pipes

The default [`strict` mode](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) blocks launch even when IP networking is off.
Cageforge cannot isolate all user-created pipes on Windows.
If you accept Windows pipe permissions, set `windows_named_pipe_mode = "os_policy"`
in the [Windows profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) or call `windows_os_pipes()` on the [Rust command](https://docs.rs/cageforge/latest/cageforge/#run-a-command).
The command can then open any pipe that allows its token.

### Windows builds for network access

The backend selects the [network mode](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#network-lowering) from your IP rules.
Windows Firewall and Windows Filtering Platform (WFP) block direct connections from the Offline account.
In Proxy mode, the program must use the HTTP or SOCKS5 proxy to reach allowed destinations.

| IP access | Account | Windows requirement |
| --- | --- | --- |
| Disabled | Offline | No process security environment (PSEC) required |
| [Proxy](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml) for restricted destinations | Offline | PSEC and a verified route to the gateway |
| [Direct](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/direct-network.toml) for unrestricted destinations | Online | PSEC 1.x (at least 1.1) with host loopback support |

Proxy and Direct also require Windows to control [Unix domain sockets](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#first-launch-and-local-ipc) separately from named pipes.
Set `unix_socket_mode = "enabled"` in the Windows network settings or call `windows_os_sockets()` on the Rust command.

The backend checks the [required functions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements) before launch.
If you get `windows_psec_unavailable`, check Microsoft's
[Windows build table](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md)
and [network requirements](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/networking.md).

## Windows diagnostic auditing

Use `--diagnostic-trace=full` before `run` to see file paths and open results when Kernel-File is available.
For [file auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing), check both File System and Handle Manipulation for denied opens.
The Security log can also show reads and [blocked connections](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#outbound-connection-denials).
