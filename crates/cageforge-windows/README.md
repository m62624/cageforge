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

## Check the installation

Add [cageforge-windows](https://crates.io/crates/cageforge-windows) with the
`embedded-helpers` feature. Start with this [status check](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_status.rs).
It reads the state without elevation or repair.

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

## Select a backend and run a command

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
For a single file, some tools also list the parent directory. In PowerShell, use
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

MXC Offline and Direct skip setup. ACL requires setup for every network mode.
A ready installation can refer to a different component. Request the user's approval
before you add the missing component in your installer.
On upgrade, check `status()` even if MXC needs no setup. For
[`WindowsSetupStaleReason::LegacyAcl`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`install()` keeps ACL. For MXC alone, wait for `uninstall()` to succeed before
you call `install_for(WindowsSetupTarget::Mxc)`.

Use `verify()` only when you want to allow recovery of interrupted state updates.
Stop all commands and close the backends before you repeat `install`.
Each user has one [setup directory](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#owner-setup). Use that directory again for repairs.
Windows can ask for approval again.
See [Windows setup and removal](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) for the accounts, helpers and firewall rules.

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
