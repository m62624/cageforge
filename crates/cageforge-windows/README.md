> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

Run commands under a dedicated Windows account with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a Windows system program.
The [cageforge](https://crates.io/crates/cageforge) facade embeds the helpers by default.

## Windows requirements and setup

If you use [cageforge-windows](https://crates.io/crates/cageforge-windows) directly, embedding is off by default.
For these examples, run `cargo add cageforge-windows --features embedded-helpers`.
The default `bundled-helpers` feature tells the backend where to find separate files.
If you already use the facade, import the setup types from `cageforge` instead.
Check the setup for the signed-in user. Ask for administrator approval only if setup is missing.

```rust,no_run
use cageforge_windows::{WindowsSetup, WindowsSetupConfig, WindowsSetupStatus};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let setup = WindowsSetup::new(WindowsSetupConfig::new());
    if matches!(setup.status()?, WindowsSetupStatus::Missing { .. }) {
        setup.install()?;
    }
    let details = setup.verify()?;
    println!("Setup directory {}", details.state_directory().display());
    Ok(())
}
```

`status` can report `Stale`. In that case, `verify` returns an error.
Stop all commands before you repair the installation.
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

The runner starts each command with a restricted token.
A [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
controls the process tree. See the [Windows backend](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md).

## Windows named pipes

The backend refuses strict pipe isolation. If the sandbox token and the server's pipe permissions are sufficient,
select `os_policy` in the [Windows section](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml).
See the [Rust command](https://docs.rs/cageforge/latest/cageforge/#run-a-command) for the equivalent API.

## Windows builds for network access

Offline commands do not need a process security environment (PSEC).
Direct and proxy connections require PSEC. Direct mode also requires host loopback support.
For network access, review the [local socket setting](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#first-launch-and-local-ipc).

If you get `windows_psec_unavailable`, check Microsoft's
[Windows build table](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md)
and [network requirements](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/networking.md).
The backend checks the functions available on your computer before launch.
