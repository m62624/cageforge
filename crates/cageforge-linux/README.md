> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-linux

Run commands on Linux with the native backend for [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to test a program with its actual files.
The [cageforge](https://crates.io/crates/cageforge) facade embeds the helpers by default.

The default runtime includes system tools, TLS certificates and the Nix store when present.
Each command gets separate mounts and streams. A session reuses verified helpers.

Use the `cageforge` crate for both examples. Start in a directory that contains `job.log`.

1. Start a `Session` for repeated commands. The path rule grants access to this directory.

```rust,ignore
let sandbox = cageforge::Sandbox::builder()
    .path(".", cageforge::Access::Read)
    .build()?;
let session = sandbox.start()?;
for word in ["error", "stop"] {
    session.command("/usr/bin/grep").args([word, "job.log"]).status()?;
}
session.shutdown()?;
```

2. Use `OneShot` for a single command with the same settings.
   Add `.temp(cageforge::Temp::Private)` before `build()` if the program needs temporary files.

```rust,ignore
sandbox.one_shot().command("/usr/bin/grep").args(["error", "job.log"]).status()?;
```

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md),
`session.extend(grant)` gives future commands new mounts. A running shell
and its later children keep the original mounts. Restart the service from
the updated session when it is safe. Use `session.close(timeout)` to let
admitted commands finish before you release the session.

## Check the selected Bubblewrap

If you use [cageforge-linux](https://crates.io/crates/cageforge-linux) directly, embedding is off by default.
For these examples, run `cargo add cageforge-linux --features embedded-helpers`.
The backend checks the system copy first. It can use the packaged copy if the system copy is missing or incompatible.

```rust,no_run
use cageforge_linux::{LinuxBackend, LinuxBackendConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = LinuxBackend::new(LinuxBackendConfig::new())?;
    println!("{:?} {}", backend.bubblewrap_origin(), backend.bubblewrap_path().display());
    Ok(())
}
```

## Use only the packaged copy

Prepare the files before the first command. Set a default time limit for the backend.

```rust,no_run
use cageforge_linux::{LinuxBackend, LinuxBackendConfig, helpers};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = helpers().embedded()?;
    let config = LinuxBackendConfig::new()
        .with_helpers(&files)?
        .with_bundled_bubblewrap()
        .with_default_timeout(Duration::from_secs(30))?;
    let backend = LinuxBackend::new(config)?;
    println!("Launcher {}", backend.hardening_helper_path().display());
    println!("Bubblewrap {}", backend.bubblewrap_path().display());
    Ok(())
}
```

## How it works

[Bubblewrap](https://github.com/containers/bubblewrap) uses namespaces and mounts to control [which files the command sees](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#filesystem).
The [launcher](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#helper-and-hardening) limits system calls with seccomp.
When you restrict destinations, a [gateway](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#network-and-local-ipc) checks each connection.

## Linux requirements

Run `cageforge-cli doctor` as the user who will run the command.
Check [host permissions](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#host-requirements) if the kernel blocks user namespaces or procfs mounts.
The kernel must support [close_range](https://man7.org/linux/man-pages/man2/close_range.2.html) with `CLOSE_RANGE_CLOEXEC` (Linux 5.11 or a backport).
The packaged executable still needs compatible system libraries, including glibc and libcap.

- For HTTPS, allow the server and the CA file. See the [curl example](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file).
- For an offline Unix socket, grant the exact path and make it visible to the command.
  Run `cageforge-cli doctor` to check [Landlock](https://docs.kernel.org/userspace-api/landlock.html) `RESOLVE_UNIX` support.
  Offline commands without socket grants do not need Landlock.

See [cageforge-bwrap](https://crates.io/crates/cageforge-bwrap) for the packaged executable
and [the execution API](https://docs.rs/cageforge/latest/cageforge/#unified-execution-api) to start a process.
