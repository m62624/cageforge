> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-linux

Run commands on Linux with the native backend for [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to test a program with its actual files.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.
The examples use your installed `grep` and its libraries. They allow reads
in the current directory and block network access. If you allow writes,
changes persist after the command exits.

Use this crate to prepare and start a [command directly](https://docs.rs/cageforge-linux/latest/cageforge_linux/#read-a-file).
For [sessions](https://docs.rs/cageforge-linux/latest/cageforge_linux/#run-a-session), use the Rust facade.
Check [host requirements](https://docs.rs/cageforge-linux/latest/cageforge_linux/#linux-requirements) first.
The default system paths include system tools, TLS certificates and the Nix store when present.

## Run a graphical application

Use `SandboxPolicy::with_linux_gui(LinuxGuiMode::Auto)` offline or with
[Proxy](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md).
The application must use the proxy to reach allowed destinations.
Direct networking and external IPC are unavailable. The application and its children use a
private display for that command. Each new command gets its own display.
[Check desktop requirements and tested applications](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux)
before choosing X11 or Wayland. Console commands need no display.

## Check the selected Bubblewrap

To use only [cageforge-linux](https://crates.io/crates/cageforge-linux), run
`cargo add cageforge-linux --features embedded-helpers`.
The native crate leaves embedding off by default so you can ship the files separately.
With this feature, `LinuxBackend::new` prepares the launcher and Bubblewrap automatically.
It checks the system copy first and can use the packaged copy if necessary.

```rust,no_run
use cageforge_linux::{LinuxBackend, LinuxBackendConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = LinuxBackend::new(LinuxBackendConfig::new())?;
    eprintln!("{:?} {}", backend.bubblewrap_origin(), backend.bubblewrap_path().display());
    println!("Bubblewrap ready");
    Ok(())
}
```

Expect `Bubblewrap ready`. The program also prints the source and path of the selected executable.

## Run a session

Run `cargo add cageforge` for `Session` and `OneShot`.
The [cageforge](https://crates.io/crates/cageforge) crate includes the helpers by default.

Create `job.log` in an empty directory with `start`, `ready` and `done` on separate lines.
Run the examples from that directory.

```rust,ignore
use cageforge::{Access, RunError, Sandbox};
use std::time::Duration;

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let session = sandbox.start()?;
    for word in ["ready", "done"] {
        let result = session
            .command("/usr/bin/grep")
            .args(["-n", word, "job.log"])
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

With `Access::Read`, a command can also [run binaries from the directory](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution)
if Linux allows execution there.

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes),
[`session.apply(grant)`](https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply) changes access for new commands in the same session.
A new grant can [reopen a port](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs) closed by `apply()`.
[Initial denies and owner limits](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) still apply.

A running script and any children it starts later keep their original mounts.
If a service needs the new access, stop it when safe and restart it with `session.command(...)`.

A [script that waits for a signal](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime) is still active.
Use `session.wait_idle(timeout)` to wait and keep the session open.
To end it, use `session.close(timeout)` to wait or `session.shutdown()` to stop the remaining commands.

## Run one command

Use `OneShot` for one search. Add `.temp(cageforge::Temp::Private)` before `build()` if the tool needs temporary files.

```rust,ignore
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

Expect `2:ready` with exit code 0.

## Use only the packaged copy

Use `cageforge-linux` with `embedded-helpers`. Select the packaged files and set a 30-second default timeout.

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
    eprintln!("Launcher {}", backend.hardening_helper_path().display());
    eprintln!("Bubblewrap {}", backend.bubblewrap_path().display());
    println!("Packaged Bubblewrap ready");
    Ok(())
}
```

## Read a file

Use only `cageforge-linux` with `embedded-helpers`. In an empty directory, create
`public.txt` and `private.txt` with one line of text, `demo`. Run the program there.
The policy permits reads in that directory except for `private.txt` and disables networking.

```rust,no_run
use cageforge_linux::{
    Access, BackendRequest, CommandRequest, CompositionRequest, FilesystemPolicy,
    FilesystemRule, LinuxBackend, LinuxBackendConfig, NetworkPolicy, PathResolutionContext,
    PathSelector, PolicyCeiling, SandboxPolicy, StdioSpec, compose,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = LinuxBackend::new(LinuxBackendConfig::new())?;
    let directory = std::env::current_dir()?;
    let mut paths = PathResolutionContext::new()
        .with_workspace_root(&directory)?
        .with_current_directory(&directory)?
        .with_minimal_path("/usr")?;
    for alias in cageforge_linux::linux_minimal_runtime_aliases() {
        paths = paths.with_minimal_path(alias)?;
    }

    let files = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), Access::Read),
        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("private.txt")?, Access::Deny),
    ]);
    let policy = SandboxPolicy::new(files, NetworkPolicy::disabled());
    let command = CommandRequest::from_argv(["/bin/cat", "public.txt"])?
        .with_stdio(StdioSpec::inherited());
    let env = command.environment();
    let owner = PolicyCeiling::new(policy.clone(), env.clone());
    let effective = compose(CompositionRequest::new(&policy, env, &owner))?;
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &paths)?;
    let mut child = backend.spawn(prepared)?;
    assert!(child.wait()?.success());
    Ok(())
}
```

Expect `demo`. The owner sets the same limits as the requested policy.
Use the same backend to prepare and start the command.

### Check read access

Run the [read example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/examples/linux_read.rs)
from a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
It first checks that you can read both files outside the sandbox.

```sh
directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-linux --features embedded-helpers --example linux_read -- "$directory"
```

Expect `public.txt exit 0` and `private.txt exit 1`. The example verifies that
`cat` reads `demo` from the public file and no data from the private file.
Delete the temporary directory after the check.

## How Linux restricts a command

[Bubblewrap](https://github.com/containers/bubblewrap) uses namespaces and mounts to control [which files the command sees](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#filesystem).
The [launcher](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#helper-and-hardening) limits system calls with seccomp.
When you restrict destinations, a [gateway](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#network-and-local-ipc) checks each connection.
To allow a subnet on one port, use a [CIDR rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules) such as
`192.168.0.0/24:443`. The client must use the HTTP or SOCKS5 proxy.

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
