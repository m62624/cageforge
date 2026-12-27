> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-linux

Run commands on Linux with the native backend for [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to test a program with its actual files.

The default system paths include system tools, TLS certificates and the Nix store when present.
Each command gets separate mounts and streams. A session reuses verified helpers.

## Run a session

For these two examples, run `cargo add cageforge`. The [facade](https://crates.io/crates/cageforge) embeds the helpers by default.
In an empty directory, save `start`, `error: missing input` and `stop` on separate lines in `job.log`.
Run the examples from that directory.
The path rule lets both commands read that directory. Network access is off.

```rust,ignore
use cageforge::{Access, RunError, Sandbox};
use std::time::Duration;

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let session = sandbox.start()?;
    for word in ["error", "stop"] {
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

Expect `2:error: missing input` and `3:stop`. The time limit applies to each search.

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md),
`session.apply(grant)` changes access for new commands in the same session.
A running script and any children it starts later keep their original mounts.
If a service needs the new access, stop it when safe and restart it with `session.command(...)`.

A script that waits for a signal is still active.
Use [`session.wait_idle(timeout)`](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime) to wait and keep the session open.
To end the session, use `session.close(timeout)` to wait or `session.shutdown()` to stop the remaining commands.

## Run one command

Use `OneShot` for one search. Add `.temp(cageforge::Temp::Private)` before `build()` if the tool needs temporary files.

```rust,ignore
use cageforge::{Access, RunError, Sandbox};

fn main() -> Result<(), RunError> {
    let sandbox = Sandbox::builder().path(".", Access::Read).build()?;
    let result = sandbox
        .one_shot()
        .command("/usr/bin/grep")
        .args(["-n", "error", "job.log"])
        .output()?;
    assert!(result.status.success());
    print!("{}", String::from_utf8_lossy(&result.stdout));
    Ok(())
}
```

Expect `2:error: missing input`.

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

## Use only the packaged copy

Select the verified files explicitly. Set a 30-second limit for commands that use the backend default.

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

Use only `cageforge-linux` with `embedded-helpers`. Create `public.txt` and `private.txt`
in the current directory. Put `demo` on one line in each file.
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
It checks both files with the same read policy.

```sh
directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-linux --features embedded-helpers --example linux_read -- "$directory"
```

Expect `public.txt exit 0` and `private.txt exit 1`. The example checks the output bytes
and waits for each child. Delete the temporary directory after the check.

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
