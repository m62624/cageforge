> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-macos

Run commands under macOS Seatbelt with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a property list with `plutil`.

Cageforge is an OS-level process sandbox. It runs programs directly on your
Mac without starting a virtual machine. Seatbelt applies your file and
network rules to installed tools such as `plutil` and the libraries they load.
Changes to writable files persist after the command exits.

Use this crate to prepare and start a [command directly](https://docs.rs/cageforge-macos/latest/cageforge_macos/#read-a-file).
For [sessions](https://docs.rs/cageforge-macos/latest/cageforge_macos/#run-a-session), use the Rust facade.
Run as the signed-in user with [launchd](https://docs.rs/cageforge-macos/latest/cageforge_macos/#macos-requirements).
The default system paths include tools, frameworks and libraries.
[Read access](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution)
also lets a command run programs and load libraries from the allowed paths
when macOS permits it.

## Prepare a backend

To use only [cageforge-macos](https://crates.io/crates/cageforge-macos), run
`cargo add cageforge-macos --features embedded-helpers`.
The native crate leaves embedding off by default so you can ship the launcher separately.
With this feature, `MacosBackend::new` prepares the helper automatically.
Check the directory that contains the verified files.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _backend = MacosBackend::new(MacosBackendConfig::new())?;
    let files = helpers().resolve()?;
    eprintln!("Verified files in {}", files.directory().display());
    println!("Seatbelt ready");
    Ok(())
}
```

Expect `Seatbelt ready` and the path to the verified files.
The source directory can be read-only. For each command, Cageforge checks
the helper and starts a [private copy](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#native-helper-distribution)
through launchd. For a custom build, supply [your own trusted manifest](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#building-trusted-helpers).

## Run a session

Run `cargo add cageforge` for `Session` and `OneShot`.
The [cageforge](https://crates.io/crates/cageforge) crate includes the helpers by default.

Create `job.log` in an empty directory with `start`, `ready` and `done` on separate lines.
Run the examples from that directory. Both can read the whole directory and run offline.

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

### Change access during a session

With [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes),
[`session.apply(grant)`](https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply) changes access for new commands in the same session.
A new grant can [reopen a port](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs) closed by `apply()`.
[Initial denies and owner limits](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) still apply.

A running script and any children it starts later keep their original Seatbelt profile.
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

## Set a time limit

Use `cageforge-macos` with `embedded-helpers`. Select the verified files and set a 20-second default timeout.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = helpers().embedded()?;
    let timeout = Duration::from_secs(20);
    let config = MacosBackendConfig::new()
        .with_helpers(&files)?
        .with_default_timeout(timeout)?;
    let _backend = MacosBackend::new(config)?;
    println!("Timeout {} s", timeout.as_secs());
    Ok(())
}
```

## Read a file

Use only `cageforge-macos` with `embedded-helpers`. In an empty directory, create
`public.txt` and `private.txt` with one line of text, `demo`. Run the program there.
The policy permits reads in that directory except for `private.txt` and disables networking.

```rust,no_run
use cageforge_macos::{
    Access, BackendRequest, CommandRequest, CompositionRequest, FilesystemPolicy,
    FilesystemRule, MacosBackend, MacosBackendConfig, NetworkPolicy, PathResolutionContext,
    PathSelector, PolicyCeiling, SandboxPolicy, StdioSpec, compose,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backend = MacosBackend::new(MacosBackendConfig::new())?;
    let directory = std::env::current_dir()?;
    let paths = PathResolutionContext::new()
        .with_workspace_root(&directory)?
        .with_current_directory(&directory)?
        .with_minimal_path("/bin")?
        .with_minimal_path("/usr")?;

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

Run the [read example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/examples/macos_read.rs)
from a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
It first checks that you can read both files outside the sandbox.

```sh
directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-macos --features embedded-helpers --example macos_read -- "$directory"
```

Expect `public.txt exit 0` and `private.txt exit 1`. The example verifies that
`cat` reads `demo` from the public file and no data from the private file.
Delete the temporary directory after the check.

## How macOS restricts a command

For each command, `/usr/bin/sandbox-exec` applies a separate [Seatbelt profile](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#host-and-policy).
A temporary [`launchd` service](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#process-ownership) tracks the command and its descendants.
When you restrict destinations, the command uses its own [network gateway](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#network-and-local-ipc).
For a [CIDR rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules) such as `192.168.0.0/24:443`,
Seatbelt allows the client to reach the proxy. The proxy checks the destination.

## macOS requirements

For a tool outside the system runtime, grant read access to its executable
and the libraries it loads. See the [macOS example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-programs).

Run as the signed-in user in a [session with launchd](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#first-run).
Use `pwd -P` to find a [physical helper directory](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#macos-helper-directory) without symbolic links.
See the [execution API](https://docs.rs/cageforge/latest/cageforge/#unified-execution-api) to start a process.
