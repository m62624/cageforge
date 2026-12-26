> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-macos

Run commands under macOS Seatbelt with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a property list with `plutil`.
The [cageforge](https://crates.io/crates/cageforge) facade embeds the helpers by default.

The default runtime includes system tools, frameworks and libraries.
Set `runtime.executable_roots` separately for custom executables.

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
`session.extend(grant)` changes access for future commands. A running
service and its children keep their Seatbelt profile. Restart the service
from the updated session when safe. To run a tool outside the system
directories, set its executable root separately.

## Prepare a backend

If you use [cageforge-macos](https://crates.io/crates/cageforge-macos) directly, embedding is off by default.
For these examples, run `cargo add cageforge-macos --features embedded-helpers`.
Create one backend for your application. Check where it put the helper.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _backend = MacosBackend::new(MacosBackendConfig::new())?;
    let files = helpers().resolve()?;
    println!("Verified files in {}", files.directory().display());
    Ok(())
}
```

## Set a time limit

Select the verified files from the first example.
Use a 20-second limit for commands that request the backend default.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = helpers().resolve()?;
    let config = MacosBackendConfig::new()
        .with_helpers(&files)?
        .with_default_timeout(Duration::from_secs(20))?;
    let _backend = MacosBackend::new(config)?;
    Ok(())
}
```

## How it works

For each command, `/usr/bin/sandbox-exec` applies a separate [Seatbelt profile](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#host-and-policy).
A temporary [`launchd` service](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#process-ownership) tracks the command and its descendants.
When you restrict destinations, the command uses its own [network gateway](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#network-and-local-ipc).

## macOS requirements

Seatbelt checks file access and the right to map executable code separately.
For a tool outside the system runtime, specify its
[executable directories](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-executable-runtime-roots).
An extra read rule alone can leave the program unable to load a library.

Run as the signed-in user in a [session with launchd](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#first-run).
Use `pwd -P` to find a [physical helper directory](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#macos-helper-directory) without symbolic links.
See the [execution API](https://docs.rs/cageforge/latest/cageforge/#unified-execution-api) to start a process.
