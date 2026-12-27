> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-macos

Run commands under macOS Seatbelt with [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check a property list with `plutil`.

## Prepare the backend

The [cageforge](https://crates.io/crates/cageforge) facade embeds helpers by default.
The [cageforge-macos](https://crates.io/crates/cageforge-macos) crate leaves embedding off so you can ship them separately.
To include the macOS launcher, run `cargo add cageforge-macos --features embedded-helpers`.

With the default configuration, `MacosBackend::new` prepares embedded files automatically.
This example selects the verified files explicitly. It prints `Seatbelt ready` on success.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = helpers().embedded()?;
    let config = MacosBackendConfig::new().with_helpers(&files)?;
    let _backend = MacosBackend::new(config)?;
    println!("Seatbelt ready");
    Ok(())
}
```

## Check read access

Run the [read example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/examples/macos_read.rs)
from a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
Both files must be readable by the host. The policy lets `cat` read the directory and denies
`private.txt`. It disables network access.

```sh
directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-macos --features embedded-helpers --example macos_read -- "$directory"
```

Expect `public.txt exit 0` and `private.txt exit 1`. The example checks the output bytes
and waits for each child. Delete the temporary directory after the check.
Use the [facade](https://docs.rs/cageforge/latest/cageforge/) for a session with more than one command.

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
