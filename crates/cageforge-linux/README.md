> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-linux

Run commands on Linux with the native backend for [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to test a program with its actual files.

## Prepare the backend

The [cageforge](https://crates.io/crates/cageforge) facade embeds helpers by default.
The [cageforge-linux](https://crates.io/crates/cageforge-linux) crate leaves embedding off so you can ship them separately.
To include the Linux launcher and Bubblewrap, run `cargo add cageforge-linux --features embedded-helpers`.

With the default configuration, `LinuxBackend::new` prepares embedded files automatically.
This example selects the verified files explicitly. It prints `Bubblewrap ready` on success.

```rust,no_run
use cageforge_linux::{LinuxBackend, LinuxBackendConfig, helpers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = helpers().embedded()?;
    let config = LinuxBackendConfig::new().with_helpers(&files)?.with_bundled_bubblewrap();
    let _backend = LinuxBackend::new(config)?;
    println!("Bubblewrap ready");
    Ok(())
}
```

## Check read access

Run the [read example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/examples/linux_read.rs)
from a checkout with the [helper assets](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
Both files must be readable by the host. The policy lets `cat` read the directory and denies
`private.txt`. It disables network access.

```sh
directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-linux --features embedded-helpers --example linux_read -- "$directory"
```

Expect `public.txt exit 0` and `private.txt exit 1`. The example checks the output bytes
and waits for each child. Delete the temporary directory after the check.
Use the [facade](https://docs.rs/cageforge/latest/cageforge/) for a session with more than one command.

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
