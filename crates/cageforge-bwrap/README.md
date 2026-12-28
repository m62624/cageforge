> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-bwrap

Build or load the Linux Bubblewrap executable for [Cageforge](https://github.com/m62624/cageforge).
To check which copy the backend selects, see the [Linux guide](https://docs.rs/cageforge-linux/latest/cageforge_linux/#check-the-selected-bubblewrap).

## Build a local copy

From the [source checkout](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout),
use a C compiler, `pkg-config` and the development files for `libcap`.
The default `build-from-source` feature uses the source in this crate.

```sh
cargo run --locked -p cageforge-bwrap -- --output target/tools/bwrap
target/tools/bwrap --version
```

Look for version `0.13.1`. The tool writes `bwrap.sha256` next to the executable.

## Inspect the packaged copy

For a Linux application, disable default features and enable `embedded`.
Cargo selects the x86-64 or ARM64 resource for the target.
This example reads the executable and its expected digest without starting it.

```rust
use cageforge_bwrap::{bundled_bubblewrap, bundled_bubblewrap_sha256};

fn main() {
    let data = bundled_bubblewrap();
    println!("{} bytes", data.len());
    println!("SHA-256 {}", bundled_bubblewrap_sha256());
}
```

## Which copy runs?

By default, [cageforge-linux](https://crates.io/crates/cageforge-linux) checks the [system copy](https://github.com/m62624/cageforge/blob/main/specs/0015-bundled-bubblewrap.md#runtime-selection) first.
If the system copy is missing or incompatible, the backend can use a
[packaged copy](https://github.com/m62624/cageforge/blob/main/specs/0015-bundled-bubblewrap.md#security-invariants) after verifying its SHA-256 digest.
Enable `bundled-bubblewrap` on `cageforge-linux` to include that fallback.
If the namespace check fails, the backend stops.

The [Bubblewrap source](https://github.com/containers/bubblewrap/tree/v0.13.1)
retains its [LGPL-2.1-or-later license](https://github.com/m62624/cageforge/blob/main/licenses/bubblewrap-COPYING).
See the [source record](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md#bundled-third-party-source).
