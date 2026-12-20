# Cageforge development and CI

## Build from a Git checkout

Published Cargo packages already contain their native resources. A source
checkout omits the generated executables. From the workspace root run the
following commands for your host before trying a local CLI or path dependency.

```sh
python3 ci/dist/prepare-native-helpers.py
cargo build --locked -p cageforge-cli
```

For a local application, point Cargo at `crates/cageforge`. To install the
local CLI use `cargo install --locked --path crates/cageforge-cli`.
Repeat preparation after changes to a helper or the workspace version.
The script invokes Cargo with embedding disabled, validates the executable
architecture and writes ignored inputs under the native crate's
`native-assets/TARGET`. No build script calls Cargo or downloads executables.

## Directory map

| Directory | Purpose |
| --- | --- |
| [bindings](bindings/) | Shared process fixture for Python and JVM tests |
| [checks](checks/) | Workspace metadata and common Rust packages |
| [cli](cli/) | CLI checks, examples, tracing and offline manual generation |
| [dist](dist/) | Native resources, archives, Cargo packages, installers and external consumer |
| [native](native/) | Windows and macOS backend checks |
| [release](release/) | Publication contracts, release metadata and version synchronization |
| [routing](routing/) | Change detection and verification of the [artifact catalog](artifacts.toml) |
| [vm](vm/) | Linux virtual machines and guest suites |

## Release inputs

The native build matrix produces one bundle per target. Global packaging
checks the six helper archives and their checksums alongside the dist upload
list. A disposable checkout stages the verified inputs for Cargo packaging.
The private test registry carries those packages to fresh native runners.
Only the publication job can upload to crates.io. It compares the Cargo
archives against the tested set before requesting a publishing token.
