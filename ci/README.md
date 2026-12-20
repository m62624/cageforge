# Cageforge CI

Open **classify changes** in the [CI workflow](../.github/workflows/ci.yml) to
see why the run selected each platform. The run summary lists the common,
Python, JVM and CLI matrices and the required jobs. **CI passed** fails if
any required job is missing, skipped, cancelled or unsuccessful. A packaging
run also needs the Windows installer and embedded consumer results.

## Pull requests

[Change selection](routing/changes.py) considers both paths of a rename and
the old path of a deletion. Changes to multiple backends combine their
platforms. The [host matrices](routing/matrices.py) use the same
[target and helper definitions](dist/targets.py) as the archive checks.

| Input | Checks |
| --- | --- |
| Linux backend or Bubblewrap | Linux, including the native VM, offline sockets and ARM64 trace |
| macOS backend | macOS, including native Seatbelt tests |
| Windows backend | Windows Server and Windows 11 ARM64, including feature combinations |
| Shared Rust code, lockfile, shared CI or unknown inputs | All platforms |
| CLI alone | CLI tests on all platforms. Its manifest also selects all CLI builds and packaging |
| Python or JVM adapter alone | The affected binding on all platforms. JVM changes also run native backend checks |
| Root or CI README and specifications | Local Markdown links and generated manual consistency |
| Shared crate README | Common tests and doctests on all platforms. Native and CLI READMEs follow their crates |
| Diagnostic tables, configuration examples | Normal implementation tests, including native consumers |
| Release notes and label rules | Release metadata validation |
| [Download catalog](artifacts.toml) alone | Validate changed pins with the trusted reader from main |
| Packaging, helper entry points, dist configuration or WiX | Additional six-target distribution checks |

Each backend selects its common tests, Python and JVM consumers, and CLI
builds for x64 and ARM64. A separate Ubuntu job runs workspace metadata,
formatting, release contracts, a publication dry run and rustdoc even for
a Windows-only change. Binding checks wait for Rust checks. Only Linux
consumers need the Linux QEMU jobs. CLI builds and installer checks wait for
the selected tests and bindings.

Common checks publish a short-lived host bundle for the selected bindings
in the same run. [Staging](dist/stage_binding.py) verifies the checkout
commit, package version, architecture, archive and individual file hashes
before copying any helpers. Distribution builds use independent per-target
bundles so the release compiler and system library baseline stay intact.

Use the `sandbox-linux`, `sandbox-macos` or `sandbox-windows` label to add
a native check. In **Run workflow**, select a sandbox to add it to workspace
checks or select `scope=full` for all native, binding and CLI checks.

## Main and releases

For an ordinary squash merge, [the verifier](routing/reuse.py) checks the
associated same-repository PR, its final head and the latest CI run. The
successful **CI passed** step records the PR number and GitHub test merge SHA.
The test merge must have the previous main and PR head as its parents.
The tested tree, PR head tree and resulting main tree must agree because
the trusted Linux VM downloads the PR head directly.

A changed base, different contents, direct push, CI edits, incomplete evidence,
rerun or API error falls back to full checks. Catalog-only updates retain
their pin validation. [Version synchronization](release/release-sync.py)
requires its own proof from the published release and the exact version diff.

A release always validates the versioned candidate in full. After tagging,
the [packaging workflow](../.github/workflows/cli-packages.yml) builds six
native bundles and checks the global manifest, checksums, installers,
private Cargo registry and standalone Rust consumers. Python and JVM use
those same release bundles. The crates.io job compares the Cargo packages
with the tested registry before requesting a publishing token.

## Local checks

From the repository root, use Python 3.11 or newer. Routing tests use temporary
Git repositories and simulate GitHub responses. The two release metadata
checks also need PyYAML (CI uses 6.0.3) and Node.js for the label rules.

```sh
python3 ci/checks/check-links.py
python3 ci/cli/cli-manual.py
python3 ci/routing/test-ci-routing.py
python3 ci/routing/test-reuse.py
python3 ci/routing/test-artifacts.py
python3 ci/release/check-release-metadata.py
python3 ci/release/test-release-sync.py
actionlint .github/workflows/*.yml
```

With the workspace version of cargo-dist, jq and Ruby installed, run
`bash ci/release/check-release-workflows.sh` to check the release plan and
simulated archives without publishing.

## Build from a Git checkout

Published Cargo packages contain native resources. A checkout omits the
generated executables. Prepare the host resources before trying a local CLI
or a path dependency.

```sh
python3 ci/dist/prepare-native-helpers.py
cargo build --locked -p cageforge-cli
```

For a local application, point Cargo at `crates/cageforge`. To install the
CLI use `cargo install --locked --path crates/cageforge-cli`. Repeat preparation
after helper or workspace version changes. The script invokes Cargo with
embedding disabled, verifies the architecture and writes ignored files under
the native crate's `native-assets/TARGET`. Build scripts never call Cargo or
download executables.

## Directory map

| Directory | Responsibility |
| --- | --- |
| [bindings](bindings/) | Shared Python and JVM process fixture |
| [checks](checks/) | Workspace metadata, links and common Cargo commands |
| [cli](cli/) | CLI checks, examples, tracing and offline manual generation |
| [dist](dist/) | Native resources, archives, installers and external consumers |
| [native](native/) | Windows and macOS backend checks |
| [release](release/) | Publication contracts, metadata and version synchronization |
| [routing](routing/) | Platform selection, CI reuse, required checks and artifact pins |
| [vm](vm/) | Linux virtual machines and guest suites |
