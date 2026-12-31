# Work with Cageforge CI

Use the [CLI guide](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to try a published build.
Follow these steps to test a source checkout of [Cageforge](https://github.com/m62624/cageforge).

## Build from a Git checkout

Start in the repository root. Install Rust and Python 3.11 or later.
On Linux, use a C compiler, `pkg-config` and the development files for `libcap`.

<details>
<summary>Linux — rebuild Bubblewrap if the packaged copy requires a newer glibc</summary>

Rebuild it before you prepare the helpers.
This Linux command replaces the executable and checksum for your processor in the checkout.

```sh
cargo run --locked --release -p cageforge-bwrap -- \
  --output "crates/cageforge-bwrap/assets/linux-$(uname -m)/bwrap"
```

</details>

On all systems, build the native helpers and the CLI.

```sh
python3 ci/dist/prepare-native-helpers.py
cargo build --locked -p cageforge-cli
```

The Python script verifies the native files for your host.
Repeat this step after changes to a helper or the workspace version.
For a path dependency, point Cargo at `crates/cageforge` after this step.
For published packages, follow the [installation guide](https://github.com/m62624/cageforge/blob/main/INSTALL.md).

## Check crate boundaries

The `changes` job checks every workspace package before it selects jobs or
reuses a PR result. Run the same checks offline from the repository root.

```sh
bash ci/checks/check-workspace-metadata.sh
python3 ci/checks/test-crate-boundaries.py
python3 ci/checks/test-cli-targets.py
```

For a rejected dependency, check the named manifest, target and dependency
kind against the [allowed edges](https://github.com/m62624/cageforge/blob/main/ci/checks/crate_boundaries.py).
Keep test exceptions in dev-dependencies. Each package needs a local
`AGENTS.md` with its name, ownership, boundaries and verification steps.
Review [contract owners](https://github.com/m62624/cageforge/blob/main/specs/0003-crate-api-audit.md#contract-owners)
before changing a rule and cover the change with a failing example.

After Cargo has fetched the dependencies, inspect which backend the CLI
build selects. Add `--target` and a Rust target triple for a cross-build.

```sh
python3 ci/checks/crate_boundaries.py --cli default none all
```

This runs offline on the build host. The active graph must include only
the target's backend. Every CLI includes the TOML catalog. The minimal CLI
omits the parser. A separate check covers platform module guards.
Native tests check the behavior of the resulting commands and diagnostics.

## Check a change locally

Run these commands from the repository root.
Use relative links between Markdown files in `specs/`. Use `#heading` for
a section in the same file. The link check verifies the files and headings.
Use absolute URLs elsewhere. Link crate names to crates.io, Rust API
items to docs.rs (latest) and project files to GitHub on `main`.
The link check also compares the [TOML examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md),
[specifications](https://github.com/m62624/cageforge/blob/main/specs/README.md)
and [Rust examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/README.md)
with their indexes. After building documentation, check method links against the generated HTML.

```sh
python3 ci/checks/check-links.py
python3 ci/checks/test-check-links.py
bash ci/checks/cargo-common.sh doc --no-deps
python3 ci/checks/check-links.py --rustdoc target/doc
python3 ci/cli/cli-manual.py
python3 ci/cli/test_config_evidence.py
python3 ci/routing/test-ci-routing.py
python3 ci/routing/test-reuse.py
python3 ci/routing/test-artifacts.py
python3 ci/routing/test-warm-cache.py
python3 ci/release/check-release-metadata.py
python3 ci/release/test-release-sync.py
bash ci/release/check-release-workflows.sh
python3 ci/dist/test-binding-resources.py
python3 ci/api/contract.py
python3 ci/bindings/jvm-examples.py --discover
python3 -m unittest discover -s ci/api
```

The offline CLI suites run the first search in the root README and verify a denied read.
They also export the read-only TOML and run it, including both PowerShell versions on Windows.
Check the CLI, installed wheel and JVM consumer against the files in
[the shared catalog](https://github.com/m62624/cageforge/tree/main/crates/cageforge-config/templates).
The package check verifies the TOML bytes in the `cageforge-config` archive.
The native reports include the digest of each TOML printed by `manual examples`,
the backend and the outcome. Network tests replace the sample destination with
a local server and check both the hostname and the port.
The [CLI examples](https://github.com/m62624/cageforge/blob/main/ci/cli/readme_examples.py)
check a request against an owner ceiling and verify file selection and approval in a terminal. The
[build test](https://github.com/m62624/cageforge/blob/main/ci/cli/build-profile.py)
uses two local TLS servers and one test dependency. It denies each server
in turn, builds with an empty cache and rebuilds offline. The
[complete checkout build](https://docs.rs/cageforge-cli/latest/cageforge_cli/#build-cageforge-with-an-empty-cargo-cache)
uses the public registry and runs separately.

The Python and JVM suites check examples against the packaged guides. The Linux JVM
job checks the generated Javadoc for both timed and immediate session methods.

The workspace job runs `python3 ci/api/rust_api.py` for each supported OS.
Install the Rust toolchain and targets listed in [CI](https://github.com/m62624/cageforge/blob/main/.github/workflows/ci.yml).
For an intentional change, compile the reference checkout with the same
toolchain. Use `--baseline PATH` with a prepared `v0.17.0` checkout to regenerate
the Rust inventory and its `since_0_17` changes. Review
the differences and assign each operation in `ci/api/operations.json`.
Update both binding inventories and the native scenario. The final job
checks the selected build and consumer reports for the tested revision.

Select the `python` scope in a manual CI run to test the installed wheels
on Linux, macOS and Windows. CI and release builds use the [same Python versions](https://github.com/m62624/cageforge/blob/main/ci/dist/targets.py)
for regular and free-threaded CPython. Linux also tests the `abi3` wheel in QEMU.
The [binding runner matrix](https://github.com/m62624/cageforge/blob/main/ci/routing/matrices.py)
selects Linux x86-64, macOS arm64 and Windows x86-64 with ACL. Match each
native result to its tested wheel or JAR. The Windows 11 ARM64 integration
job also runs Java, Kotlin and both Python wheels on ACL and MXC. It builds
ARM64 packages with the same helpers used by the CLI.

Use JDK 17 or later to run `python3 ci/bindings/check-jvm-api.py path/to/cageforge.jar`.
The [JVM signature check](https://github.com/m62624/cageforge/blob/main/ci/bindings/check-jvm-api.py)
compares the compiled classes, overloads, nullability and JNI descriptors with
the reviewed contract. Use `--list` to inspect the verified entry points.
The Java and Kotlin consumers run separately against the same packaged JAR.
Linux runs both programs in QEMU.

The common component job runs the helper tests after preparing the native
archive. For each test binary, [the group check](https://github.com/m62624/cageforge/blob/main/ci/checks/test-ignored-group.sh)
lists the ignored tests with the same Cargo features and filter used for the
run. The selection must be nonempty and every selected test must pass.
New tests matching `helpers::` join their group automatically on supported targets.

Windows 11 ARM64 runs three parallel `all-features` jobs on separate machines.
**Setup** checks installation, upgrades and removal. **Backend** runs the PSEC
tests. **Integration** checks MXC, ACL sessions, builds and network profiles.
When CI selects Windows, all three jobs must pass before the separate
binding and packaging jobs start.

Before ACL setup, **Integration** checks the selected backend and runs every ignored `windows_mxc::`
test in the [launch suite](https://github.com/m62624/cageforge/blob/main/crates/cageforge/tests/launch/windows_mxc.rs).
An unavailable MXC backend or an empty test group fails this step.
After setup, `windows_network::` tests the facade and native profiles.
The CLI checks the [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) rules
with a local HTTP server and checks that rejected commands make no request.
For the argument tests, set `CAGEFORGE_WINDOWS_TEST_FIXTURE` to the built
`cageforge-windows-test-fixture.exe`. The child reports its arguments
directly to the test through stdout.

Windows Server 2025 runs the offline [network profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml)
with ACL. After setup, Windows 11 ARM64 runs the same file through the CLI,
the Rust facade and the Windows backend. A local HTTP server checks allowed requests.
The CLI also checks offline denial and rejected proxy destinations.
[The example suite](https://github.com/m62624/cageforge/blob/main/ci/cli/config-examples.py) fails for an untested TOML file.
Build, local IPC, on-demand approval and the macOS runtime use dedicated native tests.

To inspect the log profile without running its command, use the Rust example.

```sh
cargo run --locked -p cageforge --features config --example profile -- crates/cageforge-config/examples/log.toml
```

Use `cargo run --locked -p cageforge-upstream-review -- check` to validate the
[upstream review configuration](https://github.com/m62624/cageforge/blob/main/specs/0004-upstream-review-tool.md).
For release changes, see [release checks](https://github.com/m62624/cageforge/tree/main/ci/release).
The metadata checks use PyYAML and Node.js. The distribution checks use cargo-dist, jq and Ruby.

## Read a workflow result

Open **classify changes** in the [CI workflow](https://github.com/m62624/cageforge/blob/main/.github/workflows/ci.yml).
Its summary lists the selected systems and required jobs.
**CI passed** compares the selected matrices with their digest and the target catalog.
It requires every selected job, including the Linux consumer VMs and all three
Windows PSEC jobs when selected, to finish successfully. **Verify API evidence**
checks the reports for that selection. A missing native run remains unverified.
If a job shows `abandoned`, check its annotations in the original run.
GitHub can report this when no runner accepts the job. A later attempt can
show `cancelled` for the same job. Retry the affected job and its dependents.
Rerunning only **CI passed** checks the previous results again.

| Change | Checks |
| --- | --- |
| Native backend, its platform specification or Bubblewrap | Affected systems, their binding tests and CLI builds |
| Native backend and CLI source | The same checks, plus CLI tests on the other systems |
| Shared code, Cargo.lock or unclassified files | All systems |
| CLI only | CLI tests on all systems. Its manifest also selects builds and packages. |
| Shared binding adapter only | Common checks prepare helpers for both bindings on all systems. The Linux consumers run in QEMU. |
| Python or JVM only | The selected binding on all systems. JVM changes also select native tests. |
| Shared crate README, root README, installation guide, CI README or shared API specification | All systems, including binding consumers |
| API inventory, shared binding fixtures, configuration schema or examples | All systems, including binding consumers |
| Native, CLI or binding README and examples | Same checks as their crate |
| Only `AGENTS.md`, project charter, provenance or upstream review notes | Crate boundaries, repository links and the offline manual |
| [Download catalog](https://github.com/m62624/cageforge/blob/main/ci/artifacts.toml) only | Changed pins with the reader from `main` |
| Distribution inputs | Additional checks for installers, helper archives and Rust consumers |

The [selection rules](https://github.com/m62624/cageforge/blob/main/ci/routing/changes.py) check both paths of a rename.
An `AGENTS.md` change never excludes another file from the comparison.
Use `sandbox-linux`, `sandbox-macos` or `sandbox-windows` to add a native job.
For all checks, use **Run workflow** with `scope=full`.

## Main and releases

For a squash or two-parent merge, the [verifier](https://github.com/m62624/cageforge/blob/main/ci/routing/reuse.py)
checks the last run for the PR. Both **Verify selected jobs** and
**Verify API evidence** must have succeeded in that run's gate.
On a retry, the final attempt must include the completed job list and a new gate.
The verifier also checks both parents of the test merge and the resulting trees.
A changed base, CI edits or missing evidence require another run.
[Version synchronization](https://github.com/m62624/cageforge/blob/main/ci/release/release-sync.py) has separate checks.

Only `main` saves shared Rust dependencies. When a merge changes Cargo inputs
and reuses PR results, [Warm Rust caches](https://github.com/m62624/cageforge/blob/main/.github/workflows/warm-cache.yml)
checks each host and target independently. It also runs on Mondays and Thursdays.
To check one platform, run the workflow on `main` and select its name.

On an exact hit, the warm job skips the cache download and the build. On a miss,
Cargo reuses compatible dependencies. Releases never wait for this workflow.
Linux and Windows x64 CLI checks can use the tested host helpers from the
same run. Staging checks the commit, target, version and file digests.

Each release candidate runs full CI. After the native checks, the binding
tests, CLI cross builds and [packaging workflow](https://github.com/m62624/cageforge/blob/main/.github/workflows/cli-packages.yml) run in parallel.
The JAR and wheels use the six new helper bundles while CI checks the installers,
checksums, Cargo packages and standalone Rust applications. Each application runs
the Session and OneShot examples from its packaged README and checks the output.

The [release workflow](https://github.com/m62624/cageforge/blob/main/.github/workflows/release.yml) tags the verified commit.
**Verify all registry inputs** requires the verified GitHub draft and the
complete package inventory. Then crates.io, Maven Central and PyPI publish
independently. The GitHub release stays private until all three succeed.

## Find a check

- [Common checks](https://github.com/m62624/cageforge/tree/main/ci/checks), [CLI](https://github.com/m62624/cageforge/tree/main/ci/cli) and [binding fixtures](https://github.com/m62624/cageforge/tree/main/ci/bindings)
- [macOS and Windows](https://github.com/m62624/cageforge/tree/main/ci/native) and [Linux virtual machines](https://github.com/m62624/cageforge/tree/main/ci/vm)
- [Platform selection](https://github.com/m62624/cageforge/tree/main/ci/routing), [native files](https://github.com/m62624/cageforge/tree/main/ci/dist) and [releases](https://github.com/m62624/cageforge/tree/main/ci/release)
