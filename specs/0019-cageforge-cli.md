# Specification 0019: Cageforge CLI

`cageforge-cli` translates command-line arguments into a profile, command request and native launch.

- Keep argv literal after `--`. Replace the profile command through `with_argv` when a template exists.
- Load only the selected configuration. Require the configured approval before launch.
- Keep command output separate from reports and traces. Preserve the native exit status.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-cli/cli.rs`](../crates/cageforge-cli/src/cli.rs) | Argument model |
| [`cageforge-cli/execution.rs`](../crates/cageforge-cli/src/execution.rs) | Command dispatch |
| [`cageforge-cli/presentation.rs`](../crates/cageforge-cli/src/presentation.rs) | Output and exit diagnostics |
| [`cageforge-cli/main.rs`](../crates/cageforge-cli/src/main.rs) | Binary entry point |
| [`cageforge-cli/manual.rs`](../crates/cageforge-cli/src/manual.rs) | Offline text and man output |
| [`cageforge-cli/error.rs`](../crates/cageforge-cli/src/error.rs) | Command errors and usage reports |

## User contract

The user supplies a TOML profile and an explicit command:

```text
cageforge-cli run --config cageforge.toml --profile isolated -- untrusted-program --safe-mode
```

See [profile selection](0009-config-model.md#choosing-a-profile) and
[argument handling](0008-command-model.md#program-and-arguments). Each run
creates a new sandbox around the program and all descendants. It does not
affect unrelated processes.

### Approval

A profile with `approval.mode = "preflight"` requires approval before launch.
Review the request at the terminal. Without a saved grant or a terminal,
the CLI refuses the request unless a trusted host supplies `--approve`.
This option cannot expand the profile. Only a profile with persistent
approval saves the grant for later runs. The CLI supports `disabled` and `preflight`.
Use a host integration for on-demand requests.

### Standard input

The CLI honors explicit `stdin = "null"` in the resolved command, including
an inherited value or platform override. With `inherit`, `pipe` or no setting,
it connects the child to CLI stdin. The CLI always connects both output
streams to its own. See [stream modes](0008-command-model.md#program-and-arguments).

### Platform overlays

See [local IPC](0023-local-ipc-capability.md) for Unix socket rules and
Windows pipe modes. An explicit pipe list fails resolution on Windows.

### Diagnostic options

Use `--diagnostic-format json` to parse a report. By default, reports go to
stderr. Use `--diagnostic-file PATH` to create a separate, uncolored file
when output is available. An existing file is never overwritten. A delivery
failure produces a warning on stderr and preserves the command result.

Use `--diagnostic-trace` for the stages leading to a failure. Use
`--diagnostic-trace=full` for a complete trace even on success.
A nonzero child exit alone does not trigger a compact human trace.
JSON tracing includes recorded events for both outcomes. Use
`--diagnostic-log PATH` to append live events as JSON Lines.

### Presentation

Global options precede the child argument boundary. Launch warnings appear
once before spawn and use the selected destination. JSON warnings contain
`severity`, `code` and `message`. Preflight questions require terminal stdin
and stderr. Helpers and system prompts keep their own routing. See
[diagnostics](0026-structured-configuration-diagnostics.md) for details.

## Offline manual

`manual` prints text. `manual --format man` writes a section 1 manual page.
Both use the compiled Clap command tree and the target's host requirements.
They work without a profile, installation privileges or network access.
The CLI package embeds the selected paragraphs. Run
`python3 ci/cli-manual.py --write` after editing these sections. The default
check rejects missing, duplicated or stale sections.

[The generator](../ci/cli-manual.py) selects the following sources.
Each platform receives only its own first-run instructions, IPC rules
and grant store location.

| Manual topic | Contract |
| --- | --- |
| Profiles, arguments, access | [Selection](0009-config-model.md#choosing-a-profile), [argv](0008-command-model.md#program-and-arguments), [access](0006-policy-model.md#checking-access) |
| First run | [Linux](0014-linux-backend-implementation.md#first-run), [macOS](0017-macos-backend-implementation.md#first-run), [Windows](0016-windows-backend-implementation.md#first-run) |
| Local services | [Linux sockets](0023-local-ipc-capability.md#linux-sockets), [macOS sockets](0023-local-ipc-capability.md#macos-sockets), [Windows pipes](0023-local-ipc-capability.md#windows-pipes) |
| macOS executable roots | [Loading programs](0024-macos-executable-runtime-roots.md#loading-programs) |
| Permission requests and storage | [Approval](#approval), [grants](0022-permission-store-management.md#cli-grants), [Linux](0022-permission-store-management.md#linux-store), [macOS](0022-permission-store-management.md#macos-store), [Windows](0022-permission-store-management.md#windows-store) |
| Reports and failures | [Diagnostics](#diagnostic-options), [troubleshooting](0026-structured-configuration-diagnostics.md#reading-a-failure) |
| Limits and status | [Resource limits](#resource-and-compatibility-boundary), [exit status](#exit-status) |

Code that matches on `cageforge_cli::Command` handles the
`Command::Manual { format }` variant or delegates the command to `execute`.
The manual needs no native setup. Its output goes to stdout in both formats.

## Backend selection and features

The CLI enables `config` by default. The compilation target selects the native backend.

| Feature | Native backend | Target |
|---|---|---|
| `linux-bundled-bubblewrap` | Linux plus verified embedded Bubblewrap | Linux |
| `config` | TOML profile loading | all targets |

`linux-bundled-bubblewrap` enables both `config` and the embedded Linux resource.
With `--no-default-features`, profile-based execution requires explicitly enabling one of these features.

Without `config`, commands that require profiles, schema generation or
permission management report `cli_config_feature_required` and exit with
status 2. The CLI retains the native setup commands on Windows.

## Execution sequence

The adapter performs this sequence:

1. read and resolve the selected `cageforge-config` profile;
2. construct the runtime path context from the process directory, the
   platform's declared runtime roots, and the profile's explicitly declared
   workspace roots;
3. compose the requested profile with an equal outer ceiling owned by this
   CLI invocation;
4. construct the matching native backend with `native_sandbox_with` and pass
   its gateway configuration (and the CLI helper identity on Linux);
5. call `DynSandbox::launch` with `BackendRequest`, which performs native
   preparation and spawn on the same instance; and
6. wait for the common child result with the native error preserved as a source.

## Exit status

The CLI returns the program's numeric exit code on normal completion.
It returns 2 for usage, profile, approval and sandbox errors. The program
itself can also return 2. Use a separate diagnostic file to distinguish a
Cageforge report from child output. If no exit code is available, the CLI
returns 1.

## Embedding

The standalone executable preserves the full native exit code. The Rust
embedding helpers return an eight-bit status for compatibility.

## Platform setup

Only Windows has a `setup` command. See the [Windows
requirements](0016-windows-backend-implementation.md#first-run) for
provisioning and removal.

## Resource and compatibility boundary

The default command timeout is 300 seconds. To set a different limit,
use `mode = "limit"` and a positive `milliseconds` value in the profile's
`command.timeout` table. The approval timeout is separate.

The profile can limit elapsed time and bound gateway resources. It does
not set general CPU, memory, process, thread, disk, write or direct network
bandwidth quotas. A program can consume the resources its policy allows.

A command can fail if it depends on kernel drivers, raw devices, privileged
mounts, host IPC or paths outside the profile. Graphical applications also
need a compatible desktop.

## Release

The workflow builds the matching helper resources with each CLI artifact.
The version comes from the workspace release process. Native CI checks the
runnable profiles on each host. The Linux service stress case uses the
bundled feature. The config-only binary has no bundled service fixture.

The release workflow follows the workspace release sequence: it prepares a
versioned RC branch, runs reusable CI against that branch, creates the final
tag only after CI succeeds, builds the CLI artifacts, creates and publishes the
GitHub release, publishes the workspace's publishable crates, and opens a PR
that synchronizes the RC version back to `main`. Separate reusable workflows
build the Python and JVM release artifacts.

Release artifacts are built by a tag-driven workflow from the CLI package only.
The release candidate checks each Rust target. The CLI packaging workflow uses
the matrix generated by `dist plan` from the workspace configuration.

| Rust target | Release candidate CLI check | CLI packaging runner |
|---|---|---|
| `x86_64-unknown-linux-gnu` | `ubuntu-24.04` | `ubuntu-22.04` |
| `aarch64-unknown-linux-gnu` | `ubuntu-24.04` with Zig | `ubuntu-22.04-arm` |
| `x86_64-pc-windows-msvc` | `windows-2025` | `windows-2025` |
| `aarch64-pc-windows-msvc` | `windows-2025` | `windows-11-arm` |
| `x86_64-apple-darwin` | `macos-26-intel` | `macos-26-intel` |
| `aarch64-apple-darwin` | `macos-26` | `macos-26` |

The Rust target triple, not the runner label, determines the artifact
architecture. Each artifact name includes its target triple. Normal feature
work does not bump workspace or protocol versions; release preparation owns
deliberate version changes.

The release workflow is the stable cargo-dist orchestration kept in
`.github/workflows/bin-release.yml`. It is based on the reviewed plugmem
workflow shape and is intentionally maintained as a checked-in workflow rather
than regenerated during ordinary changes. It contains only the Cageforge CLI
release: target archives, checksums, shell and PowerShell installers, Windows
MSI packages, and the Homebrew formula for `m62624/homebrew-cageforge`.
There are no MCP, Skill, npm, Python, or native companion-binary release
stages. The WiX template uses Cageforge-owned stable product and PATH-component
GUIDs; these identifiers must not be copied from another project or changed
between compatible MSI releases.

Each publishable crate must have an initial crates.io release before its
Trusted Publisher can be registered. If an initial release is needed, the
release maintainer performs that one-time bootstrap with a narrowly scoped
crates.io API token; the bootstrap token is not a normal release dependency
and is not kept as a workflow fallback.

Normal crate releases use crates.io Trusted Publishing. Each publishable crate
is configured with the GitHub repository `m62624/cageforge` and workflow
filename `release.yml`. The `publish-crates` job grants `id-token: write`,
uses `rust-lang/crates-io-auth-action`, and passes its short-lived output as
`CARGO_REGISTRY_TOKEN` only to `cargo publish --workspace --locked`. The job
must not require a long-lived crates.io token. `HOMEBREW_TAP_TOKEN` is a
separate secret used only to push the generated formula to the Cageforge tap.

The release CI also runs `cargo publish --workspace --dry-run --locked` before
the release workflow reaches the publication stage. This checks that every
publishable workspace package can be packaged and verified from its registry
form; it does not replace the OIDC exchange or a real publication.

## Relationship to upstream

The CLI's thin-adapter shape follows the reviewed `plugmem-cli` pattern and
the process-boundary behavior is informed by the frozen Codex review baseline.
No Codex CLI protocol, product type, telemetry, PTY, or network-proxy API is
copied into this crate. Cageforge's public API and TOML schema remain the
source of truth.
