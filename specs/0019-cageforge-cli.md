# Specification 0019: Cageforge CLI

`cageforge-cli` translates command-line arguments into a profile, command request and native launch.

- Keep argv literal after `--`. Replace the profile command through `with_argv` when a template exists.
- Load only the selected configuration. Require the configured approval before launch.
- Keep command output separate from reports and traces. Preserve the native exit status.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-cli/cli.rs`](../crates/cageforge-cli/src/cli.rs) | Argument model |
| [`cageforge-cli/execution.rs`](../crates/cageforge-cli/src/execution.rs) | Command dispatch |
| [`cageforge-cli/inspection.rs`](../crates/cageforge-cli/src/inspection.rs) | Built-in selection, policy preview and host checks |
| [`cageforge-cli/presentation.rs`](../crates/cageforge-cli/src/presentation.rs) | Output and exit diagnostics |
| [`cageforge-cli/main.rs`](../crates/cageforge-cli/src/main.rs) | Binary entry point |
| [`cageforge-cli/manual.rs`](../crates/cageforge-cli/src/manual.rs) | Offline text and man output |
| [`cageforge-cli/error.rs`](../crates/cageforge-cli/src/error.rs) | Command errors and usage reports |

## User contract

Without a configuration source, `cageforge-cli run -- PROGRAM [ARGS]` uses
the built-in `read-only` profile. Never search the workspace for a profile.
Use `--preset` or select a trusted file with `--config` or `CAGEFORGE_CONFIG`.
A named `--profile` requires a file. Reject preset overrides together with a
file, including one selected by the environment.

Use a trusted file and an explicit command together as follows.

```text
cageforge-cli run --config cageforge.toml --profile isolated -- untrusted-program --safe-mode
```

See [profile selection](0009-config-model.md#choosing-a-profile) and
[argument handling](0008-command-model.md#program-and-arguments). Each run
creates a new sandbox around the program and all descendants. It does not
affect unrelated processes.

### Built-in profiles

All four built-ins start offline. Pass the program and arguments after
`--`. The default `read-only` profile reads the workspace and platform
runtime. Use `minimal` to read only the runtime and start in its system
directory.

Use `workspace` to edit files while protecting Git metadata. For builds
that only need to write to `dist`, create that directory first and
select `build`.

Run `profile list` to see the names and `profile show build` to inspect a
policy. To make a profile for your own tools, save the output of
`cageforge-cli profile export read-only` to a trusted TOML file. Set the
program, environment and paths for your system in that file. Select it
with `--config PATH` and, for a named profile, `--profile NAME`.

Repeat `--read PATH` and `--write PATH` to add paths. Relative paths use the
workspace and cannot contain parent traversal. Use `--net HOST` to allow
a destination through the restricted gateway. Use `--env NAME=VALUE` for
a variable. Command-line values may be visible to other processes. Avoid
secrets. A file-based policy is required for explicit denies and approval.

### Inspecting a launch

Start with `cageforge-cli explain` to preview the default policy. If
`CAGEFORGE_CONFIG` is set, this previews the selected file instead.
Use `explain --config sandbox.toml` for a trusted file. Use `--preset build`
for a built-in when no file is selected. The source line identifies which
policy supplied the rules, even if the two profiles share a name.

Pass `-- PROGRAM ARGS` to preview a command. Check the program, directories,
environment mode, stdin, approval and access rules.
Argument and environment values stay hidden. Paths, domains and the program
name remain visible. A policy preview cannot predict every native denial.

Use `check` to resolve the inputs and attempt native preparation. A policy
without a program uses a system program as a probe. Neither command runs
the requested workload, opens the grant store or asks for approval. Omit
`--approve` and `--permission-store`. A successful check cannot guarantee
that a later launch will succeed.

Run `doctor` to check backend resources on this host. Optional capabilities
are reported separately. Review them for the profile you intend to run.

### Approval

A profile with `approval.mode = "preflight"` requires approval before launch.
Review the request at the terminal. Without a saved grant or a terminal,
the CLI refuses the request unless a trusted host supplies `--approve`.
This option cannot expand the profile. Only a profile with persistent
approval saves the grant for later runs. Use `explain` to inspect any resolved approval mode. The standalone CLI
accepts `disabled` and `preflight` for `run` and `check`. Both reject
`on-demand` and `preflight-and-on-demand` before native preparation.
These modes need a host application that can review requests for a
separate launch.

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

With no arguments, show top-level help on stderr and return the usage
status. Human usage errors show examples for the deepest recognized command.
Use only static help text for examples. Never quote rejected arguments or
suggest a command assembled from them. JSON reports keep the same fields
and exit codes.

Use terminal palette colors for human-readable status labels. Keep each
result readable without color. In auto mode, check the destination stream
and respect `NO_COLOR`. Leave profile exports, schema, manual pages, JSON,
diagnostic files and child streams free of CLI styling.

Global options precede the child argument boundary. Launch warnings appear
once before spawn and use the selected destination. JSON warnings contain
`severity`, `code` and `message`. Preflight questions require terminal stdin
and stderr. Helpers and system prompts keep their own routing. See
[diagnostics](0026-structured-configuration-diagnostics.md) for details.

## Offline manual

`manual` prints text. `manual --format man` writes a section 1 manual page.
The manual packages the selected specification sections as text assets
and embeds them at compile time. Both formats use the compiled Clap command tree and the target's host requirements.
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
| Presets and inspection | [Built-in profiles](#built-in-profiles), [inspecting a launch](#inspecting-a-launch) |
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

Without `config`, `run`, `profile`, `explain`, `check`, `doctor`, `schema`
and `permissions` report `cli_config_feature_required` and exit with
status 2. The CLI retains the native setup commands on Windows.

## Execution sequence

1. Select a built-in or read the explicit file once and apply its platform overlay.
2. Bind paths, environment, policy and ceiling in a `SandboxRuntime`.
3. Select the final argv and terminal streams in a `LaunchPlan`.
4. For preflight, identify the tool and the parsed document, then validate
   the grant for the selected program. A missing grant stops the launch.
5. Pass the `AuthorizedLaunch` request and context to the native backend
   with the selected gateway and embedded helper where applicable.
6. Wait for the native child and preserve its exit status and diagnostics.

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

The generated Homebrew formula installs `share/man/man1/cageforge-cli.1`
by invoking the installed binary with `manual --format man`. The page
matches the target OS and installed version. A failed generator stops
installation. The formula retains the archive URLs and checksums for both
Linux and macOS architectures. The shell, PowerShell and MSI installers
keep their existing layout.

The WiX template uses Cageforge-owned stable product and PATH-component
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
