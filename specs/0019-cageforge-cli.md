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
| [`cageforge-cli/saved.rs`](../crates/cageforge-cli/src/saved.rs) | User configuration storage, selection and paged listing |
| [`cageforge-cli/error.rs`](../crates/cageforge-cli/src/error.rs) | Command errors and usage reports |

## User contract

Without a configuration source, `cageforge-cli run -- PROGRAM [ARGS]` uses
the built-in `standard` profile. Never search the workspace for a profile.
Use `--preset` or select a trusted file with `--config`, `--saved` or
`CAGEFORGE_CONFIG`.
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

Each `run` uses OneShot. Use the library API for a Session.
Pass the program and arguments after `--`.

The default `standard` profile reads the workspace and system files.
Use `minimal` for the runtime alone. Use `workspace` to edit files.
Use `build` to write in an existing `dist` directory.
These four profiles keep IP networking off. Git metadata stays protected.

Use `standard-online` or `workspace-online` only when the command needs
direct IP access, including localhost and the local network.

Use `--system-access` with `standard`, `minimal` or `custom` to select system files.
Repeat `--system-path PATH` to add absolute read paths to a preset.
For a configuration file, set `runtime.system_paths` in the file.

Run `profile list` to see the names and `profile show build` to inspect a
policy. To make a profile for your own tools, save the output of
`cageforge-cli profile export standard` to a trusted TOML file. Set the
program, environment and paths for your system in that file. Select it
with `--config PATH` or `--saved NAME`. Select a profile inside that file
with `--profile NAME`.

Repeat `--read PATH` and `--write PATH` to add paths. Relative paths use the
workspace and cannot contain parent traversal. Use `--net HOST` to allow
a destination through the restricted gateway. Use `--env NAME=VALUE` for
a variable. Command-line values may be visible to other processes. Avoid
secrets. A file-based policy is required for explicit denies and approval.

### Saved configurations

Run `cageforge-cli profile` to see the user directory and common commands.
Nothing is loaded from that directory until you select a name. Use
`profile save tool.toml` to validate and copy a trusted document there.
Saving preserves the original file and copies all profiles and comments.
Relative workspace paths still refer to the launch directory. Review the
copy with `explain` before using it. Saving grants no permissions.

The file stem becomes the saved name. Use `--name work` to choose another.
Use ASCII letters, digits, hyphens and underscores, starting with a letter
or digit. Built-in names and Windows device names are reserved. For example,
save `build.toml` with `profile save build.toml --name work`. You can still
use the original with `--config build.toml`.

An existing copy stays intact unless you explicitly pass `--replace`.
To update work.toml, run `profile save build.toml --name work --replace`.
To keep both copies, choose another name. Invalid input leaves the current
copy untouched. Replacement never overrides a reserved name.

Use `profile list --saved` to see up to 25 names in lexical order.
Use `--limit` for 1 to 100 names and `--after NAME` to continue after
the last name. Listing reads directory entries without parsing their TOML.

Use `explain --saved work --profile build` to preview the build profile in
work.toml. Use the same selectors with `check` and `run`. A missing name
is an error. The CLI never falls back to a built-in or project file.

### Linux configuration directory

Saved files live in `$XDG_CONFIG_HOME/cageforge/profiles`. If
`XDG_CONFIG_HOME` is empty or unset, use `$HOME/.config/cageforge/profiles`.

### macOS configuration directory

Saved files live in `$HOME/Library/Application Support/Cageforge/profiles`.

### Windows configuration directory

Saved files live in `%LOCALAPPDATA%\Cageforge\profiles`.

### Saved file contract

The list cursor is exclusive. A page retains at most the requested number of names
between directory entries. Pipes receive only names, one per line.
A terminal also shows how to request the next page.

`RunArgs::saved` is a file selector for `run`, `check` and `explain`.
Reject a simultaneous `config` path, including one from `CAGEFORGE_CONFIG`.
Apply these checks to programmatically constructed arguments too. Resolve
the same `Config`, policy, source identity and approval requirements as
for an explicit path. The alias never grants authority. A saved
configuration and a persistent permission grant have separate lifecycles.

Trust the absolute, host-selected user configuration root. Reject parent
traversal, linked managed directories, directories writable by other users
and nonregular files. Match reserved names without regard to ASCII case.
Validate the document before publishing its original bytes from the same
directory. Creation must fail if a concurrent writer takes the name.
`--replace` permits atomic replacement of a regular file. Saving checks
the document structure. Resolution and native preparation still happen
when the caller selects a profile for a launch.
Report storage and naming failures through `CliError::SavedConfig`.

### Inspecting a launch

Use `doctor --preset NAME` or `doctor --config PATH` to check the runtime. On Windows, the report includes the requested and selected backend.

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

Run `doctor` to inspect the current helper set and host prerequisites.
It never prepares, replaces or downloads helpers, repairs Windows setup or
recovers a journal. On Windows, `setup status` uses the same read-only
check. It reports missing or stale setup as a status, while `doctor`
requires a ready installation. Use `helpers embedded` to populate an empty cache.
Optional capabilities are reported separately. Review them for the profile
you intend to run.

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
Use the Cargo package name for the default binary and the compiled command
tree for subcommands. Use trusted templates for examples. Never display
the program name from argv or quote rejected arguments or
suggest a command assembled from them. JSON reports keep the same fields
and exit codes.

Use terminal palette colors for human-readable status labels. Keep the
existing indexed orange (214) for trace warnings and unsuccessful exits.
Keep each result readable without color. In auto mode, check the destination stream
and respect `NO_COLOR`. Leave profile exports, schema, manual pages, JSON,
diagnostic files and child streams free of CLI styling.

Global options precede the child argument boundary. Launch warnings appear
once before spawn and use the selected destination. JSON warnings contain
`severity`, `code` and `message`. Preflight questions require terminal stdin
and stderr. Helpers and system prompts keep their own routing. See
[diagnostics](0026-structured-configuration-diagnostics.md) for details.

## Offline manual

`manual` prints text. `manual --format man` writes a section 1 manual page.
Both formats use the compiled Clap command tree and the target's host
requirements. They work without a profile, installation privileges or
network access.

The CLI embeds selected paragraphs and the Windows audit table from the
specifications. When the table exceeds the available width, both formats
show one bullet per event. For redirected text, the CLI uses 76 columns.
The man formatter selects the layout when it displays the page.

After editing a source section, run `python3 ci/cli/cli-manual.py --write`. The default check rejects
missing, duplicated or stale sections.

[The generator](../ci/cli/cli-manual.py) selects the following sources.
Each platform receives only its own first-run instructions, IPC rules
and locations for saved configurations and grants.

| Manual topic | Contract |
| --- | --- |
| Profiles, arguments, access | [Selection](0009-config-model.md#choosing-a-profile), [argv](0008-command-model.md#program-and-arguments), [access](0006-policy-model.md#checking-access) |
| Presets and inspection | [Built-in profiles](#built-in-profiles), [saved configurations](#saved-configurations), [inspecting a launch](#inspecting-a-launch) |
| First run | [Linux](0014-linux-backend-implementation.md#first-run), [macOS](0017-macos-backend-implementation.md#first-run), [Windows](0016-windows-backend-implementation.md#first-run) |
| Saved file locations | [Linux](#linux-configuration-directory), [macOS](#macos-configuration-directory), [Windows](#windows-configuration-directory) |
| Local services | [Linux sockets](0023-local-ipc-capability.md#linux-sockets), [macOS sockets](0023-local-ipc-capability.md#macos-sockets), [Windows pipes](0023-local-ipc-capability.md#windows-pipes) |
| macOS executable roots | [Loading programs](0024-macos-executable-runtime-roots.md#loading-programs) |
| Permission requests and storage | [Approval](#approval), [grants](0022-permission-store-management.md#cli-grants), [Linux](0022-permission-store-management.md#linux-store), [macOS](0022-permission-store-management.md#macos-store), [Windows](0022-permission-store-management.md#windows-store) |
| Reports and failures | [Diagnostics](#diagnostic-options), [troubleshooting](0026-structured-configuration-diagnostics.md#reading-a-failure) |
| Windows auditing | [Setup](0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing), [files](0026-structured-configuration-diagnostics.md#windows-file-access-auditing), [connections](0026-structured-configuration-diagnostics.md#outbound-connection-denials), [results](0026-structured-configuration-diagnostics.md#checking-windows-audit-results) |
| Limits and status | [Resource limits](#resource-and-compatibility-boundary), [exit status](#exit-status) |

Code that matches on `cageforge_cli::Command` handles the
`Command::Manual { format }` variant or delegates the command to `execute`.
The manual needs no native setup. Its output goes to stdout in both formats.

## Backend selection and features

The CLI enables `config` and `download-helpers` by default and always selects the embedded native backend resources. The compilation target selects the native backend.

| Feature | Native backend | Target |
|---|---|---|
| `download-helpers` | Explicit verified downloads | all targets |
| `linux-bundled-bubblewrap` | Linux plus verified embedded Bubblewrap | Linux |
| `config` | TOML profile loading | all targets |

`linux-bundled-bubblewrap` enables both `config` and the embedded Linux resource.
With `--no-default-features`, profile-based execution requires explicitly enabling `config` or `linux-bundled-bubblewrap`.

Without `config`, `run`, `profile`, `explain`, `check`, `doctor`, `schema`
and `permissions` report `cli_config_feature_required` and exit with
status 2. The CLI retains the native setup commands on Windows.

## Execution sequence

1. Select a built-in or read the explicit or saved file once and apply its platform overlay.
2. Bind paths, environment, policy and ceiling in a `Sandbox`.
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

For `Command::Profile { command }`, `None` displays the directory and
`Some(ProfileCommand::List { saved, limit, after })` selects a listing.
`ProfileCommand::Save { path, name, replace }` copies a document. Keep
`RunArgs::saved` unset when passing `RunArgs::config`. Both selectors use
`RunArgs::profile` for a name inside the document.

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

A `pin/vX.Y.Z` tag selects the source commit. The release workflow records
that commit and the versioned candidate commit. Full CI and the final tag
use the recorded candidate SHA. The registry jobs wait for the CLI, Python
and JVM builds. After all publications and the GitHub release succeed, the
workflow opens a version-sync PR for manual squash merge.

If `main` advanced, the workflow applies only the workspace version update
to the new base. That combination requires full CI. An equal or newer
workspace version ends synchronization without a downgrade. The published
tag stays on the original candidate.

The [sync check](../ci/release/release-sync.py) can reuse the completed release
checks for a same-repository release PR and the resulting push to `main`.
The release must be public, its publication job must identify the tagged
candidate, and the candidate's single parent must be the unchanged base.
Only workspace version and local dependency pins in `Cargo.toml` and
`Cargo.lock` may change. Compare the exact Git tree, including the PR merge
result, so a new squash commit ID is harmless. Missing evidence, a changed
base or any different contents require normal full validation. Explicit
full CI and sandbox requests take precedence. The required `CI passed`
check still runs.

The CLI is the only release application. Windows packages also include both
helper binaries from `cageforge-windows`.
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

The [packaging workflow](../.github/workflows/cli-packages.yml) builds the
same local and global artifacts on packaging PRs and release tags. PR builds
wait for the selected lint and test jobs. Only the [tagged release
workflow](../.github/workflows/bin-release.yml) may publish. Before publishing, verify the
downloaded files against the original plan, per-artifact checksums and
`sha256.sum`.

On Windows, the ZIP root and the MSI `bin` directory contain
`cageforge-cli.exe`, `cageforge-windows-setup.exe` and
`cageforge-windows-command-runner.exe` from the same build. The generated
PowerShell installer selects the matching ZIP and installs all three files
together. Each architecture must support MSI upgrades and removal. Keep
the WiX `UpgradeCode` and the PATH component GUID stable across compatible
releases. The MSI product code can change with the release.

| Windows installation | Default location of the three executables |
|---|---|
| MSI | `%ProgramFiles%\cageforge-cli\bin` |
| PowerShell | `%CARGO_HOME%\bin`, falling back to `%USERPROFILE%\.cargo\bin` |
| ZIP | The directory where the user extracts the archive |

The CLI prepares its embedded pair unless an explicit helper directory is selected. The separate
`setup install` step stages the two helpers under
`%ProgramData%\Cageforge\windows-sandbox\<owner-key>\bin` by default.
Follow the [Windows resource and owner checks](0016-windows-backend-implementation.md#owner-setup).
Run `setup uninstall` before removing the application files.
For default Windows removal, append recovery advice to the human diagnostic
after any trace. Suggest verifying the CLI source and running
`helpers embedded --replace` before retrying only for a helper trust or
checksum mismatch. For filesystem cleanup errors, give only actions to
preserve the journal, close applications, restore moved originals safely
and retry under the same account in an elevated terminal. Omit advice on
success. Keep JSON diagnostics and exit codes unchanged. Never refresh
helpers automatically.

The generated Homebrew formula installs `share/man/man1/cageforge-cli.1`
by invoking the installed binary with `manual --format man`. The page
matches the target OS and installed version. A failed generator stops
installation. The formula retains the archive URLs and checksums for both
Linux and macOS architectures.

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

## Native helper distribution

The CLI uses the same verified sets as the Rust facade. Its executable never
dispatches as its own launch helper. Keep the three Windows executables in
the ZIP, PowerShell and MSI layouts. `setup install --helpers-dir PATH` selects
an explicit verified directory. `helpers` defaults to read-only status.
Use typed helper failures and the selected resource location to append
actionable guidance to human diagnostics after any trace. Preserve JSON
and exit status. Distinguish the default cache, user-selected sources and
protected Windows installation. Never silently replace existing files,
download or elevate. See the [resource lifecycle](0027-native-helper-distribution.md).

## Session lifecycle

`run` uses OneShot. On Windows, `setup stats` lists stable project IDs and the database size. Choose `setup prune --project ID` or `setup prune --all`. Use `--dry-run` for a read-only preview. Stop sessions and commands before pruning. Keep the installation and user grants.
