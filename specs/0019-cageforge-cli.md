# Specification 0019: Cageforge CLI

`cageforge-cli` translates command-line arguments into a profile, command request and native launch.

See [profile selection](0009-config-model.md#choosing-a-profile), [host and policy checks](#inspecting-a-launch),
[approval](#approval), [exit status](#exit-status) and [diagnostics](0026-structured-configuration-diagnostics.md#reading-a-failure).

- Keep argv literal after `--`. Replace the profile command through `with_argv` when a template exists.
- Load only the selected configuration. Require the configured approval before launch.
- Keep command output separate from reports and traces. Preserve the native exit status.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-cli/cli.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/cli.rs) | Argument model |
| [`cageforge-cli/execution.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/execution.rs) | Command dispatch |
| [`cageforge-cli/inspection.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/inspection.rs) | Built-in selection, policy preview and host checks |
| [`cageforge-cli/presentation.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/presentation.rs) | Output and exit diagnostics |
| [`cageforge-cli/main.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/main.rs) | Binary entry point |
| [`cageforge-cli/manual.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/manual.rs) | Offline text and man output |
| [`cageforge-cli/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/error.rs) | Command errors and usage reports |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## User contract

The default policy grants read access to standard system files. It blocks the network.
Never search the project for a profile. Select a trusted file with `--config`
or `CAGEFORGE_CONFIG`. A named `--profile` requires a file.
Keep permission changes in that file. Inline rules apply only without a file.

For a first run, use the test directory and `job.log` from the
[CLI example](https://github.com/m62624/cageforge/blob/main/README.md#start-with-the-cli).
Save [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml)
in that directory. It allows reads in the directory and blocks IP access.
On Windows it uses Auto and lets Windows control named pipes. Proceed only
if you accept these settings.

```text
cageforge-cli run --config search.toml
```

The `search` profile prints `2:ready` and exits with code 0.
The separate [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml)
profile searches for `error`, closes standard input and requires ACL on Windows.

To replace the program and arguments in a profile, pass them after `--`.

```text
cageforge-cli run --config cageforge.toml --profile isolated -- untrusted-program --safe-mode
```

See [profile selection](0009-config-model.md#choosing-a-profile) and
[argument handling](0008-command-model.md#program-and-arguments). Each run
creates a new sandbox around the program and all descendants. It does not
affect unrelated processes.

### Built-in profiles

The CLI selects no template by default. Use `cageforge-cli profile list`
to list templates, `profile show NAME` to inspect one and `profile export NAME`
to copy its TOML. Select the exported file with `--config FILE`.

Use `--read PATH`, `--read-write PATH` and `--deny PATH` for inline rules.
Each option takes one path. Repeat an option to select more paths.
A deny also blocks descendants. The launch directory and command arguments grant no access.
Use `--read .` to read the launch directory. A grant cannot cover a volume root.

`--system standard` is the default. Use `--system minimal` for fewer paths.
Use repeated `--system-path PATH` options instead to set your own absolute read-only paths.
Use `--temp private` for a new temporary directory. The command receives `TEMP`, `TMP` and `TMPDIR`.

Use `--net HOST` for restricted networking. Check the local IPC rules for your system.
On Windows, choose `--windows-backend auto`, `mxc` or `acl`. Auto prefers MXC when available.
A policy error stops the launch. Check `doctor` for the selected backend.
Enable OS pipe or socket access only when the program needs it.

### Inspecting a launch

Use `doctor` or `doctor --config PATH` to check the runtime. On Windows, the report includes the requested and selected backend.

Start with `cageforge-cli explain` to preview the default policy. If
`CAGEFORGE_CONFIG` is set, this previews the selected file instead.
Use `explain --config sandbox.toml` to see profile descriptions and the default policy.
Without a default, select a name with `--profile NAME` to inspect its rules.
Run and check require a selection or a declared `default_profile`.
An explicit `--config` overrides `CAGEFORGE_CONFIG`. Relative rules and
permission requests use the selected file's directory. Inline rules use
the launch directory. The command working directory grants no access.

When a profile selects an owner ceiling, review both the requested and
effective rules. Each ancestor keeps its own limits. A ceiling can remove
write access, keep a command offline or filter inherited variables.
An omitted section adds no limit. An empty path list grants no project files.
Use `mode = "disabled"` under the ceiling's network table to require offline
execution. The preview shows proposed changes before approval.

If a profile or ceiling sets `network_limits`, look for `Proxy bytes` and
`Connections`. The effective policy shows the lowest limit on each.

Pass `-- PROGRAM ARGS` to preview a command. Check the program, directories,
environment mode, stdin, approval and access rules.
Argument and environment values stay hidden. Paths, domains and the program
name remain visible. A policy preview cannot predict every native denial.

Use `check` to resolve the inputs and attempt native preparation. A policy
without a program uses a system program as a probe. Neither command runs
the requested workload, opens the grant store or asks for approval. Omit
`--approve` and `--permission-store`. A successful check cannot guarantee
that a later launch will succeed.
On Windows, check and run must report the same private Temp conflict.
Preserve the profile, field and source location. Use switches for inline
requests and profile settings for TOML inputs.

To select native helpers for one invocation, pass `--helpers-dir PATH`
to `check`, `run` or `doctor`. For your own build, add `--trusted-manifest FILE`.
Keep this file outside the selected directory. Both paths must be absolute.
With only a manifest, the CLI checks the default directory against those pins.
An explicit selection never prepares files or falls back to another set.
A profile cannot select these paths. The options leave the profile's
gateway, Windows engine and approval rules intact and grant no file access.
Omit both options for the policy preview with `explain`.

Run `doctor` to inspect the current helper set and host prerequisites.
It never prepares, replaces or downloads helpers, repairs Windows setup or
recovers a journal. On Windows, `setup status` uses the same read-only
check. It reports missing or stale setup as a status. For an older ACL
installation, `doctor` shows the upgrade options before a helper failure.
ACL requires a ready installation. MXC Offline and Direct need no setup.
Use `helpers embedded` to populate an empty cache.
Optional capabilities are reported separately. Review them for the profile
you intend to run.

### Approval

Use `preflight` to require approval for a command. Use `on-demand` for
explicit additions. Combine both with `preflight-and-on-demand`.
Review the exact command with `check` or `explain`. Neither issues a grant.

Repeat `--request-read PATH`, `--request-read-write PATH` or
`--request-net DOMAIN` for extra access. Use `--reason TEXT` for one
optional line. These options require a compatible profile.
A request outside an owner ceiling fails before any prompt.
`--approve` covers only the original preflight. A change needs a
matching saved decision or separate terminal confirmation. Otherwise
refuse the launch. Save a new decision only with persistent approval,
a verified program and an explicit `--permission-store PATH`.
Each invocation starts one command.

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
[diagnostics](0026-structured-configuration-diagnostics.md) and the
[trace contract](0026-structured-configuration-diagnostics.md#trace-contract).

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

[The generator](https://github.com/m62624/cageforge/blob/main/ci/cli/cli-manual.py) selects the following sources.
Each platform receives only its own first-run instructions, IPC rules
and locations for saved grants.

| Manual topic | Contract |
| --- | --- |
| Profiles, arguments, access | [Selection](0009-config-model.md#choosing-a-profile), [argv](0008-command-model.md#program-and-arguments), [access](0006-policy-model.md#checking-access) |
| Templates and inspection | [Built-in profiles](#built-in-profiles), [inspecting a launch](#inspecting-a-launch) |
| First run | [Linux](0014-linux-backend-implementation.md#first-run), [macOS](0017-macos-backend-implementation.md#first-run), [Windows](0016-windows-backend-implementation.md#first-run) |
| Windows ACL cleanup | [ACL maintenance](#acl-maintenance) |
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

1. Build the inline policy or read the selected file once and apply its platform overlay.
2. Bind paths, environment, policy and ceiling in a `Sandbox`.
3. Select the final argv and terminal streams in a `LaunchPlan`.
4. For preflight, identify the tool and the parsed document, then validate
   the grant for the selected program. A missing grant stops the launch.
5. Pass the `AuthorizedLaunch` request and context to the native backend
   with the selected gateway, engine and verified helper set where applicable.
6. Wait for the native child and preserve its exit status and diagnostics.

## Exit status

The CLI returns the program's numeric exit code on normal completion.
It returns 2 for usage, profile, approval and sandbox errors. The program
itself can also return 2. Use a separate diagnostic file to distinguish a
Cageforge report from child output. If no exit code is available, the CLI
returns 1. Use `--diagnostic-trace=full` to see whether the program exited
on a signal or stopped without a reported status.

## Embedding

For `Command::Profile { command }`, `None` and `Some(ProfileCommand::List)` both list templates.
Use `RunArgs::config` for the file and `RunArgs::profile` for the profile name.
Use `None` for `helpers_dir` and `trusted_manifest` to keep the default helper selection.

On Windows, pass `state_dir: None` to `SetupCommand::Status`,
`SetupCommand::Stats` or `SetupCommand::Maintenance` for the default location.
Use `edits: MaintenanceArgs::default()` to read settings without changing them.

The standalone executable preserves the full native exit code. The Rust
embedding helpers return an eight-bit status for compatibility.

## Platform setup

Only Windows has a `setup` command. See the [Windows
requirements](0016-windows-backend-implementation.md#first-run) for
provisioning and removal.

Use the same `--helpers-dir` and `--trusted-manifest` options for
`setup install`, `status`, `stats`, `maintenance`, project `prune` and
`uninstall`. The CLI checks the chosen pair before elevation. Omit these
options for `setup prune --recovery` and `--discard-recovery`, which work
on earlier installations. For a read-only file check, use
`helpers verify --directory PATH --trusted-manifest FILE`.
See [custom builds](0027-native-helper-distribution.md#building-trusted-helpers).

For an installation with ACL, `doctor` and `setup status` show the
[automatic cleanup](0016-windows-backend-implementation.md#automatic-acl-maintenance)
state and the resolved path to the settings file. This includes installations
with both engines, even when Auto selects MXC. Skip this check for MXC alone.
Read the settings through `WindowsSetup`. These checks, `setup stats` and
`setup maintenance` without edits never create settings, migrate the journal,
start cleanup or recover an interrupted operation.

### ACL maintenance

Run `cageforge-cli setup maintenance` to see the settings and the path to
`maintenance.toml`. They apply to all projects and applications that use
this Windows ACL installation. A missing file uses the defaults. If cleanup
is paused, fix the reported error in the file before changing a setting.
The next check reads your changes.

If your application uses a custom state directory, pass `--state-dir PATH`
to `doctor`, `setup status`, `setup stats` or `setup maintenance`.
Use the same absolute directory as the application. Cageforge adds the
owner key. This option applies only to that invocation.

Use `cageforge-cli setup maintenance --unused-days 14` to set the age
threshold to 14 days. The size limit can trigger cleanup sooner.
To change both thresholds together, use
`cageforge-cli setup maintenance --max-database-mib 1024 --target-database-mib 768`.
The target must be below the limit. The command saves only the settings
you specify. If another application edits the file first, review the new
values and try again.

Set the time between checks with `--check-interval-hours`. Set the
preferred quiet period with `--idle-seconds`. Use whole numbers.
Use `--enabled false` to disable automatic cleanup and `--enabled true`
to enable it again. Manual cleanup with `setup prune` remains available.
Run `cageforge-cli setup stats` to see project IDs, the database size,
the last cleanup time in UTC and the number of deferred records.

## Resource and compatibility boundary

The default command timeout is 300 seconds. To set a different limit,
use `mode = "limit"` and a positive `milliseconds` value in the profile's
`command.timeout` table. The approval timeout is separate.

In the profile's `network_limits` table, set `bytes` to cap the total
proxy payload in both directions. Set `connections` to cap the number of
simultaneous connections to the proxy. The command and its descendants
share these limits. Each `run` starts with a fresh allowance. Use Offline
or Proxy when setting either limit.

The profile sets no general CPU, memory, process, thread, disk, write or
direct network bandwidth quotas. A program can consume the resources its
policy allows.

A command can fail if it depends on kernel drivers, raw devices, privileged
mounts, host IPC or paths outside the profile. Graphical applications also
need a compatible desktop.

## Release

The workflow builds the matching helper resources with each CLI artifact.
The version comes from the workspace release process. Native CI checks the
runnable profiles on each host. The Linux service stress case uses the
bundled feature. The config-only binary has no bundled service fixture.

A `pin/vX.Y.Z` tag selects the source commit. The release workflow records
that commit and the versioned candidate commit. Full CI, CLI packages, Python
and JVM builds use the same candidate SHA. Create the final tag only after
all checks pass. Verify the draft assets and registry inputs before starting
any of the three independent publications. Once all three succeed, publish the
GitHub release and open a version-sync PR for manual squash merge.

If `main` advanced, the workflow applies only the workspace version update
to the new base. That combination requires full CI. An equal or newer
workspace version ends synchronization without a downgrade. The published
tag stays on the original candidate.

The [sync check](https://github.com/m62624/cageforge/blob/main/ci/release/release-sync.py) can reuse the completed release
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

The [packaging workflow](https://github.com/m62624/cageforge/blob/main/.github/workflows/cli-packages.yml) builds the
same local and global artifacts on packaging PRs and release candidates.
Builds wait for the selected common and native checks. Only the [tagged release
workflow](https://github.com/m62624/cageforge/blob/main/.github/workflows/bin-release.yml) may publish. Before publishing, verify the
downloaded files against the original plan, per-artifact checksums and
`sha256.sum`.

On Windows, the ZIP root and the MSI `bin` directory contain
`cageforge-cli.exe`, `cageforge-windows-setup.exe` and
`cageforge-windows-command-runner.exe` from the same build. The ZIP also
contains `README.md`, `LICENSE` and `THIRD_PARTY_NOTICES.md` at its root.
The PowerShell installer selects the matching ZIP and installs all three
executables together. Each architecture must support MSI upgrades and removal. Keep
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
The default install follows the host. Use `--windows-backend mxc`, `acl` or `both`
to add components. See [setup selection](0016-windows-backend-implementation.md#windows-setup-selection)
and [ACL warnings](0016-windows-backend-implementation.md#windows-acl-warnings).
Follow the [Windows resource and owner checks](0016-windows-backend-implementation.md#owner-setup).
Run [`setup uninstall`](0016-windows-backend-implementation.md#setup-removal)
before removing the application files. For ACL, show progress on one stderr
line only in human mode with both output streams connected to a terminal.
Show the first stage immediately. Redraw on changed counts at most twice
per second. Never poll or start an animation thread. MXC alone shows no
progress.

Print the final report to stdout. Successful removal exits with code 0,
including when cleanup records remain. Show the resolved count if records
were processed. If records remain, show their count. In human mode, show
how to retry with `setup prune --recovery`, then how to preview discarding with
`setup prune --discard-recovery --dry-run`. Explain that discarding leaves
permissions unchanged and permanently prevents recovery. Keep JSON diagnostics unchanged.

Require exactly one of `--project ID`, `--all`, `--recovery` or
`--discard-recovery` for `setup prune`. The last two select only
[saved records](0016-windows-backend-implementation.md#saved-recovery-records).
Both work without an active installation. With `--dry-run` show the selected
count without changing anything. On discard, report the discarded count
and explain that discarding records does not restore permissions.

On failure, append advice after any trace in the human diagnostic. For a
helper trust or checksum mismatch, suggest verifying the CLI source before
running `helpers embedded --replace`. Never refresh helpers automatically.
For filesystem cleanup errors, keep the journal, close applications using
managed files and retry uninstall as the same user in an elevated terminal.
For recovery errors suggest a recovery preview. Never suggest uninstalling
the current setup to retry an archive.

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
