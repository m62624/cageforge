> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

This crate is a supporting component of the [`cageforge`](https://crates.io/crates/cageforge) crate, a cross-platform Rust sandbox for running untrusted commands.

# cageforge-cli

`cageforge-cli` runs an explicitly selected program inside the native Cageforge
sandbox for the current operating system.

The user lists the required access in a TOML profile: for example, read-only
system runtime paths, one writable application directory, selected environment
variables, an exact network policy, and a timeout. The CLI does not guess which
files or hosts a program needs. The command after `--` is passed as native argv;
it is never interpreted as shell text.

The [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
contains one runnable profile for Linux, macOS, and Windows and explains the
platform-specific `minimal` runtime scope.

For programs that need paths beyond `minimal`, see [additional file and runtime permissions](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#additional-files-and-runtime-directories).

Browse the [portable and platform-specific TOML examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md#choose-a-policy) for runnable commands, filesystem rules, networking and approval.

## Install the CLI

Release binaries are built for Linux, macOS, and Windows on x86_64 and ARM64
on every tagged release. Choose one installation method; each installs the
same `cageforge-cli` binary. Release assets include target-labelled archives,
checksums, shell and PowerShell installers, and Windows `.msi` packages.

### Homebrew (macOS / Linux)

From the [`m62624/homebrew-cageforge`](https://github.com/m62624/homebrew-cageforge)
tap:

```console
$ brew install m62624/cageforge/cageforge-cli
```

### Installer script (no Rust toolchain)

`latest` points to the newest published release:

```console
# Linux / macOS (POSIX sh)
$ curl --proto '=https' --tlsv1.2 -LsSf https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.sh | sh
```

```powershell
# Windows (PowerShell), alternative to the .msi
> powershell -ExecutionPolicy Bypass -c "irm https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.ps1 | iex"
```

### Windows `.msi`

Download `cageforge-cli-*.msi` from the
[Cageforge releases page](https://github.com/m62624/cageforge/releases). Double-click
the installer; Windows registers it for normal upgrades and uninstalls.

### `cargo binstall`

After the first crates.io release, [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall)
can download the prebuilt binary instead of compiling it:

```console
$ cargo binstall cageforge-cli
```

### From source

Source installation requires a Rust toolchain. The native backend is selected
automatically for the target operating system:

```console
# Linux, using a system Bubblewrap
$ cargo install --locked cageforge-cli

# Linux, with the verified embedded Bubblewrap resource
$ cargo install --locked cageforge-cli --features linux-bundled-bubblewrap

# Windows and macOS use the same command on their respective runners.
```

From a local Cageforge checkout:

```console
$ cargo install --path crates/cageforge-cli --locked
```

`linux-bundled-bubblewrap` is the only platform-specific build option. It
embeds the verified Bubblewrap resource for Linux; unsupported targets never
fall back to an ordinary unsandboxed process.

### Uninstall

```console
$ cargo uninstall cageforge-cli
```

For Homebrew use `brew uninstall cageforge-cli`. For an MSI, uninstall
`Cageforge CLI` from Windows Installed apps. Shell and PowerShell installers do
not install an uninstaller; remove the installed binary manually from
`~/.cargo/bin/cageforge-cli` on Linux/macOS or
`%USERPROFILE%\.cargo\bin\cageforge-cli.exe` on Windows.

The Linux release binary is self-contained: its authenticated hardening-helper
entry point is included in the same executable, so a separate helper binary is
not installed.

### Windows first-time setup

Windows requires one administrator-approved provisioning step before the first
sandbox run:

```console
> cageforge-cli setup install
> cageforge-cli setup status
```

`setup install` may show a UAC prompt. It creates or verifies the persistent
Windows sandbox accounts, ACLs, firewall/WFP rules, protected state, and helper
resources. Later `cageforge-cli run` invocations only verify that setup and do
not request UAC for every command. If setup is missing or stale, `run` prints a
warning and then returns the typed Windows setup error.

A Windows command requesting Direct or proxy networking can fail before launch with `windows_psec_unavailable`. Use a Windows build with the required PSEC capabilities, or choose a profile with `network.mode = "disabled"` when the command can work offline.

To remove Cageforge-owned Windows setup objects after all sandbox processes
have stopped:

```console
> cageforge-cli setup uninstall
```

This command removes the system setup, not the CLI executable. Uninstall the
CLI separately through Installed apps, Homebrew, Cargo, or manual binary
removal as described above.

### macOS launch resources

On macOS the CLI embeds its helper and registers a temporary, unprivileged
launchd service for each command. No `sudo` or `setup install` step is needed.
The service supervises the command's descendants, including after the CLI is
killed. After confirmed termination it removes the per-launch registration and
known files; unfamiliar or replaced files are left untouched. There are no
persistent sandbox accounts to uninstall on macOS.

## Build from source

The backend is selected from the target OS. The CLI enables its configuration
layer by default:

```toml
[dependencies]
cageforge-cli = "x.y.z"
```

The only optional native packaging feature is
`linux-bundled-bubblewrap`; the CLI enables its `config` feature by default
for normal installs. It never falls back to an unsandboxed process on an
unsupported target.

## Diagnostic reports

The default human-readable error includes a stable code, stage, known details,
and numbered causal and secondary failure lists when present. A secondary
failure does not overwrite the primary error. Repeated errors remain separate.
Use the global flags before the subcommand (or before the child argv separator)
to choose human-readable or JSON output and opt into tracing:

```console
$ cageforge-cli --diagnostic-format human permissions list --page-size 0
$ cageforge-cli --diagnostic-format json permissions list --page-size 0
$ cageforge-cli --diagnostic-trace=full schema
$ cageforge-cli --diagnostic-trace --diagnostic-format json schema
$ cageforge-cli --diagnostic-trace --diagnostic-format json run --config sandbox.toml --profile isolated -- untrusted-program
```

The first two examples intentionally use an invalid page size to display the
same typed error in both formats. The schema examples demonstrate tracing
without starting a workload. `--diagnostic-trace` after `--` is a child
argument, not a Cageforge option. The global presentation flags are listed by `--help`.
Invalid CLI arguments are reported in both formats without echoing raw
argument values; the message distinguishes the parser's error kind.

Configuration reports retain the original line and column and mask arbitrary
values and unknown keys. For a unique close match among the expected public
schema fields, the report preserves the assignment separator; the human
report includes a `Did you mean ...?` help line and JSON includes the optional
`suggestion` field. Suggestions never apply changes.

### Separate diagnostics and terminal colors

Use an explicit diagnostic file to separate Cageforge reports from the
workload's two inherited output streams. The same redirection works in Bash
and PowerShell:

```console
$ cageforge-cli --diagnostic-trace --diagnostic-format json --diagnostic-file trace.json run --config sandbox.toml -- tool > output.txt 2> errors.txt
$ cageforge-cli --diagnostic-trace=full --diagnostic-file trace.txt run --config sandbox.toml -- tool
$ cageforge-cli --color never --diagnostic-trace=full schema
```

`trace.json` contains the CLI's structured diagnostic record, `output.txt`
receives child stdout, and `errors.txt` receives child stderr. The file must be
a new path; existing files are not overwritten. It is created when there is
a report or trace to write. If the file cannot be written, Cageforge warns on
stderr without changing the command's result. Interactive approval questions
and native helper messages retain their existing terminal/stream routing.
With redirected stderr, preflight approval still requires an available
trusted approval (for example, an existing grant).

`--color auto` (the default) colors human messages on supported terminals,
honors `NO_COLOR`, and disables styling on redirected streams. Use
`--color always` to force human terminal styling or `--color never` to
disable it. Cyan denotes information and started stages, orange warnings and
approval questions, red errors, and green completed operations. A nonzero
workload exit remains a child result, not a Cageforge error. Diagnostic files,
JSON reports, schema output and tabular grant lists are always uncolored.
The workload chooses its own output and colors; Cageforge does not capture,
decorate, or buffer its inherited standard streams.

Use `--diagnostic-log PATH` to append live JSON Lines during execution:

```sh
cageforge-cli --diagnostic-log trace.jsonl run --approve --config sandbox.toml -- tool
```

Each line has a schema version, run ID and sequence number. An `event` line
contains the typed event. A `dropped` line counts observations lost to
backpressure. A background writer periodically appends buffered records to the
file, including on long-running commands. The existing file is never read.
Choose a path outside writable workload directories when the journal serves
as an independent record. The log grows with the run and can contain file
paths or socket destinations. A full queue drops observations while the
workload continues. Add `--diagnostic-trace=full` for a bounded final trace in
the terminal, or `--diagnostic-file` to redirect that final diagnostic.

| Host | What a traced run can show beyond launch stages |
| --- | --- |
| GNU/Linux x86-64 and AArch64 | Supervised file opens and socket calls, their results, and available paths or destinations. |
| macOS | Seatbelt file and network denials for the command and its descendants, when the system log reports them. Successful opens are outside this source. |
| Windows | Exit status, file paths and open results when Kernel-File is available, and matching Security audit events for file access and blocked outbound connections. |

Windows setup installs an on-demand Kernel-File service for the installation owner. A traced run can stream file opens from the command and verified descendants to JSONL, including the path and completion NTSTATUS. Paths on mapped local volumes use drive letters. Other paths retain their native spelling. Short-lived descendants can exit before attribution. Ordinary runs leave the service idle. Setup uninstall removes the service and its executable.

With human output, `--diagnostic-trace` shows one cause and a short chain of stages
when Cageforge fails. When the command returns an exit status, even a nonzero
one, the compact mode emits no trace. Use `--diagnostic-trace=full` to see all
recorded events for either outcome. With `--diagnostic-format json`, either
trace option emits the complete trace, attached to a Cageforge error or as a
standalone record when the command returns. The public
prepare, spawn and wait steps are observed separately. It preserves
standard output and the original exit status, including the full 32-bit
Windows status. On Windows a completed run can report audited file-handle denials (Security
4656) and uses of the file-read or directory-list right (Security 4663).
All native backends report lifecycle evidence. The
trace describes the selected backend's file-open visibility under
`file_open_limitation`. On Windows, `windows_file_audit_policy` also shows the system File System
subcategory's success and failure flags. `windows_handle_manipulation_audit_policy`
reports those flags for Audit Handle Manipulation. If failure auditing is off,
denied handle requests may be missing. Each field carries its own Win32 query error
if its settings could not be read. For the file audit settings and the independent Security 5157
network denial settings, see [Windows diagnostic auditing](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-diagnostic-auditing).
Per-user policy and the object's audit entries can affect individual records. After spawn, `workload_output` identifies
the child's inherited standard streams. The child's own explanation stays
in its original language on those streams. When a backend returns an exit
status, `exit_status_source` identifies the reporting helper, Seatbelt process
or Windows runner. On macOS the Seatbelt launcher can exit before entering
the requested program. Its status alone cannot confirm service startup.

On Linux the helper reports a failure to start the requested program even if
launch preparation has already completed. For example, the report can identify
`create_process` with `errno 2` before any service exit status exists. On Linux x86-64 and AArch64 with GNU libc, a traced, supervised command
can also report file opens and socket operations from its process tree. In
full output and JSON each event has a `kind` (`lifecycle`, `filesystem` or
`network`). Linux events include the syscall, sandbox thread ID, raw result
and, when available, the requested pathname or numeric socket destination.
Relative paths are relative to the command's working directory or the reported
directory descriptor. A negative result is a negated errno. A hidden file
and a missing file can both produce `ENOENT`. A socket blocked at creation
has no destination yet. The collector records neither file nor packet contents.
On macOS an Endpoint Security client needs an [Apple entitlement](https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.endpoint-security.client).
On Windows file access failure records depend on both [audit policy and a matching SACL](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system). An observed error or nonzero child
exit is not by itself evidence of a policy denial. Collection includes no raw
arguments, environment values or stream payloads and does not change policy.

## Preflight approval and persistent grants

Approval is disabled by default. To make the CLI ask the trusted host before
launch, enable preflight in the selected profile:

```toml
[profiles.tool.approval]
mode = "preflight"
timeout_ms = 10000
on_timeout = "deny"
persistence = "persistent"
```

Run it interactively, or use `--approve` only when the caller is itself the
trusted approval host:

```console
$ cageforge-cli run --config permission-preflight.toml --approve \
    --permission-store /var/lib/my-tool/permissions.json -- tool
```

`--permission-store PATH` must be absolute. If omitted, the CLI selects the
current user's native Cageforge state path for the target operating system.

`--permission-store PATH` explicitly selects the host-owned persistent grant
store and takes priority. If omitted, the CLI uses the current user's native
Cageforge state directory: `$XDG_STATE_HOME/cageforge` (falling back to
`~/.local/state/cageforge`) on Linux, `~/Library/Application Support/Cageforge`
on macOS, and `%LOCALAPPDATA%\\Cageforge` on Windows. The file is created only
after a persistent approval, is protected by the host OS, and can be deleted
by its owner to revoke saved approvals. A sandboxed command does not receive
new permissions while it is running; a missing approval in a non-interactive
invocation is denied rather than retried or auto-approved. The diagnostic
code `cli_permission_approval_unavailable` distinguishes missing approval
from an explicit owner denial (`cli_permission_denied`). Both stop before
creating a workload.

To inspect saved approvals, list one bounded page. The command prints safe
metadata and a `next-cursor` line when another page exists:

```console
$ cageforge-cli permissions list --permission-store /path/permissions.json --page-size 50
$ cageforge-cli permissions list --permission-store /path/permissions.json --page-size 50 --cursor '<opaque-cursor>'
```

Revoke one future approval by its stable 64-character grant ID; no command,
argv, or TOML needs to be entered again:

```console
$ cageforge-cli permissions revoke --permission-store /path/permissions.json --id <grant-id>
$ cageforge-cli permissions revoke-all --permission-store /path/permissions.json --yes
```

`revoke-all` requires explicit `--yes` and retains the store file. A cursor is
valid only while the store document remains unchanged. Listing and revocation
fail with typed diagnostics rather than silently widening or restarting a
sandbox.

## Run one program

```text
cageforge-cli run --config cageforge.toml --profile isolated -- untrusted-program --safe-mode
```

One invocation creates one OS-enforced boundary around the launcher and every
child it creates. A Cargo command therefore keeps its normal flags, while
`rustc`, `build.rs`, linkers, and other descendants inherit the same boundary.
Run separate invocations for separate independent instances. To put several
steps in one instance, explicitly launch a shell and pass its arguments after
`--`.

The CLI uses inherited standard streams so interactive programs and build
output remain visible. Applications that need captured streams should use the
typed `SandboxChild` API from the `cageforge` crate directly.

## Profile example

```toml
default_profile = "isolated"

[profiles.isolated]
workspace_roots = { "." = true }

[profiles.isolated.filesystem]
mode = "restricted"
rules = [
  { target = "minimal", access = "read" },
  { target = "workspace-root", access = "write" },
]

[profiles.isolated.network]
mode = "disabled"

[profiles.isolated.command.timeout]
mode = "limit"
milliseconds = 600000
```

This profile is portable because it uses symbolic `minimal` and
`workspace-root` selectors. The CLI supplies the platform-specific runtime
paths; use the matching runnable profile in the [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
when the executable itself must also be selected per OS. A profile without a
command can be paired with argv after `--`; a profile without either is
rejected.

`cageforge-cli schema` prints the configuration schema for editor tooling.

For an HTTPS Git clone and a Cargo build with a workspace-local cache, see the [build profile and setup](https://github.com/m62624/cageforge#clone-and-build-in-a-sandbox) and its [shared TOML example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/build.toml).

## Execution flow and backend guides

The execution sequence is `Config::from_file` → profile resolution → policy
composition → `native_sandbox_with` → `DynSandbox::launch` → child lifecycle.
The shared launch operation performs native preparation and spawn. The CLI
passes its configured gateway and platform resources through the `cageforge` crate.

For native behavior and host requirements, see the [Linux backend README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/README.md),
[Windows backend README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md),
and [macOS backend README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/README.md).
The library is published as the [`cageforge` crate](https://crates.io/crates/cageforge).

## Windows named pipes

Native commands use strict IPC isolation by default. The Windows backend returns `windows_unsupported_capability` before starting a command when strict isolation is required. To allow a program and its descendants to use local pipes according to their sandbox token and each pipe's Windows permissions, the owner can select a dedicated profile:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Select this profile only for commands permitted to contact other local applications. A mandatory strict ceiling prevents this opt-in. Filesystem, network and process policies apply independently.

Use `cageforge-cli --diagnostic-format json run --config sandbox.toml --profile tool -- PROGRAM` to receive structured runtime diagnostics on stderr. Human-readable diagnostics are the default.
