> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-cli

`cageforge-cli` runs one command and its descendants under a built-in or trusted TOML profile.
Pass the program and arguments after `--`. The CLI keeps each argument intact.
Use the [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
to select runtime files, workspace access, local IPC and network rules.

## Run without a file

Use `cageforge-cli` for an overview and `cageforge-cli doctor` to check
your host. With `CAGEFORGE_CONFIG` unset, `cageforge-cli explain` previews
the default policy. Pass `--` before the program and its arguments.

```sh
# Linux or macOS with a system Python installation
cageforge-cli run -- /bin/echo hello
cageforge-cli run -- python3 script.py
cageforge-cli run --read ./assets --write ./dist -- python3 build.py
cageforge-cli explain --net api.github.com -- curl https://api.github.com
cageforge-cli explain --env NODE_ENV=production -- node app.js
```

The default `read-only` profile grants read access to the current directory
and platform runtime. It starts offline with core environment variables.
Run from a directory whose contents the program may read. Path and network
flags are repeatable. Create writable output directories before starting.
`--net` adds a gateway destination. Command-line variables may be visible
to other processes, so keep secrets out of `--env`.

On Windows, [install the resources](#windows-first-time-setup) first.
Strict pipe isolation blocks launch. If you accept the sandbox token and
pipe ACLs as the boundary, opt in explicitly.

```powershell
cageforge-cli run --windows-os-pipes -- C:\Windows\System32\cmd.exe /d /c echo hello
```

A networked Windows command also needs `--windows-os-sockets` to delegate
pathname socket access. Neither delegation is implicit in a preset.

## Inspect and export profiles

```sh
cageforge-cli profile list
cageforge-cli profile show build
cageforge-cli explain --preset build
cageforge-cli profile export read-only > sandbox.toml
cageforge-cli explain --config sandbox.toml
```

All built-ins start offline. `minimal` reads only the platform runtime
and starts in its system directory. `read-only` also reads the workspace.
`workspace` allows edits while protecting Git metadata. `build` allows
writes under `dist`. Create the output directory before launch.

`explain` identifies the built-in policy or the TOML file and profile name.
It hides argument and environment values. Use `--config sandbox.toml` to
select a file. A bare path is never loaded as configuration.
For `on-demand` and `preflight-and-on-demand`, `explain` still shows the
policy. These modes need a host application to review new requests.
The standalone `run` and `check` commands reject them.

`check` attempts native preparation without running the program or granting
permission. A file without a command uses a system executable as a probe.
The CLI never discovers project files automatically. `--config` takes
priority over `CAGEFORGE_CONFIG`. When either selects a file, put all
permissions and environment settings in that file.

## Save a configuration

Run `cageforge-cli profile` to see the directory for your account. Save
a trusted file once, then select it by name from any workspace.

```sh
cageforge-cli profile save sandbox.toml --name work
cageforge-cli profile list --saved
cageforge-cli explain --saved work
cageforge-cli check --saved work
cageforge-cli run --saved work -- tool arg
```

The copy keeps all profiles and comments. The original stays where it was.
Relative workspace paths use the directory where you launch the command.
Use `--profile NAME` to select a profile inside the file. Unset
`CAGEFORGE_CONFIG` before using `--saved`.

By default the name comes from the file stem. Use ASCII letters, digits,
`-` and `_`, starting with a letter or digit. The built-ins `minimal`,
`read-only`, `workspace` and `build` and Windows device names are reserved.
For example, `profile save build.toml --name work` lets you use
`explain --saved work --profile build`. Direct paths still work.

If the name is taken, saving stops. Choose another `--name` to keep both
copies. To update the saved copy, repeat the command with `--replace`.

```sh
cageforge-cli profile save sandbox.toml --name work --replace
```

Use `profile list --saved --limit 10` for a shorter page. Continue with
`--after NAME` using the last name on the previous page. The default is
25 names and the maximum is 100. Listing never parses the files.

| Platform | Saved configuration directory |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/cageforge/profiles` or `$HOME/.config/cageforge/profiles` |
| macOS | `$HOME/Library/Application Support/Cageforge/profiles` |
| Windows | `%LOCALAPPDATA%\Cageforge\profiles` |

## Custom profiles

Start with the exported `sandbox.toml` above. For example, append these
profiles to reuse its `read-only` policy for three different tools.
Choose the paths and variables for your installation.

```toml
[profiles.python]
inherits = ["read-only"]
command.program = "python3"
command.environment.set = { PYTHONDONTWRITEBYTECODE = "1" }

[profiles.node]
inherits = ["read-only"]
command.program = "node"
command.environment.set = { NODE_DISABLE_COMPILE_CACHE = "1" }

[profiles.rust]
inherits = ["read-only"]
command.program = "cargo"
command.environment.set = { CARGO_NET_OFFLINE = "true" }
filesystem.rules = [{ target = "workspace", path = "target", access = "write" }]
```

```sh
cageforge-cli explain --config sandbox.toml --profile rust -- cargo check
cageforge-cli run --config sandbox.toml --profile python -- python3 script.py
```

Select a file profile with `--profile NAME`. The file's `default_profile`
still selects `read-only` if you omit the name. Create `target` before
running Cargo and grant read access to any required toolchain or cache
outside the workspace. On Windows, set the [pipe policy](#windows-named-pipes)
in the file.

## Offline help

Human status labels use your terminal palette. `--color auto` respects
`NO_COLOR` and leaves redirected output plain. Use `--color never` to turn
off colors. Exported TOML, schemas and manuals always stay plain.

Use `cageforge-cli --help` for a summary and `cageforge-cli run --help` for
one command. Use `cageforge-cli manual` for the full offline reference for
your system. It reads no profile and starts no sandbox.

On Linux or macOS, save the manual in a directory that `man` can search.
Regenerate it after upgrading the CLI.

```sh
mkdir -p "$HOME/.local/share/man/man1"
cageforge-cli manual --format man > "$HOME/.local/share/man/man1/cageforge-cli.1"
man -M "$HOME/.local/share/man" 1 cageforge-cli
```

On Windows, page through the text in PowerShell.

```powershell
cageforge-cli manual | Out-Host -Paging
```

## Install the CLI

Choose one delivery method for your OS and architecture. Mixing Cargo,
Homebrew and a script installation can leave an older CLI first on `PATH`.
Check `command -v cageforge-cli` on Unix or `Get-Command cageforge-cli` in
PowerShell, then check `cageforge-cli --version`.

| What you need | Choose | What it changes |
| --- | --- | --- |
| Package-managed CLI on macOS or Linux | Homebrew | Installs the CLI and its man page. Homebrew handles upgrades. |
| CLI without Rust or a package manager | Shell or PowerShell installer | Downloads the CLI archive. You manage removal of the installed files. |
| Registered Windows application | MSI | Installs three EXEs and registers upgrade and removal. Sandbox setup remains a separate step. |
| Portable CLI | `cageforge-cli-TARGET.tar.xz` on Unix or `cageforge-cli-TARGET.zip` on Windows | Extract to a trusted location. Keep all Windows EXEs together. |
| Application that already embeds the Rust library | Default crate features | No CLI installation is required. Windows still needs explicit setup through the API or CLI. |
| Application that supplies separate executables | `cageforge-helpers-TARGET.tar.xz` or `.zip` | Contains the native files only. Match the consuming crate's exact version and target. |

### Homebrew (macOS / Linux)

From the [`m62624/homebrew-cageforge`](https://github.com/m62624/homebrew-cageforge)
tap, install the CLI and read its section 1 manual.

```console
$ brew install m62624/cageforge/cageforge-cli
$ man 1 cageforge-cli
```

Homebrew generates the page from the installed binary for your OS. On
older installations without the page, run `cageforge-cli manual` or
[save it yourself](#offline-help).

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

PowerShell downloads the Windows ZIP for your architecture and installs all
three executables in `$env:CARGO_HOME\bin` (default `$HOME\.cargo\bin`).
It does not register an MSI package.

### Windows `.msi` and ZIP

Download `cageforge-cli-*.msi` from the
[Cageforge releases page](https://github.com/m62624/cageforge/releases). Double-click
the installer. Windows registers it for upgrades and removal. The default
installation directory is `C:\Program Files\cageforge-cli\bin`.

For a portable installation, extract the entire ZIP to a trusted directory.
Keep these files from the same release and architecture together.

```text
cageforge-cli.exe
cageforge-windows-setup.exe
cageforge-windows-command-runner.exe
```

The CLI carries a verified copy of the same pair. Finish
[Windows setup](#windows-first-time-setup) after installing the files.

### `cargo binstall` (Linux and macOS)

After the first crates.io release, [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall)
can download the prebuilt binary instead of compiling it:

```console
$ cargo binstall cageforge-cli
```

### From source

For published packages use `cargo install --locked cageforge-cli`.
For local builds see the [checkout instructions](https://github.com/m62624/cageforge/blob/main/ci/README.md).

### Native helpers

For a normal CLI install, leave the default location in place. A missing
cache before first use is expected. `cageforge-cli helpers` prints the
selected directory, including the version and architecture. On Unix, even
`check` or `doctor` can populate it during backend preparation.

On Linux, `doctor` marks the selected `bwrap`. When it uses the system
copy, `SHA-256 verified` confirms the integrity of the embedded fallback.
Only the selected copy undergoes namespace checks. If the system copy
failed its compatibility check, the report also shows its path.

| Command after `cageforge-cli` | First use and repeats |
| --- | --- |
| `helpers status` | Read-only. Missing is a valid report. Unsafe or damaged files fail verification. |
| `helpers verify` | Read-only. Fails on missing files too. Use this when a script requires a usable set. |
| `helpers embedded` | Prepare the shipped files offline. Reuse matching files on repeat. |
| `helpers download` | Reuse matching verified files. Otherwise fetch the exact official release over HTTPS for an empty cache. |
| `helpers build` | Run Cargo as a regular user. A repeat requires matching build inputs and trusted output hashes. |
| `helpers remove --yes` | Remove verified managed files for this version and architecture. Already absent succeeds. Other files and the lock can remain. |

For an offline application installer, use `helpers embedded --directory PATH`
with a private absolute path. If you already unpacked the official helper
archive there, go straight to `helpers verify --directory PATH`. The archive
contents belong directly in PATH. Preserve executable permissions on Unix.
The selection applies to one invocation. It never changes the default
location used by later `run` commands. An application can select the
verified set with the Rust API.

For a custom toolchain, run `helpers build --source ROOT --directory PATH`.
ROOT is the trusted checkout containing `Cargo.lock`. Omit `--source` to use
the matching crate from crates.io. Cargo may fetch dependencies. The resulting
SHA-256 values can differ from the official release. Secure `manifest.json`
separately at build time. On later invocations use
`helpers verify --directory PATH --trusted-manifest FILE`. Pass those flags
to repeat a build against the same trusted outputs. Never establish trust
by copying the record from a cache you suspect was changed.

If the toolchain or checkout changes, choose a fresh directory or rebuild
with `--replace` and save the new trusted hashes. For the official cache,
`helpers embedded --replace` can repair damaged files in a recognized layout.
A malformed manifest or unsafe link still requires inspection. Stop workloads
before repair. A forced download can contact the release server again.

### Uninstall

On Windows, stop all sandboxed commands and close applications holding a
backend. For a complete removal, perform these steps in order.

1. Run `cageforge-cli setup uninstall` while the CLI is still available.
   This removes protected helper copies, accounts and rules for your user.
   A missing state directory is already clean.
2. Run `cageforge-cli helpers remove --yes` to clear the current managed
   cache. Repeat with `--directory PATH` for other managed locations.
   Keep independent pins for any locally built set until you remove it.
3. Remove the program. Uninstalling **Cageforge CLI** in Installed apps
   removes all three MSI-owned executables from the installation directory.
   For ZIP or PowerShell, remove the three files listed above from the
   directory you used. For Cargo, run `cargo uninstall cageforge-cli`.

On Linux and macOS, clear the current cache first if desired. Then run
`brew uninstall cageforge-cli` or `cargo uninstall cageforge-cli`. For the
shell installer, remove the installed program, normally
`~/.cargo/bin/cageforge-cli`. Homebrew removes its packaged manual page.
Remove separately exported pages yourself. System Bubblewrap stays installed.

Removing the CLI alone leaves the user cache and any protected Windows
installation in place. Cache removal alone can be temporary because an
application with embedded helpers can prepare them on its next launch.

### Windows first-time setup

Only the Windows CLI includes `setup`. Before the first sandbox run, install
the Windows resources once with administrator approval.

```console
> cageforge-cli setup install
> cageforge-cli setup status
```

Read the state printed by `setup status`. A successful query can report
`missing` or `stale`. Run `setup install` to create or repair the same
owner-scoped installation. Stop live sandboxes before changing versions.
No prior uninstall is needed. Repeating install can request UAC again.

`setup install --helpers-dir PATH` reads a verified official source pair
from that absolute directory for one operation. The same option is available
for `setup uninstall`. It does not change the MSI location, register a
directory or redirect subsequent launches. For locally built pairs use
the Rust API with independently trusted hashes.

`setup install` may show a UAC prompt. It creates or verifies the persistent
Windows sandbox accounts, ACLs, firewall/WFP rules, protected state, and helper
resources. It stages protected copies of both helpers under
`%ProgramData%\Cageforge\windows-sandbox\<owner-key>\bin`.
Later `cageforge-cli run` invocations only verify that setup and do
not request UAC for every command. If setup is missing or stale, the CLI stops before launch. Human output
suggests `cageforge-cli setup install`. JSON output keeps the typed diagnostic.

A Windows command requesting Direct or proxy networking can fail before launch with `windows_psec_unavailable`. Use a Windows build with the required PSEC capabilities, or choose a profile with `network.mode = "disabled"` when the command can work offline.

See [Uninstall](#uninstall) for the order of removal and which copies each
operation owns.

### macOS launch resources

On macOS the CLI embeds its helper and registers a temporary, unprivileged
launchd service for each command. No `sudo` or `setup install` step is needed.
The service supervises the command's descendants, including after the CLI is
killed. After confirmed termination it removes the per-launch registration and
known files; unfamiliar or replaced files are left untouched. There are no
persistent sandbox accounts to uninstall on macOS.

The default `config` feature enables profiles, schema output and permission
management. With defaults disabled, enable `config` or
`linux-bundled-bubblewrap` for these commands. Otherwise they return
`cli_config_feature_required` with exit status 2.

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

Use `permissions list` to inspect saved approvals for future launches.
An empty store prints `No saved approvals.` in a terminal and no rows when
piped. Use `explain` for the effective policy of a command. Each page shows
safe metadata and a `next-cursor` line when another page exists.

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

By default, the program can read the CLI's stdin. To prevent this, set
`stdin = "null"` in the profile as shown below. The program reads EOF even
when you replace it after `--`. You can still answer approval prompts.
The CLI passes stdout and stderr through. For separate pipes, use the
Rust, Python or JVM API.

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

[profiles.isolated.command]
program = "/bin/echo"
args = ["ready"]

[profiles.isolated.platforms.windows.command]
program = 'C:\Windows\System32\cmd.exe'
args = ["/d", "/c", "echo", "ready"]

[profiles.isolated.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"

[profiles.isolated.command.stdio]
stdin = "null"

[profiles.isolated.command.timeout]
mode = "limit"
milliseconds = 600000
```

The profile prints `ready`. On Windows, the overlay selects `cmd.exe` and
delegates named-pipe access to the sandbox token and pipe ACLs. Check the
system path on your host. For separate profiles, see the [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md).
A profile without a command needs argv after `--`.

`cageforge-cli schema` prints the configuration schema for editor tooling.

For an HTTPS Git clone and a Cargo build with a workspace-local cache, see the [build profile and setup](https://github.com/m62624/cageforge#clone-and-build-in-a-sandbox) and its [shared TOML example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/build.toml).

## Platform guides

Check the host requirements for [Linux](../cageforge-linux/README.md),
[macOS](../cageforge-macos/README.md) or [Windows](../cageforge-windows/README.md)
before your first launch. For application integration use the [Rust facade](../cageforge/README.md).

## Windows named pipes

Native commands use strict IPC isolation by default. The Windows backend returns `windows_unsupported_capability` before starting a command when strict isolation is required. To allow a program and its descendants to use local pipes according to their sandbox token and each pipe's Windows permissions, the owner can select a dedicated profile:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Select this profile only for commands permitted to contact other local applications. A mandatory strict ceiling prevents this opt-in. Filesystem, network and process policies apply independently.

Use `cageforge-cli --diagnostic-format json run --config sandbox.toml --profile tool -- PROGRAM` to receive structured runtime diagnostics on stderr. Human-readable diagnostics are the default.
