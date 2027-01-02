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
| [`cageforge-cli/inspection.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/inspection.rs) | Profile selection, policy preview and host checks |
| [`cageforge-cli/presentation.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/presentation.rs) | Output and exit diagnostics |
| [`cageforge-cli/main.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/main.rs) | Binary entry point |
| [`cageforge-cli/manual.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/manual.rs) | Offline text and man output |
| [`cageforge-cli/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/error.rs) | Command errors and usage reports |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## User contract

Choose a trusted file or inline options. See [profile selection](0009-config-model.md#choosing-a-profile)
for the order of `--config`, `CAGEFORGE_CONFIG` and `--profile`.
The CLI rejects a file combined with base policy options, even if the
values match. To use an [example](#toml-examples), save it as a file first.

You can still replace the program, request extra permissions, select
a Windows engine or choose verified helpers where the command supports it.
An explicit `--windows-backend` overrides the profile's engine but leaves
its restrictions in force. Diagnostics never change access.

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

### TOML examples

`cageforge-cli manual examples` lists the [shared TOML examples](0009-config-model.md#shared-toml-examples)
in the order below. Both minimal and full builds use `cageforge::CONFIG_TEMPLATES`
for accepted names, `manual examples -h`, `manual examples --help` and the manual
in text and man formats. Adding a document to the catalog makes it available
in all of them at the next build.
`cageforge-cli manual examples NAME` prints one complete document. Each
file declares a default profile with the same name as the example. All
use standard system paths. Supply the program after `--`.

| Name | Access and prerequisites |
| --- | --- |
| `read-only` | Read the directory containing the file. IP access stays off. |
| `read-write` | Create `out/` first. Read the directory and write only under `out/`. Keep the TOML outside `out/`. Prepare ACL on Windows. |
| `network` | Use a proxy-aware client to reach `example.org:443`. No project access. |
| `on-demand` | Create `src/` and `reports/`. Start in `src/` with read access there. Ask for `--request-read reports` for one launch. |
| `preflight` | Read the directory offline. Review each command with fixed permissions. |
| `ceiling` | Create `src/` and `reports/`. Start as in `on-demand`. The owner permits reads of both directories, blocks writes and keeps IP access off. |
| `gateway` | Use the same destination as `network`. Allow 2 seconds for DNS, 5 seconds to connect and 1 MiB per exchange or tunnel. |
| `network-cidr` | Allow port 443 across `192.168.0.0/24` except at `192.168.0.42`. No project access. |

The proxy checks destinations and ports and leaves URL paths to the client.
The [subnet example](0009-config-model.md#subnets-in-toml) grants access
by IP only. The other examples keep local access off. On Windows, each document delegates named pipe
access to the Windows token and pipe ACL. The ceiling includes this choice.
All proxy examples also let Windows control Unix sockets. Check the
[Windows backend requirements](0016-windows-backend-implementation.md#windows-backend-compatibility)
and PSEC support for ACL.
Approving a destination cannot enable missing platform settings.

For [shell and PowerShell examples](https://docs.rs/cageforge-cli/latest/cageforge_cli/#start-from-an-offline-example),
use a new filename. The shell opens the destination before the CLI runs.

The catalog and its documents ship in the CLI, including builds without
`config`. They require no network, repository, configuration, native setup,
grant store or helper access. Names are exact. An unknown name, including
`list`, an extra argument or an unsupported format returns 2 with empty
stdout and a usage report.

A named document accepts only the default format or `--format text`,
before or after the topic. Success writes UTF-8 without a BOM, LF line
endings and one final newline to stdout. It returns 0 with empty stderr.
Color, diagnostic format, terminal width and redirection leave the bytes
unchanged. No example is selected implicitly during policy resolution.

### Filesystem

Start with a readable directory. To let a tool write only under `out`,
create that directory first. This preview also blocks a private subtree.

`cageforge-cli explain --read . --read-write out --deny private`

Read access can also let the command run programs and load libraries.
Repeat an option to grant another path. A deny covers descendants.
Use `--deny-glob PATTERN` for exclusions and quote the pattern in the shell.
A grant cannot cover a volume root. To keep `out/cache` read-only, give
both paths relative to the same directory.

`cageforge-cli explain --read-write out --read-only-subpath out out/cache`

Cageforge protects `.git` by default. Use `--missing-path private skip` only if the rule may
be omitted when the path is absent. Both modifiers require an unambiguous
path rule. Neither grants access.

Relative rules start in the launch directory for flags,
or beside a selected TOML file. The working directory and arguments grant
no access. `--system standard` is the default. Use `--system minimal` for
fewer system files or `--system none` to omit optional system paths.
To replace the set, use repeated absolute `--system-path PATH` options
instead of `--system`.

`--temp private` creates a directory for one command and sets `TEMP`,
`TMP` and `TMPDIR`. On Windows, MXC requires OS control of pathname
sockets for writes, including private temp. Both engines support Proxy
with private temp when `--windows-os-sockets` is set.

### Network

Cageforge blocks IP access by default. Use `--net example.org:443`
to allow one destination, or choose a profile that permits the connections
you need. This preview allows access to port 443 on example.org.

`cageforge-cli explain --net example.org:443`

`--net` grants access in the base policy. To ask for this destination
for one command, preview a request instead.

`cageforge-cli explain --approval-mode on-demand --request-net example.org:443`

Repeat `--net` for another destination. Omitting the port covers every
port on that host. `--deny-net example.org:80` blocks one port even
if another rule allows the host. A deny alone never enables IP.

`--net` selects restricted domains. `--network-mode enabled`
alone enables domains, denies local network access and disables pathname
sockets. To allow public hosts except for a blocked destination, set both
`--network-mode enabled` and `--domain-mode enabled` with `--deny-net`.
Use `--local-network-access allow` only if local destinations are intended.
An exact local IP rule can grant that address. An exact localhost rule
permits loopback.

A CIDR prefix groups IP addresses. For example, `192.168.0.0/24` covers
`192.168.0.0` through `192.168.0.255`. Allow port 443 except at one host.

`cageforge-cli explain --net 192.168.0.0/24:443 --deny-net 192.168.0.42/32:443`

For one IP use `192.168.0.104`. Use an aligned network such as
`192.168.0.0/24` for a subnet. Quote an IPv6 prefix with ports, as in
`--net '[fd12:3456::/48]:8000-8099'`. Both endpoints of a port range count.

An explicit subnet inside a private IPv4 or IPv6 block can permit local
IPs with local access set to deny. Neither `192.168.0.*` nor `0.0.0.0/0`
grants that exception. A CIDR allow grants no DNS names. A CIDR deny blocks
even an allowed name if any DNS answer matches it on that port. See
`cageforge-cli manual examples network-cidr` for the complete profile.

Offline has no IP access. Proxy checks destinations and requires a client
that uses the proxy. Direct allows unrestricted IP, including private
networks. Check the effective route with `explain` and use `check` for
native support. Local IPC has separate rules.

On Windows, use `doctor` to see which engine Auto selected. Both engines
require the Windows pipe policy. Proxy requires setup. A shell can start
a client such as `curl.exe` under the same proxy rules on either engine.
Use `--windows-backend acl` or `--windows-backend mxc` to require one engine.
An incompatible policy stops the launch.

### Gateway

Proxy settings do not grant network access. To give one command and its
descendants a combined 100 MiB allowance, use this preview.

`cageforge-cli explain --net index.crates.io:443 --network-bytes 104857600`

The default has no aggregate cap. `--network-bytes` counts payload in
both directions. `--network-connections` caps simultaneous connections
from 1 to 4294967295. Each run starts a new allowance. Use Offline or Proxy
for finite limits. Direct bypasses the proxy and rejects them.

For each HTTP exchange or tunnel, `--gateway-relay-byte-limit` defaults to
1073741824 bytes. Only this option accepts `unlimited`. The aggregate
limits still apply.

The proxy defaults to 128 concurrent connections
(`--gateway-max-concurrent-connections`), 64 requests per connection
(`--gateway-max-requests-per-connection`) and 64 addresses per DNS lookup
(`--gateway-max-resolved-addresses`). `--gateway-http-header-bytes`
defaults to 32768 bytes and requires at least 8192.

Use positive whole numbers. The largest TOML integer is 2^63 - 1.
Buffer sizes and counts must also fit the host's address size. A proxy
accepts up to 2^61 - 1 concurrent connections on 64-bit systems.

Deadlines use milliseconds. The defaults are 10000 for `--gateway-handshake-timeout-ms`,
`--gateway-dns-timeout-ms` and `--gateway-connect-timeout-ms`, 30000 for
`--gateway-response-header-timeout-ms` and 300000 for
`--gateway-relay-idle-timeout-ms`. These deadlines leave the command
timeout unchanged.

### Ceiling

The base policy sets current permissions. A ceiling limits which
permissions the owner can approve. It grants no access on its own.
For example, to let a tool ask for read access to an existing reports
directory, preview this request.

`cageforge-cli explain --approval-mode on-demand --ceiling-read reports --request-read reports -- tool`

A request to write there fails before a prompt. Initial denials also
remain in force. Use `--ceiling-filesystem-mode restricted` with no
project paths to allow none. A missing filesystem section adds no limit.

A ceiling on paths alone leaves network requests open for review.
`--ceiling-network-mode disabled` keeps the command offline.
`--ceiling-net index.crates.io:443` limits requests to that destination.
An empty restricted list permits no destinations. A profile can inherit
multiple ceilings. The command must satisfy all of them.

`cageforge-cli explain --approval-mode on-demand --ceiling-net 192.168.0.0/24:443 --request-net 192.168.0.16/28:443`

The /28 fits within the /24. A request for `192.168.0.0/16:443`, a
different port or a range containing an IP blocked by `--ceiling-deny-net`
fails before approval.

### Inspecting a launch

Use `doctor` alone to check the host and CLI installations. This ignores
`CAGEFORGE_CONFIG`. Use `doctor --config PATH` for the default profile or
add `--profile NAME` to select another. Without `--config`, `doctor --profile NAME`
requires `CAGEFORGE_CONFIG`. On Windows, the report includes the requested
and selected backend.
With a profile, `doctor` uses the same base, inherited limits and
`--windows-backend` override as `run`. It reports setup and helper status
before returning a profile compatibility error. It never installs helpers,
migrates a journal or launches a command. The report covers static
requirements only. Native checks still apply at launch.

Start with `cageforge-cli explain` to preview the default policy. If
`CAGEFORGE_CONFIG` is set, this previews the selected file instead.
Use `explain --config sandbox.toml` to see profile descriptions and the default policy.
Without a default, select a name with `--profile NAME` to inspect its rules.
Run and check require a selection or a declared `default_profile`.
An explicit `--config` overrides `CAGEFORGE_CONFIG`. Relative rules and
permission requests use the selected file's directory. Inline rules use
the launch directory. The command working directory grants no access.

Check the source, base directory and selected profile. Compare the
requested rules with the effective ones after owner limits apply.
The preview shows proposed changes before approval.
On Windows, the preview uses the selected engine. MXC rejects a
filesystem glob in any layer, including a ceiling. `explain` shows all
three final stream modes even when they would prevent execution.

If a profile or ceiling sets `network_limits`, look for `Proxy bytes` and
`Connections`. The effective policy shows the lowest limit on each.

Pass `-- PROGRAM ARGS` to preview a command. Check the program, directories,
environment mode, stdin, stdout, stderr, approval and access rules.
Argument and environment values stay hidden. Paths, network rules and the program
name remain visible. A policy preview cannot predict every native denial.
For CIDR ranges, inspect the allowed subnets and exclusions in each layer.
The preview checks individual destinations only for concrete targets.

Use `check` to attempt native preparation for the final command, including
any proposed changes and their limits. A policy without a program uses
a system program as a probe. Neither command runs the requested workload,
opens the grant store or asks for approval. Omit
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

The default `disabled` mode turns off prompts and extra requests. The
sandbox still enforces its rules. With `preflight`, review each command
without adding permissions. Use `on-demand` to review only requests
for more access. With `preflight-and-on-demand`, review the command
and any additions together.

`cageforge-cli explain --read . --approval-mode preflight -- git status`

Use `--approval-mode on-demand` with flags or `approval.mode = "on-demand"`
in a file. Each request is explicit. A blocked operation in a running
program or child process never opens an approval prompt.

Use `--approval-persistence launch` for a fresh decision every time.
The default `session` lasts at most one session. Each CLI invocation
starts one command. For `persistent` approval, saving a new decision
requires a verified program and an explicit `--permission-store PATH`.
A matching saved decision can replace a prompt.

Use `--request-read PATH`, `--request-read-write PATH` or
`--request-net DEST` for additional access. Request a concrete host, IP or
CIDR prefix, optionally with a port or range. A wildcard is not a valid
request. Review the whole request and the permissions it adds for this
command. Include an optional
`--reason TEXT` of up to 160 characters on one line. A request outside
an owner ceiling or against an explicit deny fails before any prompt.
Review with `check` or `explain`. Neither issues a grant.

For `run`, `--approve` covers only the original preflight. An addition
needs its own decision. Interactive confirmation requires a terminal on
stdin and stderr. Refusal, end-of-file or an expired deadline stops the
launch. The default deadline is 10000 milliseconds.
Use `--approval-timeout-ms` to change it for an inline policy.

### Standard input

The CLI inherits each stream unless the caller specifies a mode.
An explicit mode in a profile, parent or platform section survives
program replacement. See [shell redirection and stream compatibility](0008-command-model.md#standard-stream-compatibility).
Set `--stdin`, `--stdout` and `--stderr` independently in inline mode.
`null` supplies EOF or discards that output. `inherit` passes the host
stream through. `pipe` forwards bytes through a separate channel.

On Windows, `check` and `run` validate the final modes against the selected
engine. An incompatible combination stops `run` before a prompt, access
to the permission store or process creation.

Ask for approval before forwarding input. Keep prompts and diagnostics
separate from program output. Pump both outputs concurrently while
forwarding input. Bound memory, preserve bytes and close the child's input
at EOF. Drain remaining output and release all channels on exit, cancellation
or timeout, even if the caller has left stdin open. Report transfer errors.
Never change the requested modes or switch engines to work around a refusal.

### Platform overlays

See [local IPC](0023-local-ipc-capability.md) for Unix socket rules and
Windows pipe modes. An explicit pipe list fails resolution on Windows.

### Private displays on Linux

Use `--gui auto` with `run`, `check` or `explain` to offer a command and its
children a private display. The client chooses between the available
protocols. Use `--gui x11` or `--gui wayland` to require just that protocol.
The default is `disabled`. Networking stays offline unless you enable it.
Use `--net example.org:443` to allow that destination through Proxy.
The application must use the proxy. Direct networking, external IPC,
a shared clipboard, the desktop session bus and GPU access are unavailable.
Ordinary file rules still apply.

The viewer needs a local desktop and SDL2. On a Wayland desktop it
also needs software rendering, such as Mesa with llvmpipe. The private
protocol can differ from the desktop protocol. Private Wayland needs
libxkbcommon. Private X11 needs Xvfb and xkbcomp. Both use XKB data.

`cageforge-cli explain --gui auto -- /usr/bin/kdialog --msgbox Hello`

`explain` previews the allowed protocols. Use `check` to test native
preparation without starting the command or displaying a window.
`doctor` lists static requirements. A failed launch is never retried on
another display. Closing a window asks the client to close it. If the
command keeps running after its last window closes, the viewer offers
a stop action.

With a file, set `profiles.desktop.platforms.linux.gui.mode` in the
`desktop` profile. Even `--gui disabled` conflicts with a selected
file. To test inline options once, run
`env -u CAGEFORGE_CONFIG cageforge-cli explain --gui auto`.

### Inline policy options

Use these options with `run`, `check` or `explain` when no file is
selected. Paths in the first column are relative to `profiles.NAME`.
Repeat an option for additional list entries. Check `run --help` on the
target system for value choices.

| Profile setting | Option |
| --- | --- |
| `filesystem.mode`, `system`, `temp` | `--filesystem-mode`, `--system` or repeated `--system-path`, `--temp` |
| `filesystem.paths` | `--read`, `--read-write`, `--deny`, `--deny-glob` |
| Path entry's `missing_path`, `read_only_subpaths` | `--missing-path PATH MODE`, `--read-only-subpath ROOT SUBPATH` |
| `filesystem.glob_scan_max_depth`, `additional_protected_paths` | `--glob-scan-max-depth`, `--protect` |
| `filesystem.security.dangerously_allow_git_write` | `--dangerously-allow-git-write` |
| `network.mode`, `domain_mode`, `local_network_access` | `--network-mode`, `--domain-mode`, `--local-network-access` |
| `network.domains` | `--net`, `--deny-net` |
| `network.unix_socket_mode`, `unix_sockets` | `--unix-socket-mode`, `--allow-unix-socket`, `--deny-unix-socket` |
| `local_ipc.unix_sockets` | `--ipc-unix-socket` |
| `local_ipc.windows_named_pipe_mode` | `--windows-os-pipes` selects `os_policy` on Windows |
| `network_limits.bytes`, `connections` | `--network-bytes`, `--network-connections` |
| `network.gateway` fields | [Gateway options](#gateway) |
| `command.program`, `args`, `working_directory` | `-- PROGRAM [ARGS...]` and `--cwd` |
| `command.environment.inherit`, `filters`, `set`, `remove` | `--env-inherit`, `--env-include`, `--env-exclude`, `--env NAME=VALUE`, `--env-remove` |
| `command.timeout.mode`, `milliseconds` | `--timeout-mode`, `--timeout-ms` |
| `command.stdio` fields | `--stdin`, `--stdout`, `--stderr` |
| `approval.mode`, `timeout_ms`, `persistence` | `--approval-mode`, `--approval-timeout-ms`, `--approval-persistence`. A timeout always denies the request. |
| `platforms.linux.gui.mode` | [`--gui MODE`](#private-displays-on-linux) on Linux only, without a profile |
| `platforms.windows.backend` | `--windows-backend` on Windows, also available with a profile |

Only Linux builds register `--gui`. On Windows and macOS it is an
unknown argument and does not appear in help or the manual. On every
system `--gui` after `-- PROGRAM` is an argument to the program.
The [TOML schema](0009-config-model.md#linux-display-settings) remains
portable.

On Windows, `--windows-os-sockets` means `--unix-socket-mode enabled`.
Choose one spelling. It does not enable IP access.

For one inline [owner limit](0009-config-model.md#owner-limits), add
`ceiling-` to filesystem, network, IPC, network limit and environment
options, as in `--ceiling-read` and `--ceiling-net`. Ceiling environment
fields live in `ceilings.NAME.environment` and cannot set variables.
The ceiling filesystem mode is restricted. For the Git setting supply an
explicit boolean. On Windows use `--ceiling-windows-pipe-mode` with
`strict` or `os-policy` and `--ceiling-unix-socket-mode` for pathname sockets.

Use TOML for a description, inheritance, named ceilings or platform
overrides. An `external` policy requires an [external owner](0010-policy-composition.md).
The CLI cannot supply one. Retired per-pipe lists are unsupported.

Each option for a scalar field sets that field once. Match path modifiers
to a unique declared path using the host path rules. Use one action per
environment filter and one assignment per variable. An explicit
`--timeout-ms` selects `limit` and conflicts with either other timeout mode.
The program and arguments after `--` remain native values. Options in
that part of the command belong to the program.

### Diagnostic options

See `cageforge-cli --help` for global options. They work before or after
a subcommand up to `--`. Use `--diagnostic-format json` to parse a report.
Warnings and the final report are separate records. By default, reports
go to stderr. Use `--diagnostic-file PATH` to create a separate, uncolored file
when output is available. An existing file is never overwritten. A delivery
failure produces a warning on stderr and preserves the command result.

The message describes the failure. When a recovery step is known, both
formats include the same hint. For a damaged managed cache the CLI can
suggest a repair command. For a directory you selected, check that directory
and its trusted manifest. The CLI never runs a suggested repair for you.

Use `--diagnostic-trace` for the stages leading to a failure. Use
`--diagnostic-trace=full` for a complete trace even on success.
A nonzero child exit alone does not trigger a compact human trace.
JSON tracing includes recorded events for both outcomes. Use
`--diagnostic-log PATH` to append live events as JSON Lines.

### Presentation

With no arguments, show top-level help on stderr and return the usage
status. Human usage errors point to help for the deepest recognized
command. For an unknown example, point to `manual examples`. For a missing
program, show how to pass one after `--`. Use the Cargo package name and
trusted command names from the compiled tree. Never echo rejected arguments
or use the program name from argv in hints. JSON reports keep the same fields
and exit codes.

Use terminal palette colors for human-readable status labels. Keep the
existing indexed orange (214) for trace warnings and unsuccessful exits.
Keep each result readable without color. In auto mode, check the destination stream
and respect `NO_COLOR`. Leave TOML examples, schema, manual pages, JSON,
diagnostic files and child streams free of CLI styling.

Global options precede the child argument boundary. Launch warnings appear
once before spawn and use the selected destination. JSON warnings contain
`severity`, `code` and `message`. Preflight questions require terminal stdin
and stderr. Helpers and system prompts keep their own routing. See
[diagnostics](0026-structured-configuration-diagnostics.md) and the
[trace contract](0026-structured-configuration-diagnostics.md#trace-contract).

## Offline manual

Use `-h` for a quick start, `--help` for the commands available on this
system and `run --help` for all launch options. The short forms `run -h`,
`check -h` and `explain -h` show common options and how to select a source.
The root `--help` and the full manual list global diagnostics once. Nested
help focuses on local options. See `schema --help` for saving the JSON
Schema for an editor.

`manual` prints the full offline guide. It includes `EXAMPLES` for short
commands and `TOML EXAMPLES` for the same catalog as `manual examples`.
See `manual -h` for topics and `manual examples --help` for names and
how to save a document. For one topic, use `manual network`,
`manual filesystem`, `manual approval`, `manual ceiling` or `manual gateway`.

The full guide, topics and catalog accept `--format text` (default)
and `--format man` for a section 1 manual page. Only the catalog supports
man output under [TOML examples](#toml-examples). Unknown topics return 2.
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
| Inspection | [Inspecting a launch](#inspecting-a-launch) |
| Policy topics | [Filesystem](#filesystem), [network](#network), [approval](#approval), [ceiling](#ceiling), [gateway](#gateway) |
| First run | [Linux](0014-linux-backend-implementation.md#first-run), [macOS](0017-macos-backend-implementation.md#first-run), [Windows](0016-windows-backend-implementation.md#first-run) |
| Windows ACL cleanup | [ACL maintenance](#acl-maintenance) |
| Local services | [Linux sockets](0023-local-ipc-capability.md#linux-sockets), [macOS sockets](0023-local-ipc-capability.md#macos-sockets), [Windows pipes](0023-local-ipc-capability.md#windows-pipes) |
| macOS programs | [Loading programs](0024-macos-program-loading.md#loading-programs) |
| Permission requests and storage | [Approval](#approval), [grants](0022-permission-store-management.md#cli-grants), [Linux](0022-permission-store-management.md#linux-store), [macOS](0022-permission-store-management.md#macos-store), [Windows](0022-permission-store-management.md#windows-store) |
| Reports and failures | [Diagnostics](#diagnostic-options), [troubleshooting](0026-structured-configuration-diagnostics.md#reading-a-failure) |
| Windows auditing | [Setup](0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing), [files](0026-structured-configuration-diagnostics.md#windows-file-access-auditing), [connections](0026-structured-configuration-diagnostics.md#outbound-connection-denials), [results](0026-structured-configuration-diagnostics.md#checking-windows-audit-results) |
| Limits and status | [Resource limits](#resource-and-compatibility-boundary), [exit status](#exit-status) |

Code that matches on `cageforge_cli::Command` handles the
`Command::Manual { topic, format }` variant or delegates the command to `execute`.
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

Without `config`, `run`, `explain`, `check`, `doctor`, `schema`
and `permissions` report `cli_config_feature_required` and exit with
status 2. The CLI retains the native setup commands on Windows.

## Execution sequence

1. Resolve one source. For a file, apply inheritance
   and the platform overlay. Reject conflicting base options before launch.
2. Bind paths, environment, policy and all ceilings in a `Sandbox`.
3. Select the final argv and all three streams in a `LaunchPlan`.
4. Check each requested change against the original denials and owner
   limits. Review the final command and changes together under the selected
   [approval mode](0025-dynamic-permission-escalation.md#approval-modes).
   A missing or mismatched grant stops a launch that requires approval.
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

`doctor` shows installation warnings before it checks the profile, helpers
and backend. It returns 0 if those checks pass, even when it finds several
copies of the CLI. A failed check returns 2.

## CLI installations

See [Which copy of Cageforge is running?](https://github.com/m62624/cageforge/blob/main/INSTALL.md#which-copy-of-cageforge-is-running)
for shell commands and [Uninstall](https://github.com/m62624/cageforge/blob/main/INSTALL.md#uninstall)
for removal by installation method.

`doctor` and the verified CLI staged by the shell and PowerShell installers
share one local inventory. Staging has no public CLI subcommand. Keep this
work out of normal launches and library sessions. A staged executable
never counts as an installed copy.

| Installation | Default executable directory for a new installation |
| --- | --- |
| Linux or macOS shell | `~/.local/bin` |
| Windows PowerShell | `%LOCALAPPDATA%\Programs\Cageforge\bin` |
| Windows MSI | `%ProgramFiles%\cageforge-cli\bin` |
| Cargo or cargo-binstall | `~/.cargo/bin` or `%USERPROFILE%\.cargo\bin` |
| Homebrew | `bin` in the selected Homebrew prefix |
| Portable archive | The extracted program directory |

### Inspection

Report the running file separately from the first executable in the
current `PATH`. On Windows also check the user's next environment with
`CreateEnvironmentBlock`. Shell aliases, cached lookups and application
settings can override this ordering. Only the installer can compare the
state before and after a change.

Inspect known local roots, the selected destination, the current user's
receipts, Cargo records, Homebrew kegs or Windows Installer registrations
as applicable. Avoid full disk searches, network shares and lookup by
execution. Windows uses registered machine component paths and can read
file version resources without running the file. A version, filename or
directory alone cannot establish ownership. Mark missing or uncertain
evidence explicitly. Treat a hard link as another name for the same file.

`doctor` leaves program files, helper caches, receipts, journals and `PATH`
unchanged. Show the full path, version and source when known. Use
[installation warnings](0026-structured-configuration-diagnostics.md#installation-warnings)
to explain conflicts and give the next safe check. A record alone cannot
identify a working CLI. Never suggest removing a file with disputed ownership.

### Script installation

The generated script checks the archive against its release digest before
starting the staged CLI. Match version and target. The staged CLI inspects
the destination before writing. A clean install needs no prompt.

| Observation | Action |
| --- | --- |
| One verified script installation | Update the same files in place. Confirm an older shared Cargo location. Keep a matching installation unchanged. |
| Cargo, binstall or Homebrew owns the file | Give the manager's update command when the source is known. Leave that file alone. |
| One older MSI on Windows | Offer its matching MSI update. Cancel without creating a PowerShell copy on refusal or failure. |
| Multiple copies or uncertain ownership | Show the paths and what `PATH` selects. Require an explicit choice. Never replace a disputed file. |
| Only the script receipt remains at the selected destination | Require confirmation before reusing its record. All program paths must be vacant. Recheck the receipt and refuse competing claims. |
| Explicit independent installation | Check the selected root, show the resulting priority and preserve all other copies. |

`CAGEFORGE_CLI_INSTALL_DIR` selects a root with a `bin` subdirectory.
`CARGO_HOME` helps find Cargo and older script installations. It does
not set a new script's default. Respect `CAGEFORGE_CLI_NO_MODIFY_PATH`
and `XDG_CONFIG_HOME`. Keep distinct receipts for independent copies.
Record the version, architecture, actual paths, file hashes and whether
the installer added the directory to `PATH`. User receipts cannot
authorize elevated writes.

Recheck the destination and all managed files before replacement. On
failure restore verified previous files and records where safe. Preserve
unrelated changes. Report an incomplete recovery or unconfirmed update as
a failure. On success show the actual installation path and explain how
to run the selected copy if the shell will pick another one.

### Windows Installer

For a PowerShell update of a confirmed MSI, display the old version,
location and proposed version before starting Windows Installer. Accept
`Y` or an explicit Enter. EOF, cancellation and unattended input cannot
confirm an update. Verify the MSI for the same release and architecture,
protect it from replacement and use the system Windows Installer. Verify
registration, all three files and the new environment after the update.
Report the Windows Installer result and any log location. Distinguish a
required restart from failure. Never restart the computer automatically.

Direct MSI installation preserves the system `PATH` feature. A read-only
probe looks for user copies in known local directories. The wizard shows
their paths, the selected MSI destination and the effect of system `PATH`
before confirmation. Silent installation records coexistence in the
verbose MSI log. Both modes check the final destination before the upgrade
can remove the previous version. Refuse an occupied file without a matching
registered machine component. Keep other user installations in place.

## Embedding

In `Command::Manual { topic, format }`, use `None` for the full guide or
`Some(ManualTopic::Examples { name })` for the catalog (`name: None`)
or one document (`name: Some("read-only".into())`). Names are exact and
case-sensitive. A caller that bypasses Clap and supplies an unknown name
receives `CliError::UnknownManualExample` before the CLI writes any output.
Use `RunArgs::config` for the file and `RunArgs::profile` for the profile name.
When constructing a `RunArgs` literal, move inline settings into
`policy: Box<PolicyArgs>`. For example, set `args.policy.files.read`,
`args.policy.network.net` and `args.policy.command.cwd` on
`RunArgs::default()`. Leave the entire policy at its default when selecting
a document. Keep native paths and arguments as OS strings.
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
pass `--timeout-ms` with a positive value for inline rules or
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
the WiX `UpgradeCode`, PATH and executable component GUIDs stable across
compatible releases. A different ProductCode for the same three-part
version replaces its predecessor. Reject downgrades. See
[CLI installations](#cli-installations) for destination and ownership checks.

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

Print the final report to stdout. In human mode identify the CLI that
remains installed. Keep the user cache and other program installations.
Successful removal exits with code 0,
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
