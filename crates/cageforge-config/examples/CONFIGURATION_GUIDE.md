# Configure Cageforge with TOML

A profile specifies what a program can read, change and contact.
A file can contain several profiles. Use a file from a trusted source.
[Install the CLI](https://github.com/m62624/cageforge/blob/main/INSTALL.md) before you start.

## Search a log

Reuse `job.log` from the [first CLI example](https://github.com/m62624/cageforge/blob/main/README.md#start-with-the-cli)
or create it in an empty directory with these three lines.

```text
start
ready
done
```

Save the **Raw** contents of [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml) next to the log.
On Windows, run `cageforge-cli doctor` first. Check the path to `findstr.exe`.
The profile uses automatic backend selection. Use it only if you accept
[Windows pipe permissions](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#first-launch-and-local-ipc).
Open a terminal in that directory.

```sh
cageforge-cli explain --config search.toml
cageforge-cli check --config search.toml
cageforge-cli run --config search.toml
```

1. In the preview, find the `search` profile, your workspace and the disabled network.
2. Check that the system can prepare the sandbox. This step does not search the file.
3. Check the result of the search. You should see `2:ready`.

The profile uses `grep` on Linux and macOS. The Windows section replaces it with `findstr.exe`.
Change `ready` to `done` in the `args` list for your system.
Run the last command again. The line number changes to 3.
Restore `ready` before you use the library examples.

### How to read the file

| Field | Effect in this example |
| --- | --- |
| `default_profile` | The CLI uses `search` unless you select another profile with `--profile`. |
| `filesystem.system` | Select read-only system tools and libraries. |
| `filesystem.paths` | The rule for `.` lets the program read the directory containing the TOML file. |
| `network.mode` | The program cannot make IP connections. |
| `command` | The program gets each item in `args` as a separate argument. |
| `platforms.windows` | Only Windows uses the changes in this section. The common rules still apply. |

Set `description` on each profile to describe its use in one line of up to 160 characters.
A file can omit the command. Supply the program and its arguments after `--`.
This also replaces a command in the file. The permissions and time limit still apply.

#### Profiles and platform settings

A profile names the settings for one task. You choose the name after
`profiles`. One file can describe several tasks. Select one with
`--profile NAME` or let the CLI use `default_profile`.

Within that profile, Cageforge picks the `platforms` section for the
target operating system. These sections create no extra profiles.
The CLI runs locally. You cannot use `--profile` to switch systems or run
a command on another computer.

Save this example as `inspect.toml`.

```toml
default_profile = "inspect"

[profiles.inspect.network]
mode = "disabled"

[profiles.inspect.platforms.linux.filesystem]
paths = [{ path = "/etc/os-release", access = "read" }]

[profiles.inspect.platforms.macos.filesystem]
paths = [{ path = "/System/Library/CoreServices/SystemVersion.plist", access = "read" }]

[profiles.inspect.platforms.windows]
backend = "auto"
```

Run `cageforge-cli explain --config inspect.toml --profile inspect`.
You can omit `--profile inspect` because the file selects it by default.
The same profile disables IP connections on every system.

| System | What the platform section adds |
| --- | --- |
| Linux | Read access to `/etc/os-release`. |
| macOS | Read access to `/System/Library/CoreServices/SystemVersion.plist`. |
| Windows | Automatic selection of ACL or MXC. No extra file access. |

This preview resolves the rules. Check file availability, permission to run
the program and the [required platform setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md) separately before launch.

When a profile [inherits settings](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/profile-inheritance.toml),
Cageforge reads the parents from left to right, then the child. For each
profile it applies common settings first, then the matching platform
section. If that section is absent, the common and inherited settings
still apply. [Merge rules](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#resolution-rules)
vary by field. Explicit denials and owner limits stay in force. Cageforge
rejects unknown system names and misspelled keys.

Owners can also use `ceilings.<name>.platforms.<os>`. In
[ceiling-platforms.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/ceiling-platforms.toml),
the `search` profile selects the `audit` ceiling. It denies access to
`private` on every system. This section also excludes environment variables
whose names start with `DEMO_SECRET` on Linux.

```toml
[ceilings.audit.platforms.linux.environment]
filters = { "DEMO_SECRET*" = "exclude" }
```

### A private display on Linux

In [linux-desktop.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/linux-desktop.toml),
`desktop` is the profile, `linux` selects the operating system and
`gui` belongs to that platform.

```toml
[profiles.desktop.platforms.linux.gui]
mode = "auto"

[profiles.desktop.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

On Linux, `auto` offers the available private display protocols.
Use `wayland` or `x11` to require one. A child profile can set
`disabled` to turn off an inherited display. Windows and macOS ignore
the Linux section.

On Windows, the example lets Windows check local pipe access against
the sandbox token and each pipe's permissions. Omit the Windows section
if you require [strict pipe isolation](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy).
In that case, both ACL and MXC refuse to start the command.

The example starts offline. To let a proxy-aware application connect to
`example.org:443` on Linux only, append this section to the example.

```toml
[profiles.desktop.platforms.linux.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.org:443", access = "allow" }]
```

A private display cannot use direct networking or external Unix sockets.
File rules and [owner limits](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#owner-limits)
still apply.

## Owner limits

Save [permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml) as
`policies/permission-ceiling.toml`. Create `app`, `reports` and `private`
inside `policies`. Put a file named `job.log` in each. Give each file a
different line containing the word `error`. Run these commands from the
parent of `policies`.

```sh
cageforge-cli check --config policies/permission-ceiling.toml
cageforge-cli explain --config policies/permission-ceiling.toml
cageforge-cli run --config policies/permission-ceiling.toml
cageforge-cli explain --config policies/permission-ceiling.toml --request-read reports
```

The command prints only the line from `app/job.log`. The last preview
shows how reading reports would change the policy. The owner allows that
request. Approval is still required. A request to write reports or read
`private` fails before approval. Replacing the program or arguments leaves
these limits intact.

A profile selects a ceiling with `ceiling = "owner"`. Give that ceiling a
table for each area you want to limit. An omitted area imposes no limit.
For example, a ceiling that lists only paths still lets an offline agent
[ask for network access](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#offline-profiles-and-network-access) in on-demand mode.
An empty definition fails validation. Each parent keeps its limits and
the selected platform can add more. An application can also impose a
separate trusted limit, even when a user supplies the profile.

| Table under `ceilings.owner` | Settings and defaults |
| --- | --- |
| `filesystem` | `mode = "restricted"` closes the list. `paths = []` grants no project files. Add `system = "standard"`, `"minimal"` or an absolute list for read-only runtime paths. The default `temp = "disabled"` blocks private storage. Keep the default protection for `.git`. Use `additional_protected_paths`, `security` and `glob_scan_max_depth` as in a profile. |
| `network` | Use `mode = "disabled"` to require offline operation. A `domains` list defaults to `domain_mode = "restricted"`. An empty restricted list permits no domains. `local_network_access` defaults to `"deny"` for IP rules. The socket settings are `unix_socket_mode` and `unix_sockets`. |
| `network_limits` | Limit total `bytes` and simultaneous `connections` for one session. Neither field grants access to a server. |
| `local_ipc` | Use `unix_sockets` for individual paths or `windows_named_pipe_mode` on Windows. For a Windows proxy, explicitly select compatible Unix socket delegation in both the profile and the ceiling. A domain request cannot supply it. |
| `environment` | `inherit` is a maximum. Omitting it keeps the requested base. `filters` and `remove` restrict variables. If the final command explicitly sets a blocked variable, planning fails before launch. |
| `platforms.linux`, `platforms.macos`, `platforms.windows` | Include applicable limit tables on that platform. An explicit common restriction remains in effect. |

An unknown ceiling name identifies the profile field to fix. Remove
unsupported settings such as `command`, `approval`, `backend` and
`network.gateway` from owner tables. Keep the approval decision in the host.
See [shared limits](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling-shared.toml)
for a writer that inherits a private folder denial and a reviewer that loses write access.

## Paths and selectors

Select one file or directory per rule. Resolve each relative rule from the
directory containing its TOML file. This includes relative globs and command
working directories. For a shared global configuration, replace grants that
used to depend on the launch directory with absolute project paths.
An application that reads TOML text supplies its own trusted base.
Arguments do not grant access. Cageforge rejects grants to a volume root.

| Rule | Effect |
| --- | --- |
| `{ path = ".", access = "read" }` | Read the project. |
| `{ path = "target", access = "read-write" }` | Create, change and delete build files. |
| `{ path = "secrets" }` | Deny this directory and all descendants. |
| `{ glob = "**/*.secret", access = "deny" }` | Deny matching files on a backend that supports globs. |

An explicit deny always wins. Omitted access means deny.
Set `temp = "private"` under `filesystem` for isolated writable storage.
Programs can find it through `TEMP`, `TMP` or `TMPDIR`.
A tool that ignores these variables might need `{ path = "/tmp", access = "read-write" }` instead.
That rule also exposes other files in the shared directory.
See [private-temp.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/private-temp.toml). The example uses ACL on Windows.
MXC requires `unix_socket_mode = "enabled"` for any writable path, including private temp.
Both engines support Proxy with private temp. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
The IP network can stay disabled.

Use paths for the selected system. For Windows, use forward slashes or single-quoted TOML strings.
See the [Unix](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/platform-targets-unix.toml) and [Windows](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/platform-targets-windows.toml) path references.

### Read-only system files

Use `system = "minimal"` for the smaller set below.

| System | Minimal runtime | Additional files to check |
| --- | --- | --- |
| Linux | `/usr`, `/bin`, `/lib` and `/lib64` when present | Certificates under `/etc` or a tool installed under `/opt` |
| macOS | `/usr/bin` and the system libraries and frameworks that Seatbelt permits | Executables and libraries outside the system runtime |
| Windows | The CLI uses `%SystemRoot%\System32` | Application DLLs and settings outside System32 |

On Windows, Cageforge reads the system paths from Windows APIs.
For a custom Rust backend, supply the paths in `PathResolutionContext`.

## Additional files and runtime directories

The default `system = "standard"` includes system tools and libraries.
Use `system = ["/usr/bin", "/usr/lib", "/lib"]` to replace all optional paths.
Use `system = []` to clear them. Check that your program still has its loader and libraries.
Repeat `--system-path PATH` for a custom set on the command line.
To keep the defaults and add a dependency, give it a separate `read` rule.
On Linux, `standard` adds the loader settings, time zone, OS release, `/sbin`, TLS certificates and available Nix system paths.
On macOS, `standard` includes system tools, frameworks, and library directories under `/opt/homebrew` and `/usr/local`.
The fixed Seatbelt rules for system commands and the loader also apply to `custom`.
Windows Standard includes System32, SysWOW64, .NET, fonts, WinSxS, globalization, system resources and both Program Files trees.
In `[profiles.NAME.platforms.windows]` set `backend = "auto"`, `"mxc"` or `"acl"`.
Auto selects MXC on a supported host. Only ACL supports filesystem glob rules.
On Windows, include System32 in a custom runtime. Avoid broad grants to temporary directories.

Use the [three-system example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/additional-runtime-paths.toml) to add a path.
Replace the example path with an existing path on your system.
If the profile already has a list of rules, add the new rule to that list.

### Linux configuration file

A TLS client needs both the destination and the certificate bundle.
Check the path on your distribution.
The [Linux CLI example](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) gives curl read access to one CA file.
A network rule alone cannot make that file readable.

### macOS programs

Give the command read access to the executable and its libraries.
For example, a read rule on `/opt/sdk` covers both `/opt/sdk/bin/tool`
and its libraries in `/opt/sdk/lib`. If you allow only the executable,
add separate read rules for any libraries outside the system runtime.
See the [macOS profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/runtime-executable.toml)
and [how Seatbelt loads code](https://github.com/m62624/cageforge/blob/main/specs/0024-macos-program-loading.md).

### Windows application directory

Give read access to the program and its DLLs.
If the program needs one settings file under `ProgramData`, add a rule for that file.
A file grant does not give permission to list its parent directory.

## Network and local services

The default network mode is `disabled`.
For IP addresses, try `cageforge-cli manual examples network-cidr`.
This [profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/templates/network-cidr.toml)
allows `192.168.0.104:443` and blocks `192.168.0.42:443` without allowing
other local networks. A [CIDR prefix](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
can also include a port range, as in `[fd12:3456::/48]:8000-8099`.
A name needs its own rule even when it resolves inside that prefix.

For a client that needs selected servers, use a [restricted gateway](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml).
A host name without a port permits all ports on that host.
A gateway limit controls resources such as connection time. It does not grant access.
Use [direct access](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/direct-network.toml) only if the program can contact any destination, including local services.

On Windows, compare the profiles in [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml).
Use `cageforge-cli setup install --windows-backend both` to try both proxy profiles on an MXC host.
With either `mxc-proxy` or `acl-proxy`, a network helper such as Git's HTTPS client follows the same rules as the program that starts it.

### Limit traffic in a session

Save [network-limits.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-limits.toml).
Use a local HTTP server that serves a short response at
`http://127.0.0.1:8080/probe`. Run `cageforge-cli run --config network-limits.toml`.
Expect the response body from that server. If the port changes, update
both the URL and the allowed destination.

In a library, commands in the same session share 100 MiB and four
simultaneous connections. The owner allows the host to approve up to
1 GiB and eight connections. Raising the limit keeps the current usage.
Each new CLI invocation starts with its own allowance.
See [session network limits](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#session-network-limits)
for the fields and defaults.

### First launch and local IPC

[Local communication](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/local-ipc-platforms.toml) has separate rules from IP access.

- On Linux, run `cageforge-cli doctor` to check [offline Unix socket support](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets).
  Each grant needs a visible path and Landlock `RESOLVE_UNIX`. Omit `unix_sockets` if the command needs no sockets.
- On macOS, list the Unix socket paths the command needs.
- On Windows, `windows_named_pipe_mode = "os_policy"` lets Windows control named pipes.
  The sandbox token and each pipe's permissions determine access.
  The backend refuses strict isolation. A list of individual pipe names is invalid.
  For MXC write access, set `unix_socket_mode = "enabled"` in the Windows network section.
  This delegates pathname sockets to Windows. The IP policy stays separate.
  ACL networked profiles also need OS control of pathname sockets and
  [process isolation support](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access).

## Command settings

`--config FILE` takes precedence over `CAGEFORGE_CONFIG`.
`--profile NAME` selects a profile only in that file. Omit the name
to use `default_profile`. Run `cageforge-cli explain --config FILE`
to list profiles. Without a file, set options such as `--cwd`, `--env`
and `--timeout-ms` directly.

Choose a [shared example](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples)
with `cageforge-cli manual examples` or use the same name in a library.
Save the document in the directory you want relative paths to refer to.
For example, `cageforge-cli manual examples read-only` prints the `read-only`
profile. With your own files, pass the profile name declared in the document.

Use [environment filters](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/environment-order.toml) to control inherited variables.
Use `command.timeout` to limit the lifetime of the process tree.

### Standard input

For a search with closed input, use [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml).
It searches for `error`. On Windows it selects ACL to close stdin while
inheriting both outputs. Use [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml) to keep automatic selection.

By default the CLI inherits stdin, stdout and stderr. Under `command.stdio`,
set `stdin = "null"` to supply end-of-file or set an output to `"null"` to
discard it. Use `"pipe"` for a separate channel. The CLI forwards the bytes
between that channel and its own stream. Approval prompts remain separate.
Each setting survives replacement of the program and arguments.

On Windows, MXC requires all three streams to inherit together or none of them.
Use `stdin = "null"`, `stdout = "pipe"` and `stderr = "pipe"` to close input
and keep both outputs on [all backends](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#standard-stream-compatibility).
A regular library `spawn` starts with these three modes. To send input,
set `stdin = "pipe"` and close the pipe after the last byte.
For large outputs, read both output streams concurrently.

### Preflight approval and the permission request

Choose an [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes).
A [preflight profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-preflight.toml) requires approval before launch.
The request describes the tool, configuration, system, paths and access.
Only the trusted host can issue a grant. A missing or late decision stops the launch.

A [session grant](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-session.toml) stays in memory.
For persistent approval, keep the [grant store](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md)
outside the sandbox. A changed identity or permission set requires a new decision.
Keep grants separate from TOML.
See [how to look up and save a grant](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) in a host application.

### Requesting access for a command or a session

Use an [on-demand profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml)
to run commands within the policy and request changes. To let a host
approve a destination later, leave it off the allowlist. An explicit
`deny` in the profile or an owner restriction blocks approval.

In a library, the host can [reopen a port](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#changing-access)
closed by `session.apply()`. Review the new request, approve it and apply
the fresh grant. Existing processes keep their rights.
The CLI can request access for one command with `--request-read PATH`,
`--request-read-write PATH` or `--request-net DOMAIN`.
See [approval scopes](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#binding-contract).

## Use the profile in an application

Continue with [Rust](https://docs.rs/cageforge/latest/cageforge/#run-a-command), [Python](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md)
or [Java and Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md).
For all fields, use `cageforge-cli schema` or the [configuration reference](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md).
