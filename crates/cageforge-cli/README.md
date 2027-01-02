> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-cli

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.
Each `cageforge-cli run` starts a separate `OneShot` sandbox. The command
can use installed tools and libraries within the permissions you grant.
Files written to `out` in the examples stay there after the command exits.

[Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
Use a [Cageforge library](https://github.com/m62624/cageforge#use-a-library) to run commands with the same permissions in one `Session`.

[Install the CLI](https://github.com/m62624/cageforge/blob/main/INSTALL.md) first.
Run `cageforge-cli doctor` to check the program path, version and backend.
If your shell still finds an older version, [check which copy runs](https://github.com/m62624/cageforge/blob/main/INSTALL.md#which-copy-of-cageforge-is-running).
On Windows, the default `auto` selects MXC when available and ACL otherwise.
ACL and the MXC proxy require [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
See [Windows setup and cleanup](https://docs.rs/cageforge-cli/latest/cageforge_cli/#windows-setup-and-cleanup) to select an engine or remove prepared permissions.

## Choose a policy

Cageforge blocks IP access by default. Choose one source for the rules.

- **Flags.** With no file selected, use `--read .` to read the current
  directory or `--net example.org:443` to allow one destination.
- **TOML.** `--config PATH` takes precedence over `CAGEFORGE_CONFIG`.
  `--profile NAME` selects a profile in that file. Omit it to use
  `default_profile`. If the file has no default, use `explain` to list
  the names and select one for `run` or `check`.

With a file, set permissions and approval in the document. Unset
`CAGEFORGE_CONFIG` to switch back to flags. You can replace the program
after `--` while keeping the profile's rules.

## Start from an offline example

In a new directory, save one line, `ready`, in `job.log`. Run
`cageforge-cli manual examples` to list the [sample policies](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md#toml-examples).
`cageforge-cli manual examples --help` shows the same names and summaries.
Choose a name to print the same [TOML available in Rust, Python and Java/Kotlin](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples).
Use a new filename when saving one. The shell overwrites an existing file.

**Linux and macOS**

```sh
cageforge-cli manual examples read-only > sandbox.toml
cageforge-cli explain --config sandbox.toml
cageforge-cli run --config sandbox.toml -- /bin/cat job.log
```

**Windows PowerShell 5.1 and PowerShell 7**

The first `cmd.exe` preserves the TOML bytes in both shells. The last
one runs its `type` command. The examples let the Windows token and each
pipe's permissions control [named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy).

```powershell
cmd.exe /d /c "cageforge-cli manual examples read-only > sandbox.toml"
cageforge-cli explain --config sandbox.toml
cageforge-cli run --config sandbox.toml -- "$env:SystemRoot\System32\cmd.exe" /d /c type job.log
```

The preview shows what the command can read. The run prints `ready`.
The rule for `.` covers the whole directory containing `sandbox.toml`.
Moving the file changes which directory the command can read.

### Ask to read a report

On Linux or macOS, create `src` and `reports` beside `sandbox.toml`.
Save `ready` in `reports/result.txt`. The `ceiling` example starts in
`src` with read access there. The owner lets you request access to
`reports` for one launch.

```sh
cageforge-cli manual examples ceiling > ceiling.toml
cageforge-cli explain --config ceiling.toml --request-read reports -- /bin/cat "$PWD/reports/result.txt"
cageforge-cli run --config ceiling.toml --request-read reports -- /bin/cat "$PWD/reports/result.txt"
cageforge-cli explain --config ceiling.toml --request-read-write reports
```

The CLI resolves `reports` beside the file. Pass the absolute path to
`cat` because it runs in `src`. Review the change and enter `yes` at the
prompt to see `ready`. The last preview asks for write access. It exceeds
the owner's limit and exits with code 2 before prompting.

On Linux, compare these launches with `CAGEFORGE_CONFIG` unset.
The first lists the current directory. The second lists only `src`.
For the last one, run `git init` in the test directory first. Review
the command in a terminal and enter `yes` to see its status.

```sh
cageforge-cli run --read . -- ls
cageforge-cli run --config ceiling.toml --profile ceiling -- ls
cageforge-cli run --read . --approval-mode preflight --approval-persistence launch -- git status
```

## Run without a file

For a read-only check, [search a test file](https://github.com/m62624/cageforge/blob/main/README.md#start-with-the-cli).
The next examples also let the command write to a directory.
Start in an empty directory. Leave `CAGEFORGE_CONFIG` unset.
Put the program and its arguments after `--`.
The CLI passes each argument to the program without opening a shell.
On Windows, run `.bat` and `.cmd` files with `-- cmd.exe /d /c script.cmd`.
See [how to quote paths inside a script on MXC](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#cmd-and-batch-files).

The default policy allows reads of standard system files.
Use `--read .` or `--read-write .` to grant project access. Use `--deny ./secrets` for an exception.
Each flag takes one path. Relative paths start at the launch directory.
Choose `--system minimal` for fewer system files. The default is `standard`.
Repeat `--system-path PATH` to replace that set with absolute read-only paths.

With `--read` or `--read-write`, a command can also
[run programs and load libraries](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution)
from the selected paths when the OS permits it.

Use `--temp private` for a fresh directory per command. Cageforge sets `TEMP`, `TMP` and `TMPDIR`.
For tools that ignore these variables, `--read-write /tmp` or PowerShell's `--read-write "$env:TEMP"`
grants access to the entire shared directory. This exposes other files there.
On Windows, MXC requires `--windows-os-sockets` for writable paths, including private temp.

Your shell runs the preparation commands outside the sandbox.

<details>
<summary>Linux — sort a list and send an HTTPS request</summary>

```sh
printf 'pear\napple\npear\n' > fruit.txt
cageforge-cli run --read . -- /usr/bin/sort -u fruit.txt
mkdir out
cageforge-cli run --read . --read-write ./out -- /usr/bin/sort -u -o out/list.txt fruit.txt
```

The first run prints `apple` and `pear` once each.
The second run writes the same list to `out/list.txt`.
Only `out` gets write access.

For HTTPS, give curl access to the certificate file and the destination.
This example uses the CA bundle path on Ubuntu.
If your system uses a different file, change `ca`.

```sh
ca=/etc/ssl/certs/ca-certificates.crt
cageforge-cli --diagnostic-trace=full run --read "$ca" --net api.github.com -- \
  /usr/bin/curl -fsS --max-time 15 --cacert "$ca" https://api.github.com
```

Look for JSON on standard output. The trace goes to standard error.
The network rule applies to the host. It does not limit the URL path.
Run `cageforge-cli doctor` to see the Landlock ABI and [offline Unix socket support](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets).
Offline commands without socket grants do not need Landlock.
See the [Linux requirements](https://docs.rs/cageforge-linux/latest/cageforge_linux/#linux-requirements).

</details>

<details>
<summary>macOS — check a property list and convert it to JSON</summary>

```sh
printf '{ Name = "Sample"; }\n' > app.plist
cageforge-cli run --read . -- /usr/bin/plutil -lint app.plist
mkdir out
cageforge-cli run --read . --read-write ./out -- /usr/bin/plutil -convert json -o out/app.json app.plist
cat out/app.json
```

The first run checks the file. The second writes a JSON object with `Name` set to `Sample`.
For a [tool installed under `/opt/sdk`](https://github.com/m62624/cageforge/blob/main/specs/0024-macos-program-loading.md#loading-programs),
add `--read /opt/sdk`.
See the [macOS requirements](https://docs.rs/cageforge-macos/latest/cageforge_macos/#macos-requirements).

</details>

<details>
<summary>Windows — read and sort a file with PowerShell</summary>

Use `--windows-os-pipes` only if you accept the Windows access rules for named pipes.
The sandbox token and the permissions on each pipe control access.
If you require strict pipe isolation, keep the default. Cageforge will refuse the launch.

```powershell
'pear', 'apple', 'banana' | Set-Content fruit.txt -Encoding ascii
$system = "$env:SystemRoot\System32"
New-Item -ItemType Directory out
cageforge-cli run --read . --windows-os-pipes -- "$system\cmd.exe" /d /c type fruit.txt
cageforge-cli run --windows-os-pipes --windows-os-sockets --read . --read-write ./out -- "$system\sort.exe" fruit.txt /o out\list.txt
Get-Content out\list.txt
```

The first run prints the original list. The second writes the sorted list under `out`.
The second command lets Windows control pathname sockets. MXC requires this for writable paths.
Both commands keep IP access off.

For a local HTTP service on port 8080, save [network.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml).
Choose `mxc-proxy` or `acl-proxy` for your installed backend.
Both profiles restrict the command and its children to the same destination.
Both require [setup and network support](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access).

```powershell
cageforge-cli run --config network.toml --profile mxc-proxy -- "$system\curl.exe" -q -fsS http://127.0.0.1:8080/probe
```

</details>

## Run a graphical program

On Linux with KDialog installed and no config file selected, try
`cageforge-cli run --gui auto -- /usr/bin/kdialog --msgbox "Hello from Cageforge"`.
Cageforge shows the program in a separate viewer without sharing your
clipboard. Use `--gui wayland` or `--gui x11` to require one protocol.

Networking is off by default. For a program that uses the proxy, add
`--net example.org:443` to allow one destination. Preview the policy with
`cageforge-cli explain --gui auto --net example.org:443`. The network route
should be `Proxy`. A private display cannot use direct networking or
external Unix sockets.

With a file, set the
[Linux display mode](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#a-private-display-on-linux)
in the profile.

Only Linux has a `--gui` option. On Windows, MXC can show a window on
your desktop. ACL keeps windows on a separate desktop out of view.
[Compare display isolation, network modes and tested applications](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#graphical-applications).

## Allow a subnet with one exception

With `CAGEFORGE_CONFIG` unset, preview the rules without opening a connection.
The first policy permits port 443 on `192.168.0.0/24` except at `192.168.0.42`.
The next uses an IPv6 port range. The last starts offline and requests a
smaller subnet for one command within the owner's limit.

On Linux or macOS, run

```sh
cageforge-cli manual examples network-cidr
cageforge-cli explain --net 192.168.0.0/24:443 --deny-net 192.168.0.42/32:443
cageforge-cli explain --net '[fd12:3456::/48]:8000-8099'
cageforge-cli explain --approval-mode on-demand --ceiling-net 192.168.0.0/24:443 --request-net 192.168.0.16/28:443
```

On Windows, the following flags delegate named pipes and pathname sockets
to Windows. Both [Windows engines](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility)
need setup for proxy traffic. Use PowerShell to preview the policies.

```powershell
cageforge-cli explain --windows-os-pipes --windows-os-sockets --net 192.168.0.0/24:443 --deny-net 192.168.0.42/32:443
cageforge-cli explain --windows-os-pipes --windows-os-sockets --net "[fd12:3456::/48]:8000-8099"
cageforge-cli explain --windows-os-pipes --windows-os-sockets --approval-mode on-demand --ceiling-unix-socket-mode enabled --ceiling-net 192.168.0.0/24:443 --request-net 192.168.0.16/28:443
```

Look for `Proxy` and `Deny -> Allow` on the requested /28. A /16 request
exceeds the limit. A [CIDR allow](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
covers IP addresses only. A DNS name needs its own rule. A matching deny
also blocks DNS answers. See the prefix notation for
[IPv4](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1) and
[IPv6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).

## Use a TOML file

Follow the [TOML guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log)
to find `2:ready` in `job.log` with [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml).
The profile uses automatic selection on Windows. Check its named pipe setting first.
For other tasks, choose a [sample profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md).
Use only files you trust.

- `explain` shows the source and the permissions. It hides argument and environment values.
- `check` tests the selected profile and backend together. It starts no workload and grants no access.
  It uses a system program if the profile has no command. A pass cannot guarantee that the program will succeed.
- `run` starts the command. Use `--` to supply a program or replace the one in the file.

Relative rules and permission requests use the TOML file's directory. Inline
rules still use the launch directory. When migrating a global file, replace
relative project grants with trusted absolute paths. Review any saved decisions
against the new paths before approving a command.

Save [permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
in `policies/`. Inside that directory, create `app/job.log`, `reports/job.log`
and `private/job.log` as shown in the [guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits).
From the parent directory, preview a request to read the reports.

```sh
cageforge-cli explain --config policies/permission-ceiling.toml --request-read reports
```

The profile starts offline. It can read the app log. An [owner ceiling](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change)
permits a request to read reports and forbids writing them. The preview
shows the current permissions, the source of each limit and the proposed
change. A ceiling never opens a path by itself.

To preview a traffic limit, try `cageforge-cli explain --config network-limits.toml`.
The [example profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-limits.toml)
allows 100 MiB of proxy traffic in both directions combined and four simultaneous
connections. Each `run` starts with a fresh allowance.

Set `default_profile` at the top of your file. Use `--profile NAME` to override it.
`explain` lists the profiles and describes the default. Select one name to see
only its permissions. Each profile can have a one-line description of up to 160 characters.
The CLI reads the file on each invocation and applies the [settings for your system](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#profiles-and-platform-settings).
Edit the profile to change its base policy. For a single command, you can
[request additional access](https://docs.rs/cageforge-cli/latest/cageforge_cli/#manage-approvals)
when the profile allows requests.

### Moving from the profile command

Use `manual examples` in place of `profile list`. Use `manual examples NAME`
to view or save TOML in place of `profile show` and `profile export`.
For a read-only launch, replace `run --profile read-only -- ls` with
`run --read . -- ls` on Linux, or [save an example](https://docs.rs/cageforge-cli/latest/cageforge_cli/#start-from-an-offline-example)
and use `--config`. The new example uses standard system paths.
Earlier exports keep their settings, including minimal system paths in
the old read-only file.

For Rust callers embedding the CLI, replace `cageforge_cli::ProfileCommand`
and `Command::Profile` with `Command::Manual { topic, format }`.
`ManualTopic` now implements Clap's `Subcommand`. Use
`ManualTopic::Examples { name: None }` for the catalog or pass
`Some("read-only".into())` as the name. Select names from
`cageforge::CONFIG_TEMPLATES`. The topic owns its name, so use `clone()`
when you need to reuse it. In matches on `CliError`, replace
`UnknownTemplate` with `UnknownManualExample` and handle
`ProfileRequiresConfig` and `ManualExampleFormat`.
All three report `cli_usage_error`. The CLI no longer
emits `cli_unknown_template`. The [shared catalog](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples)
accepts the same names in all languages.

## Custom profiles

In a new directory, save this file as `base.toml`. Each profile changes one tool's settings.
The example lets Cargo write in `target`. Create that directory before use.

```toml
default_profile = "standard"

[profiles.standard]
description = "Read the project offline"

[profiles.standard.filesystem]
paths = [{ path = ".", access = "read" }]

[profiles.python]
inherits = ["standard"]
[profiles.python.command]
program = "python3"
environment.set.PYTHONDONTWRITEBYTECODE = "1"

[profiles.node]
inherits = ["standard"]
[profiles.node.command]
program = "node"
environment.set.NODE_DISABLE_COMPILE_CACHE = "1"

[profiles.rust]
inherits = ["standard"]
filesystem.paths = [{ path = "target", access = "read-write" }]
[profiles.rust.command]
program = "cargo"
environment.set.CARGO_NET_OFFLINE = "true"
```

```sh
cageforge-cli explain --config base.toml --profile rust -- cargo check
```

This preview needs no toolchain. For a real build, add the
[toolchain and cache paths](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md#build-in-a-separate-workspace).
On Windows, also select the [pipe policy](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#first-launch-and-local-ipc).

## Build Cageforge with an empty Cargo cache

Run this from the root of a fresh Cageforge checkout on Linux. Install Cageforge CLI, Rust with Cargo, Python 3 and the native build tools first. This example uses the CA bundle at `/etc/ssl/certs/ca-certificates.crt`. Adjust both references if your distribution stores it elsewhere.

Start with an empty or missing `target/cargo-home`. Check that Cargo and
rustc are both in `$(rustc --print sysroot)/bin`. Your shell creates the
directories and resolves paths. The final `/bin/sh` runs both the helper
preparation and Cargo inside the sandbox.

On Debian and Ubuntu, the system linker command `/usr/bin/cc` can point
through `/etc/alternatives`. The example lets the toolchain follow those
links. Omit the `--read /etc/alternatives` line on systems without that
directory or with a direct path to the compiler.

```sh
mkdir -p target crates/cageforge-linux/native-assets

env -u CAGEFORGE_CONFIG cageforge-cli run \
  --read . \
  --read /etc/alternatives \
  --read "$(rustc --print sysroot)" \
  --read "$(realpath /etc/ssl/certs/ca-certificates.crt)" \
  --read-write target \
  --read-write crates/cageforge-linux/native-assets \
  --temp private \
  --net index.crates.io:443 \
  --net static.crates.io:443 \
  --env "PATH=$(rustc --print sysroot)/bin:/usr/bin:/bin" \
  --env "CARGO_HTTP_CAINFO=$(realpath /etc/ssl/certs/ca-certificates.crt)" \
  --env "CARGO_HOME=$PWD/target/cargo-home" \
  -- /bin/sh -c 'python3 ci/dist/prepare-native-helpers.py && cargo build --workspace --locked'
```

Cargo downloads dependencies into `target/cargo-home` during the build. The two writable directories keep the build output and the prepared Linux helpers. The command can reach the crates.io index and package servers on port 443. A successful build exits with code 0.
Git dependencies and registry mirrors may need different destinations.

To repeat the build offline, keep `target/cargo-home`, remove both
`--net` options and add `--env CARGO_NET_OFFLINE=true` and
`--env "CARGO_TARGET_DIR=$PWD/target/offline-build"`. The new target
directory forces Cargo to compile again with the cached dependencies.
Replace `run` with `explain` first to check that IP access is disabled.

## Standard streams

The CLI inherits stdin, stdout and stderr by default. Shell pipelines and
redirection work on all backends, including MXC with private temp.
See [stream combinations and library defaults](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#standard-stream-compatibility).

Use `--stdout null` to discard program output or `--stderr null` to discard
the program's errors. CLI diagnostics and approval prompts stay visible.

On Windows, MXC requires all three streams to inherit together or each
stream to use `null` or `pipe`. To close input and still see the output on MXC,
use `--stdin null --stdout pipe --stderr pipe`.
Windows named pipes and Unix sockets have their own rules.

## Use your own helpers

Use `--helpers-dir PATH` with `check`, `run` or `doctor` to select a verified
directory for one command. For a [custom build](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#building-trusted-helpers),
also supply `--trusted-manifest FILE` from a separate trusted location.
Use absolute paths. On Windows, repeat these options for every `setup`
command except `prune --recovery` and `prune --discard-recovery`.

Reuse `search.toml` and `job.log` from the example above. Replace `PATH` with
the helper directory and `FILE` with your saved manifest. Expect `2:ready`.

```sh
cageforge-cli helpers verify --directory PATH --trusted-manifest FILE
cageforge-cli doctor --helpers-dir PATH --trusted-manifest FILE
cageforge-cli check --helpers-dir PATH --trusted-manifest FILE --config search.toml
cageforge-cli run --helpers-dir PATH --trusted-manifest FILE --config search.toml
```

These options grant no file access to the command. If verification fails, the CLI stops.

## Windows setup and cleanup

ACL requires at least Windows 10 or Windows Server 2016.
MXC requires build 26100.9278 or later on Windows 11 24H2.
Check the [minimum build for your Windows release](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements).

Windows requires administrator approval for sandbox setup and the system-wide MSI.
The PowerShell installer can install the CLI for your user without elevation.
You can check status and run commands as a regular user.

Use `--windows-backend mxc` or `--windows-backend acl` to require an engine.
A policy error stops the command.
Both engines support `--temp private` with Proxy and `--windows-os-sockets`. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
The ACL installer creates two local users. To install both backends, run
`cageforge-cli setup install --windows-backend both`.
For a [legacy ACL installation](https://github.com/m62624/cageforge/blob/main/INSTALL.md#upgrade-from-0151-on-windows), `doctor` shows how to keep ACL or switch to MXC alone.
To hide the performance warning, use `--acl-warning never`
for one command or set `CAGEFORGE_ACL_WARNING=never` for all commands.

ACL restores unused permissions automatically. Run `cageforge-cli setup maintenance`
to see the settings and file path. To change the age threshold to 14 days
for every app and project in this installation, run
`cageforge-cli setup maintenance --unused-days 14`.
See [automatic ACL maintenance](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance)
for the size limit and the rules for active commands.
For a custom installation, pass [`--state-dir PATH`](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md#acl-maintenance).

Run `cageforge-cli setup stats` to list projects and check the last cleanup.
For manual cleanup, stop all sandboxes. Preview with `cageforge-cli setup prune --project ID --dry-run`.
Remove `--dry-run` to apply the changes. Use `--all` in place of `--project ID` to clear all projects.
The installation and user files stay in place.

To remove all installed backends, run `cageforge-cli setup uninstall`.
This keeps the CLI and its user cache. See [uninstall instructions](https://github.com/m62624/cageforge/blob/main/INSTALL.md#uninstall)
to remove either one.
For ACL, the terminal shows progress as Cageforge checks permissions.
If cleanup is pending, use the same account to retry with
`cageforge-cli setup prune --recovery` when the originals are available.
This keeps any new setup. To [discard saved records](https://github.com/m62624/cageforge/blob/main/INSTALL.md#1-remove-windows-setup),
preview with `cageforge-cli setup prune --discard-recovery --dry-run`.
Omitting `--dry-run` deletes the records permanently without restoring permissions.

## Diagnostic reports

When the program exits normally, `run` returns its [exit code](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md#exit-status).

Use `--diagnostic-trace` before `run` to show the stages of a failure.
Use `--diagnostic-trace=full` for any program exit, including a nonzero exit code.
Use `--diagnostic-format json` for machine reports. Read each warning
and the final report as separate records.
The program keeps its standard output and error streams.
Use `--diagnostic-file PATH` for a new report or `--diagnostic-log PATH` to append [live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace).
Keep logs outside directories the program can change.
See [how to read a failure report](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#reading-a-failure).
With the Windows ACL backend, [set up auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing) to check file access and blocked connections.

## Manage approvals

Choose an [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes).
With `disabled`, the sandbox still enforces its rules. Use `preflight`
to review each command and `on-demand` to review requests for extra access.
`preflight-and-on-demand` covers both in one decision. With flags, use
`--approval-mode on-demand`. In a file, set `approval.mode = "on-demand"`.

Use `--net example.org:443` to grant access up front. Use
`--request-net example.org:443` to ask for that access for one launch.
A blocked connection never triggers a prompt. The approved destinations
also apply to the child processes that the command starts.

For [approval before launch](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#preflight-approval-and-the-permission-request),
review the request before you grant access.
For an on-demand profile, add `--request-read PATH`, `--request-read-write PATH`
or `--request-net DEST` to one command. Use `--reason TEXT` for an optional
explanation. Review the result with `check` or `explain`. The `--approve` flag
covers only the base preflight. Extra access requires a separate decision.

Save [permission-on-demand.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml)
in an empty directory and run the preview there. The profile already permits
reads and writes in that directory. Set `REPORT` to the absolute path of an
existing file outside it.

```sh
cageforge-cli explain --config permission-on-demand.toml --request-read "$REPORT" -- /bin/cat "$REPORT"
```

On Linux or macOS, replace `explain` with `run` to review and run the command.

Use `cageforge-cli permissions list` to find a saved grant.
Use `cageforge-cli permissions revoke --id GRANT_ID` to remove it for future launches.
See [grant storage and revocation](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#cli-grants) for store paths and pagination.

## Offline help

```sh
cageforge-cli run -h
cageforge-cli run --help
cageforge-cli manual
cageforge-cli manual examples
cageforge-cli manual network
cageforge-cli manual filesystem
cageforge-cli manual approval
cageforge-cli manual ceiling
cageforge-cli manual gateway
```

Use `-h` for common options and `run --help` for every launch option.
`cageforge-cli --help` lists global diagnostics. They work before and
after a subcommand up to `--`. Use `manual -h` to list topics and
`manual examples --help` for sample names. The full guide, individual
topics and catalog also accept `--format man` for a section 1 page.

To check TOML field names and types in an editor, save the schema
with `cageforge-cli schema > cageforge.schema.json` in a shell with UTF-8
output. Use `explain` to review the resolved policy and `check` to test
it against your system.

See [Uninstall](https://github.com/m62624/cageforge/blob/main/INSTALL.md#uninstall) for file locations and cleanup commands on each system.
Use the [Rust library](https://crates.io/crates/cageforge) to capture output in an application.
