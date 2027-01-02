# Specification 0016: Windows Backend Implementation

A backend accepts only a prepared request bound to that instance.
Select the engine once, before checking the policy.

- **Run a command.** [First run](#first-run) · [CMD and batch files](#cmd-and-batch-files) · [Compatibility](#windows-backend-compatibility) · [Resolve a conflict](#resolve-a-conflict) · [Direct Rust use](#direct-rust-use)
- **Manage setup.** [Select components](#windows-setup-selection) · [Upgrade ACL](#upgrade-an-older-acl-installation) · [Warnings](#windows-acl-warnings) · [Remove setup](#setup-removal) · [Session cleanup](#session-ownership-and-cleanup)
- **Check a restriction.** [Requirements](#requirements) · [Processes](#launch-and-process-ownership) · [Windows and input](#graphical-applications-tested-with-cageforge-on-windows) · [Files](#filesystem-transaction) · [Network](#network-lowering) · [Streams](#environment-and-standard-streams)
- **Check a slow or failed launch.** [Diagnostics](#diagnostics-and-native-verification) · [First launch](#launch-and-recovery-costs) · [Repeated commands](#repeated-commands-on-windows) · [ACL journal](#acl-journal) · [Automatic cleanup](#automatic-acl-maintenance)

## Engine selection

The default `auto` selects MXC on a supported Windows host with the required
ProcessContainer APIs and path denials. An unsupported host selects ACL.
An explicit choice requires that engine. A failed probe stops Auto and
explicit MXC. Explicit ACL requires no MXC probe. A policy error stops
the launch. Never retry a command on another engine.

Use one probe result for each selection. The Windows backend checks
the [composed filesystem](0010-policy-composition.md) and optional final
streams against that engine. Include the profile, inherited rules, Windows
overrides and every applicable owner limit. A glob in any layer rejects
MXC with `windows_mxc_glob_unsupported` before scanning or checking IPC.
Apply the same checks to direct backend requests and after access changes.

[CLI inspection](0019-cageforge-cli.md#inspecting-a-launch) can report
the selected engine and profile compatibility without creating a session.
The frozen MXC implementation snapshots deny globs for inspection.
Cageforge requires exact paths on MXC because the snapshot cannot cover
future matches. ACL retains its own [glob handling](#filesystem-transaction).

[MXC](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/mxc.rs) uses the Microsoft SDK and
the current user. Each command gets its own ProcessContainer. Check the
effective paths, volume restrictions, environment and network policy before
creation. Reject filesystem globs before scanning. Require a successful
SDK check without DACL augmentation. Ordinary MXC commands do not open the
ACL journal. A local path grant never overrides a Windows access denial.

A session may reuse exact path decisions from the same composed policy and
resolved roots. Reopen paths on every command. Check missing and protected
paths again. Never cache file handles or file contents between commands.
A temporary grant uses a separate context.

For Proxy, run the pinned receiver in a separate AppContainer under the same
account as the MXC client. Check its Job and package SID before resume.
Set `allowedProxyPeer` to that profile. Keep host loopback and general egress disabled.
Bind the gateway to the receiver port.

The SDK keeps its own Job private. For each proxied command the owner
starts the verified installed command runner as a trusted MXC broker in
a new Job with `KILL_ON_JOB_CLOSE`. Establish membership before the broker
calls the SDK. A later assignment would miss children that already started.
Never add the calling application to this Job or share it between commands.
The outer Job allows nesting. MXC still enforces UI isolation for the
workload in its ProcessContainer.

Check the TCP owner, creation time, package SID and membership in the
command's Job for every connection. A descendant must pass all the same
checks. Knowing the receiver address alone grants no access.

The following installation and recovery rules apply to ACL. This engine
requires administrator-provisioned sandbox accounts.

- Verify installation, identity and effective firewall state before launch. Never fall back to the caller's token.
- Use a restricted filesystem policy and an explicit Windows pipe decision.
- Check the suspended child, its token and its Job before resume.
- Retain every enforcement resource until termination is confirmed.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-windows/setup/mod.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/setup/mod.rs) | Installation and verification |
| [`cageforge-windows/setup/uninstall.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/setup/uninstall.rs) | Recovery and removal report |
| [`cageforge-windows/bin/windows_setup/cleanup.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/bin/windows_setup/cleanup.rs) | Elevated verification and journal retention |
| [`cageforge-windows/runner/installation.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/runner/installation.rs) | Separate manifest and credential records |
| [`cageforge-windows/runner/session.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/runner/session.rs) | Parent lifecycle |
| [`cageforge-windows/bin/windows_runner/token.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/bin/windows_runner/token.rs) | Restricted token checks |
| [`cageforge-windows/filesystem/acl.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/filesystem/acl.rs) | ACL transaction |
| [`cageforge-windows/filesystem/acl/cleanup.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/filesystem/acl/cleanup.rs) | Permission recovery and deferred records |
| [`cageforge-windows/filesystem/acl/materialization.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/filesystem/acl/materialization.rs) | Missing paths and removal |
| [`cageforge-windows/network/mod.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/network/mod.rs) | Ingress and routes |
| [`cageforge-windows/psec.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/psec.rs) | Process security environment |
| [`cageforge-windows/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/error.rs) | Setup, verification, runner and network failures |

## Windows backend compatibility

Start with `auto`. Run `cageforge-cli doctor` to see the selected engine.
Auto checks the host. It does not switch engines when a policy fails.
Select ACL explicitly before launch if the policy needs it.
ACL can take longer to start because it checks permissions on project files.

### Network, storage and local sockets

✅ means the engine supports the combination on a compatible host.
❌ means the command must stop before launch. Setup, named pipes and the
other requirements below still apply. Each row describes the effective
policy after inheritance and any approved grants.

- **Offline** disables IP traffic. This is the default.
- **Proxy** applies destination or local address rules. The client must use HTTP or SOCKS5.
- **Direct** allows all IP destinations, including localhost. It removes the proxy restrictions.
- **OS sockets** lets Windows control Unix domain sockets. This setting does not enable IP traffic.
- **Read only** means no writable path. **Write** means one or more writable paths.
  Private Temp adds a writable directory even when the project is read only.

| IP mode | Project and other paths | Private Temp | OS sockets | MXC | ACL |
| --- | --- | --- | --- | --- | --- |
| Offline | Read only | Off | Off | ✅ | ✅ |
| Offline | Read only | Off | On | ✅ | ✅ |
| Offline | Write | Off | Off | ❌ | ✅ |
| Offline | Write | Off | On | ✅ | ✅ |
| Offline | Any | On | Off | ❌ | ✅ |
| Offline | Any | On | On | ✅ | ✅ |
| Proxy | Any | Off | Off | ❌ | ❌ |
| Proxy | Any | Off | On | ✅ | ✅ |
| Proxy | Any | On | Off | ❌ | ❌ |
| Proxy | Any | On | On | ✅ | ✅ |
| Direct | Any | Off | Off | ❌ | ❌ |
| Direct | Any | Off | On | ✅ | ✅ |
| Direct | Any | On | Off | ❌ | ❌ |
| Direct | Any | On | On | ✅ | ✅ |

On MXC, Direct also permits incoming private network traffic.
Do not use Direct to solve a Proxy conflict. It removes the destination limits.
If Windows must block Unix sockets, use Offline. For writes, select ACL.

### Other requirements

| Request | MXC | ACL |
| --- | --- | --- |
| Start without Windows setup | ✅ Offline and Direct | ❌ |
| Use Proxy without setup | ❌ | ❌ |
| Use exact files, directories and nested denials | ✅ Subject to existing NTFS rights | ✅ Subject to ACL preparation |
| Use filesystem glob rules | ❌ Use exact paths | ✅ |
| Let Windows check named pipes | ✅ | ✅ |
| Require strict pipe isolation or select individual pipes | ❌ | ❌ |
| Allow only selected Unix socket paths | ❌ | ❌ |
| Use a Session or OneShot | ✅ | ✅ |
| Give a child process the same restricted proxy route | ✅ | ✅ |

Both engines require `windows_named_pipe_mode = "os_policy"` for Windows launches.
The sandbox token and each pipe's permissions control access. This is separate
from Unix sockets and [standard streams](0008-command-model.md#standard-stream-compatibility).
See [requirements](#requirements) for the Windows APIs and versions that
each mode needs.

### Resolve a conflict

| Condition | Keep the requested feature | Alternative |
| --- | --- | --- |
| `windows_mxc_private_temp_sockets` | Use Offline with ACL to keep private Temp and block sockets. | Let Windows control sockets. Or disable private Temp and remove all other write grants. |
| MXC write access with OS sockets off | Select ACL for offline writes. | Let Windows control sockets or make all paths read only. |
| Proxy or Direct with OS sockets off | Let Windows control sockets if the policy permits it. | Disable IP access. Changing the backend alone does not help. |
| MXC rejects a glob | Select ACL to keep the pattern. | Use exact paths only if they express the full rule. |
| MXC rejects `Inherit` with `Pipe` or `Null` | Select ACL to keep the stream settings. | Inherit all three streams, or select `Pipe` or `Null` for each. |

Use these settings for the selected profile. Replace `NAME` with its name.
For a TOML launch, edit the file. The CLI also accepts a backend override.

| Change | TOML | CLI without a file |
| --- | --- | --- |
| Select ACL | `backend = "acl"` under `profiles.NAME.platforms.windows` | `--windows-backend acl` |
| Select MXC | `backend = "mxc"` in the same section | `--windows-backend mxc` |
| Let Windows control named pipes | `windows_named_pipe_mode = "os_policy"` under `profiles.NAME.platforms.windows.local_ipc` | `--windows-os-pipes` |
| Let Windows control Unix sockets | `unix_socket_mode = "enabled"` under `profiles.NAME.platforms.windows.network` | `--windows-os-sockets` |
| Block Unix sockets offline | `unix_socket_mode = "disabled"` in that network section | Omit `--windows-os-sockets` |
| Turn private Temp on or off | `temp = "private"` or `temp = "disabled"` under `profiles.NAME.filesystem` | `--temp private` or `--temp disabled` |
| Disable IP access | Set `mode = "disabled"` under `profiles.NAME.network`. Remove conflicting inherited network rules. | Omit all `--net` options |

Disabling private Temp removes the extra grant. It does not grant access to the
host's shared Temp. A program that ignores the environment needs an explicit
path rule. This can expose files from other applications.
See the [Windows profiles](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml)
and the [offline Temp profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/private-temp.toml).

## Graphical applications tested with Cageforge on Windows

These checks ran in Windows Sandbox on Windows 11.
Compare [display isolation and network modes across platforms](0008-command-model.md#graphical-applications).

| Backend | Application | What happened |
| --- | --- | --- |
| MXC | Win32 and WPF | Both windows opened and accepted clicks and text. |
| MXC | Edge with private Temp | A local page accepted input, submitted a form and drew on a canvas. |
| MXC | Edge with an explicit proxy | The window displayed the allowed HTTPS page. |
| MXC | Electron | Chromium stopped while preparing a second desktop. No window appeared. |
| ACL | Win32 | The window drew a frame on its private desktop. It stayed out of view and did not take focus. |

Windows has no `--gui` option. A focused MXC window can receive your input
even when the program cannot send input to other windows.

The same Win32 application drew a frame and requested two HTTPS pages.
It used the Cageforge proxy when provided. The MXC window accepted a
button click. The ACL window stayed on its private desktop in every mode.

| Network mode | CLI network options | MXC | ACL |
| --- | --- | --- | --- |
| Offline | None | Neither name resolved | Neither name resolved |
| Proxy with an allowlist | `--net example.com:443` | 200 and 403 | 200 and 403 |
| Proxy without an allowlist | `--network-mode enabled` | Both returned 200 | Both returned 200 |
| Direct | `--network-mode enabled --local-network-access allow` | Both returned 200 | Both returned 200 |

The requests went to example.com and example.org, in that order. The
networked runs used the [Windows IPC options](0023-local-ipc-capability.md)
`--windows-os-pipes` and `--windows-os-sockets`. Direct also permits local
network access. [Linux private displays](0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux)
support only Offline and Proxy.

## Direct Rust use

Use `cageforge_windows` as the only direct dependency for a Windows backend.
The crate exports the command and policy types, composition, runtime
context and execution traits. Prepare a `BackendRequest` with the
effective sandbox. Pass the prepared request to the same backend instance.
Wait for the child and check the exit code separately from launch errors.
See [the native example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_launch.rs).
Use the [status example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/examples/windows_status.rs)
to inspect setup before any installation. Engine selection and installation
are separate operations. Only the installer may change the installed components.

## First run

Run `cageforge-cli doctor` to see which engine Auto selects. Auto uses
MXC when supported and ACL otherwise. Use `--windows-backend mxc` or
`--windows-backend acl` to require an engine. A policy error stops the launch.

MXC uses your account. Offline and Direct need no MXC setup. For MXC Proxy
or ACL, run `cageforge-cli setup status` first. Both status and doctor check
the installation without elevation or recovery. A successful check can
report missing or stale resources.

ACL creates two local users. Check their names before you approve setup.
ACL can start large projects more slowly because it checks file permissions.
Set `CAGEFORGE_ACL_WARNING=never` to hide the performance warning.
Use `auto` to restore it.

If setup is required, run `cageforge-cli setup install` for the Auto choice.
To choose the components, add `--windows-backend mxc`, `acl` or `both`.
Adding an engine keeps the installed one. Use `check` with your intended
policy to test preparation. ACL verifies setup at launch without elevation.

To test read access, use an empty directory with `CAGEFORGE_CONFIG` unset.
Save `start`, `ready` and `done` on separate lines in `job.log`.
Continue only if you accept Windows access rules for named pipes.
The program can read the whole directory. Run this command in PowerShell.

`cageforge-cli run --read . --windows-os-pipes -- "$env:SystemRoot\System32\findstr.exe" /n ready job.log`

Expect `2:ready` for line 2. The program exits with code 0.

Use ACL for filesystem globs. MXC requires exact paths and Windows control
of Unix sockets for writes, including private temp.
Direct requires Windows control of named pipes and Unix sockets.
Use it only when you need direct IP access. On MXC, Direct also permits
incoming private network traffic.

See [Windows backend compatibility](#windows-backend-compatibility)

After an upgrade or a stale setup report, stop all sandboxes and retry
`setup install`. The same user and state directory reuse one installation.
A repeat can request administrator approval again. You can change the source
pair without uninstalling first. Replacing files in the cache alone leaves the
protected copies unchanged.

To remove all installed backends, stop sandboxes and run
`cageforge-cli setup uninstall`. This removes the protected helpers and
firewall rules. For ACL it also removes the sandbox accounts, their Windows
profiles and settings, the local group and the trace service.

If cleanup records remain, setup was removed. Retry with
`cageforge-cli setup prune --recovery` when the original files are available.
This keeps any new setup. To permanently delete only the saved records,
use `cageforge-cli setup prune --discard-recovery`. Discarding records leaves
permissions unchanged and prevents further retries. Add `--dry-run` to either
command to count records first. On error, keep the CLI and permissions journal.

`setup uninstall` keeps the CLI and the user cache. To clear the cache for
this version, run `cageforge-cli helpers remove --yes`. If you have several
copies of the CLI, run `cageforge-cli doctor` before removing one.

With ACL, Direct and Proxy require a compatible process security environment
(PSEC). If the host reports `windows_psec_unavailable`, choose a compatible
host or an Offline profile if the task needs no network.

## Windows setup selection

Run `setup install` as the user who will run sandboxes. Windows asks for
administrator approval to install, update or remove components unless the
process already has those rights. Checking status and running commands need
no elevation. No TOML file is required. The table describes a new installation.

| `cageforge-cli setup install` option | Components | New local users |
| --- | --- | --- |
| No option | MXC if supported. ACL only if the host lacks MXC support. | 0 or 2 |
| `--windows-backend mxc` | Protected runner for the MXC broker and proxy receiver, plus the receiver's firewall rule | 0 |
| `--windows-backend acl` | ACL accounts, group, protected runner, proxy receiver and network controls | 2 |
| `--windows-backend both` | Both sets of components | 2 |

MXC Offline and Direct need no installation. A failed capability check stops
automatic selection. Explicit `mxc` and `both` require MXC support.
A rejected policy never triggers a second launch with a different backend.

Install the other backend to add it. A repeat keeps installed components and
reuses both ACL users. Each receiver has one owner-specific firewall rule.
Use `setup status` to see the installed set. Use `doctor` to see the selected
execution backend. Only setup accepts `both`. A command uses one backend.

MXC Proxy requires the current verified runner. Updating a CLI, wheel or JAR
does not replace its protected copy. If the installed runner is stale, stop
all sandboxes and rerun `cageforge-cli setup install --windows-backend mxc`
or the equivalent [library setup](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-requirements-and-setup).
Updating or removing the CLI leaves the protected Windows installation
in place. See [removal by installation method](https://github.com/m62624/cageforge/blob/main/INSTALL.md#uninstall).

### Upgrade an older ACL installation

An owner-verified setup marker without `backends` predates backend selection.
Report `Stale(LegacyAcl)` after checking the accounts and protected journal,
before comparing the old helpers with the new build. An invalid marker,
explicit null or unknown target is not a legacy marker. The journal can
already be in SQLite. Its format alone cannot identify the installation.

`doctor` and `status()` only inspect the installation. Stop all sandboxes.
Run `setup install` to keep ACL and migrate the journal. On an MXC host
this also prepares MXC. Keep ACL if a policy requires it, for example for
glob rules. To switch to MXC alone, run `setup uninstall`. Only after it
succeeds, run `setup install --windows-backend mxc`. Use the same Windows
account and the updated tools for both steps. On failure keep the journal.
Use `setup prune --recovery` for [pending cleanup](#setup-removal) after
switching. A later uninstall removes the new setup too.

In Rust use `WindowsSetup::install()` or `install_for(WindowsSetupTarget::Both)`.
In Python use `WindowsSetup.install(backend="both")`. In Java and Kotlin use
`WindowsSetup.install(WindowsSetupTarget.BOTH)`. Omit the argument for Auto.

## Windows ACL warnings

ACL can start large projects more slowly than MXC because it checks file
permissions. Before elevation, the CLI lists the ACL users for this owner.
`CgfOff_` is for Offline and Proxy. `CgfOn_` is for Direct. The suffix comes
from the Windows owner ID. Stop all sandboxes and run
`cageforge-cli setup uninstall` to remove the installation and its users.

Use `--acl-warning never` for one command. Use `CAGEFORGE_ACL_WARNING` for
all CLI commands. The flag overrides the environment variable. `auto` shows
the performance warning once on an interactive terminal or in JSON diagnostics.
`always` also shows it in redirected text. `never` hides the warning. Setup
still lists the accounts and the removal command. Errors remain visible.

| Shell | Current shell | Future shells |
| --- | --- | --- |
| PowerShell | `$env:CAGEFORGE_ACL_WARNING = 'never'` | `[Environment]::SetEnvironmentVariable('CAGEFORGE_ACL_WARNING','never','User')` |
| Windows Command Prompt | `set "CAGEFORGE_ACL_WARNING=never"` | `setx CAGEFORGE_ACL_WARNING never` |
| Bash or Zsh | `export CAGEFORGE_ACL_WARNING=never` | Add the export to `~/.bashrc` or `~/.zshrc`. |

Replace `never` with `auto` to restore the default. Only the Windows CLI emits
this warning. The Rust API reports `windows_legacy_acl` when Auto selects ACL.
The application controls how it presents that warning.

## Requirements

Cageforge ships x86_64 and ARM64 binaries. The [Rust MSVC targets](https://doc.rust-lang.org/rustc/platform-support/windows-msvc.html)
require Windows 10 or Windows Server 2016 or later. Each backend also
checks the features it needs on this computer.

### Windows builds for MXC

Find the OS build in `winver`. Use the row for your Windows 11 release.
The revision after the dot must meet the minimum in that row.

| Windows 11 release | Minimum build for MXC |
| --- | --- |
| 24H2 | 26100.9278 |
| 25H2 | 26200.9278 |
| 26H1 | 28000.2804 |
| 26H2 | 26300.9550 |

Cageforge uses [Microsoft Process Isolation](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md#releases)
for both `Session` and `OneShot`. It checks the ProcessContainer API and
support for path denials. On Windows Server, on other builds or with a
missing feature, [Auto selects ACL](#engine-selection). Use
`cageforge-cli doctor` to check which backend this computer selects.

### Windows features for ACL

The ACL runner uses [job lists](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute),
which require Windows 10 or Windows Server 2016 or later. Offline works
without a process security environment (PSEC). The Windows Server 2025
tests cover this case. For network access, check the features below.

| Network | Account | File authority | Prerequisite |
| --- | --- | --- | --- |
| Offline | Offline | Policy-specific AppContainer SID | Verified offline controls |
| Proxy | Offline | Named file capability | PSEC and an attributed ingress route |
| Direct | Online | Named file capability | PSEC 1.1 or later in family 1 with host loopback ingress support |

Check the system module, exports and required capabilities before applying
command ACLs or allocating routes. Report `windows_psec_unavailable` on failure.
The runner checks the API again. See [Microsoft's network requirements](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/networking.md).

### Setup and policy checks

`bundled-helpers` selects the resource layout.
`WindowsSetup::status` reports `Missing`, `Stale`
or `Ready` without modifying setup state. Validation failures remain errors.
`WindowsSetup::verify` requires a ready installation and can recover an
interrupted capability state update. It returns a typed error for missing
or stale setup. Use `install` to provision or reconcile the installation and
`uninstall` to remove it. Ordinary launches cannot provision the host.

The filesystem must have a readable platform or root scope. A missing base
produces `windows_filesystem_base_unavailable`. Common preflight rejects
`FilesystemUnrestricted`. The default strict pipe policy is unsupported.
Only the owner can select [OS-managed pipe access](0023-local-ipc-capability.md).

## Owner setup

For ACL, scope the group, offline and online accounts to the real user's SID. One
persistent binding selects that owner's state root. A missing root can be
reconciled. A malformed or redirected root cannot. The helper verifies the
default ProgramData path independently. Its default state directory is
`%ProgramData%\Cageforge\windows-sandbox\<owner-key>`, with the key derived
from the owner SID. Stage both verified helpers and the generated runner
manifest under its protected `bin` directory. Create protected directories with
their final descriptors. Reject unexpected owners, hard links, reparse points
and final-path changes. Pin resources without write or delete sharing.

For MXC alone, record the receiver SID in the runner manifest. Do not create an ACL credential record.
For ACL, `runner-manifest.json` records version 1, the owner, account and group
identities and runner SHA-256. Only the separate version 1 credential record
stores [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) ciphertext. Keep plaintext in zeroizing memory.
Replace protected records without following an existing path for writes.
Read back digests, ACLs, rights, accounts and firewall state. An ineffective
rule or an incomplete read-back fails setup.

The `Bundled` setup-resource source means resources supplied by the integrating
application's release layout, not an implicit download or an unverified
pathname. Resolution checks the executable directory for the named helper
first. For an executable under `bin`, it then checks the adjacent package-level
`cageforge-resources/<name>`. Finally it checks `cageforge-resources/<name>`
under the executable directory.
`Sibling` selects only the direct executable-directory entry. A missing
bundled resource is a typed setup error. Whichever layout is selected, the
resolved file is passed through the same handle-pinned reparse, final-path,
digest, and no-write/no-delete-sharing checks before elevation or runner
staging.

The helper records a non-secret native-operation checkpoint beside its
structured response before entering each setup boundary. If Windows terminates
the helper before it can encode a response, the caller reports both the native
exit code and the last checkpoint. Checkpoints contain stage and operation
labels only; account SIDs, credentials, request contents, and policy data are
never written to this diagnostic channel.

The UAC setup exchange uses the protected request and response files created by
the unelevated caller rather than the runtime named-pipe transport. Both files
are bounded by the setup protocol's maximum message size before allocation or
serialization is accepted. An oversized request or response is a typed setup
transport failure; it is never parsed as an unbounded JSON document.

## State and concurrency

Use [LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex) on the pinned, protected lock file. Acquire byte one
before byte zero. Byte one is a shared lifetime lease for each child.
Install and uninstall require exclusive lifecycle access. Refuse teardown
while a child is active. Byte zero serializes mutations across processes.
A timeout conveys no authority to write.

Under the mutation lock, pin the protected capability database and verify
its owner, DACL, single link and final path. Verify the version, SID namespace,
unique identities, canonical keys and recovery evidence before use. Never
replace an unreadable or invalid database with an empty installation.

### Automatic ACL maintenance

ACL and Both share one journal and one settings file per Windows owner and
setup directory. MXC launches never open this journal. A project config
cannot change these settings. CLI, Rust, Python and JVM clients all use
the Windows backend, even on systems without the CLI.

Run `cageforge-cli setup maintenance` to see the file and current values.
Use `cageforge-cli setup maintenance --unused-days 14` to change one value.
The file lives beside `capabilities.db`. The default path is
`%ProgramData%\Cageforge\windows-sandbox\<OWNER>\maintenance.toml`.
For a custom setup, use the path in `doctor` or `setup status`.

| Setting under `[acl.cleanup]` | Default | Meaning |
| --- | --- | --- |
| `enabled` | true | Allow automatic cleanup. Manual prune still works when off. |
| `check_interval_hours` | 24 | Time between checks |
| `unused_days` | 30 | Keep an unused policy this long under normal conditions. |
| `max_database_mib` | 512 | Above this size, try the oldest unused policies first. |
| `target_database_mib` | 384 | Stop size-based cleanup at this size. Set it below the limit. |
| `idle_seconds` | 60 | Prefer a quiet period before cleanup. |

Install adds the template if missing and preserves local edits. Missing
settings use defaults. Invalid settings pause automatic cleanup. Read the
issue and path in diagnostics. A settings update must check the revision,
validate the complete result and replace the protected file atomically.
Reload settings at the next check. Uninstall removes the verified file.

On upgrade, finish any legacy JSON import and recover pending operations
before updating the active SQLite schema in one transaction. Schema 2
records policy use and the next check. Preserve all prior rights, identities
and dependencies. Give migrated policies a full retention period from the
upgrade, even under size pressure. Skip records without a known owner.
Inspection never upgrades a journal. Leave saved recovery databases to
[explicit recovery](#saved-recovery-records).

Track use by filesystem policy. Keep working directory IDs for stats and
manual prune. Multiple directories may share the same policy. Never infer
permission from the directory. Pin the policy before handing off a launch
and keep it for the whole process tree. A session keeps its current policies.
After a policy change, existing processes retain their original pins.
An open session permits cleanup of independent resources.

An ACL session shares a sleeping worker with other sessions in the process.
After a quiet period a OneShot can start a due check during its own lifetime.
When the last client leaves, stop after the current safe step. A later ACL
client can resume the work. Only one worker per installation may restore
permissions across all processes. A launch takes priority over
background work. Yield between safe units and commit verified changes
before handing off the mutation lock. Reading stats or maintenance settings
waits for a consistent checkpoint without restarting a directory scan.
Do not use the uninstall lock to
exclude launches. Manual operations take priority. Background work never
requests elevation, installs a service or schedules a task.

Age and size only select candidates. Prove ownership from the journal,
then recheck the object and live DACL on the pinned handle. Preserve
shared trustees, denials, parent dependencies and user changes. Record
intent before writing and verify each result. On interruption use normal
journal recovery. Defer uncertain work, including an offline volume or a
new child that still inherits a managed grant from its parent. Keep shared
entries when a running policy could depend on them.

The size limit is soft. Keep evidence even above the limit. Reuse freed pages
and retire unused descriptors during checkpoint. Report the last completed
check and deferred records in `setup stats`.

### Setup removal

`WindowsSetup::uninstall()` removes every installed backend for the owner.
It also retries earlier cleanup even when `status()` reports `Missing`.
With no setup or recovery records it succeeds with zero counts. A new
installation gets its own identity namespace. Uninstalling it also retries
older records using their original identities.

Both `uninstall()` and `uninstall_with_progress(callback)` return a
`WindowsUninstallReport` on success. Count records across all journals.
A path can have both a permission record and a directory creation record.

| Field | What it counts |
| --- | --- |
| `restored` | Records resolved by restoring permissions, removing a verified empty directory or proving no further action is needed. |
| `unresolved` | Records retained for a retry, including related directories that cannot yet be restored safely. |

The optional callback receives `WindowsUninstallProgress`. Its `completed`
count includes deferred records. The `total` is zero while opening the
journal. Counts restart for each journal. MXC alone emits no progress.
The callback runs under the cleanup lock. Return promptly and do not call
setup from the callback. Only the final result confirms removal.

The caller restores [managed objects](#filesystem-transaction) under the
exclusive lease. If a file has moved, its permissions have changed or its
drive is unavailable, keep any record that cannot be resolved safely.
Skip ancestors whose restoration could change that file by inheritance.
Continue with independent objects. A changed file may remain unresolved
indefinitely. Project pruning still requires complete recovery of the
selected records.

Stop on an invalid journal, an unresolved ACL write, an unfinished creation
or outstanding named pipe permissions. Never discard a record to finish
removal. If an interrupted directory removal must wait, preserve its exact
phase and marker evidence before attempting any further mutation.

Release the lease for UAC. The elevated helper must reacquire it without
waiting, lock mutations and verify the caller's database digest and cleanup
state. A live child or changed checkpoint blocks removal. The helper never
opens project paths to change permissions.

Before removing profiles, accounts or network rules, reserve deletion of
the installed runner and its manifest. An idle backend can still hold them
open. Return `windows_setup_active_sandboxes` while either file is in use.
Close the runtime and retry. Delete through the reserved handles.

Check both local users against the machine's saved account SIDs before
removing either profile. For early installations without saved SIDs or
a backend record, require the machine's owner binding, the managed group,
the expected local accounts and their logon rights. Check the legacy marker
for conflicts. A user-writable marker alone cannot authorize deletion.
Verify each registered path under the Windows profiles directory. Wait for
the profile to unload and remove it by SID through the Windows profile
service. Recheck identities before deleting the accounts and group.
An identity mismatch or a profile that stays loaded stops removal.

For pending work, rename the pinned [ACL journal](#acl-journal) in the
owner directory to `recovery-*.db` without replacing an existing file.
Bind its name to the original identity namespace and group SID when known.
Keep one protected database per affected installation and retain
`capabilities.lock`. On retry, verify each database before using it.
Remove completed journals by handle. Only an explicit discard can remove
unresolved records.

### Saved recovery records

`WindowsSetup::prune_recovery(discard, dry_run)` operates on the owner's
`recovery-*.db` archives. It requires exclusive access with no active
sandboxes. It works without an installation or an elevated helper. Keep
the current setup and its permissions database intact. The report counts
records across all verified archives.

| Operation | `discard` | `dry_run` | `restored` | `unresolved` |
| --- | --- | --- | --- | --- |
| Preview either action | Either | `true` | 0 | Records selected |
| Retry | `false` | `false` | Records resolved | Records still pending |
| Permanently discard | `true` | `false` | Records discarded | 0 |

A preview changes nothing. Retry uses the same checks as uninstall.
Discard never changes project files, directories or their permissions.
Without the saved records Cageforge cannot retry recovery.

## Launch and process ownership

Create a fresh parent-owned [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) with kill-on-close and no
breakaway. Use a clean bootstrap without inherited handles. It verifies the
pinned credential file and expected digest before decrypting credentials.
Authenticate the report pipe peer against the live parent. Transfer only the
suspended runner process and thread handles to that parent.

Each runner uses private channels with protected DACLs. Verify both endpoint
PIDs, the runner executable, manifest, account, logon SID and handle rights.
Keep the report pipe connected through authentication and frame consumption.
Only the bounded, versioned transport carries machine results. Never parse
stderr. A failure before authentication cannot establish launch success.

Create a [restricted primary token](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken). Disable privileges, apply the LUA
restriction and retain only required traversal privilege. Verify token user,
restricting SIDs, default DACL masks and enabled privileges before creation.

- Offline mode uses `WRITE_RESTRICTED`. With OS-managed IPC the restricting
  set includes the request capabilities, account, logon SID and Everyone.
  The [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) package identity scopes read access.
- Direct and proxy modes omit `WRITE_RESTRICTED` and use an empty base
  restricting set for Schannel. The verified PSEC capability gates file
  access. The private desktop remains mandatory.

During AppContainer profile creation, the ACL runner can retry
`ERROR_BAD_ENVIRONMENT` (`0x8007000A`) up to five times under the same
profile lock and lease. A persistent error stops the launch. Never repeat
a command or skip a profile identity check.

Give each launch a unique private desktop and a distinct desktop capability.
Verify the protected descriptor. Keep the desktop name and handle alive through
process creation. The runner calls `CreateProcessAsUserW` with the explicit
[handle, security capability and Job attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute). It closes its
assign-only Job handle and child stream duplicates immediately after creation.

Keep the command suspended while checking its identity. The parent pins a
query-only process handle, verifies Job membership and confirms the PID over
the authenticated transport. Install the route before resume. Acknowledge
startup only after the initial thread resumes.

Timeout enforcement belongs to the trusted parent and is not delegated to a
runner request field or runner-side timer. The runner closes its assign-only Job
handle immediately after atomic child creation, so parent death also closes the
last Job handle and activates `KILL_ON_JOB_CLOSE`.
Exit status, signal-equivalent termination, timeout, and setup failure remain
distinguishable.

MXC starts each command deadline at launch. Polling does not restart the
deadline. The deadline also applies when the caller holds a pipe without
polling. Preserve an earlier exit status. Confirm process tree cleanup before
reporting a timeout. A cleanup failure remains an error. Drain discarded output
while the command runs.

Both ACL and MXC report [`ChildCompletion::Terminated`](0011-backend-api-contract.md#process-ownership)
after a confirmed stop without a command status. On ACL, `WindowsChild::kill`
cancels the parent watchdog before terminating the Job Object and runner.
The job termination code belongs to cleanup. Only a command result from the
runner supplies a workload exit code.

The frozen `windows-sandbox-rs/src/bin/command_runner/win.rs` encodes a
timeout as a numeric result. Cageforge keeps a typed timeout for both
engines, following the separate MXC outcome in `mxc-sandbox/src/native.rs`.
Both engines preserve an earlier exit, confirmed stop or timeout across
idle checks, waits and repeated cleanup. A command timeout remains an error
even if the session has already released the process tree.

Every successful terminal `wait` or `try_wait` result, including timeout and
explicit termination, releases the route, pinned filesystem objects, and
active-child lease only after the Job is empty and the runner has exited or returned to its
session. Only a successful command lifecycle permits reuse. A runner, wait, or network-runtime error is not proof of
termination: that error path must retain the active-child lease and pinned
enforcement resources, keep uninstall blocked, and let the caller retry or
drop the child. Releasing those resources after an unconfirmed error could
allow setup cleanup to race a still-live process. `WindowsChild::Drop` first
attempts bounded termination itself; if confirmation fails, it transfers the
runner session and every enforcement owner to a detached per-instance recovery
owner. That owner retries termination and performs the ordered release only
after the Job Object is empty and the runner has exited. If the recovery owner
cannot be created or is interrupted, it deliberately retains those owners
rather than dropping enforcement while the boundary may still be live. Once
termination is confirmed, the same ordered release is used for both success
and failure completion. Keep the same recovery owner if launch fails after
the runner starts but before the caller receives a child handle.

## Filesystem transaction

Derive the stable policy tag from the installation and the complete
normalized filesystem policy. Two policies that share a writable root can
still require different identities. Resolve both layers against verified
handles. Check final spelling, volume and file ID. Accept a native 8.3 alias
only after validating identity. Reject reparse traversal and ambiguous
aliases. Preserve every denial when aliases name the same object.

Use the existing system DACL for the verified default `System32` read root.
If a ceiling names the same root, merge both declarations without requesting
DACL write access. An explicit directory or volume root alone remains an
ordinary target. A file grant covers only that file. Keep exact file ACEs
separate from inheritable directory ACEs. A file has no protected child
directories to create.

As in the frozen `deny_read_resolver.rs`, distinguish explicit denies from
the absence of a grant. A directory allowed by only one layer requires
no inheritable deny when no grant covers it. Validate it and merge native
aliases before omitting it. Retain explicit denies, glob matches, protected
paths and restrictions inside granted trees. A narrower approved file must
remain usable without granting its siblings or modifying the parent DACL.
Keep read-only exceptions from either layer inside each effective writable
directory, even when the layer declaring them names a broader root.

Neither a file grant nor the `USERPROFILE` environment variable authorizes
listing the parent directory. An explicit directory read permits
enumeration. A later file-only launch must not inherit this permission, even
while the directory ACE remains journaled for another policy.

Open verified ACL targets with `READ_CONTROL | WRITE_DAC` and without data
write or delete access. A directory reader sharing only reads must be able
to remain open during this update. Preserve inheritance on directory grants.
Expand globs from their deepest literal roots within the scan limit.
Fail closed on an unreadable or unrepresentable boundary.

Protect a narrower writable root against inherited denies from its ancestors.
Preserve unrelated ACEs and required descendant denies. Verify the protected
DACL before reusing a subtree. A profile guard must still enforce read-only
and denied descendants, including paths created after launch.

Before `SetSecurityInfo`, journal the canonical path, pinned identity, prior
descriptor and intended mutation. Verify the resulting DACL by handle.
Reconcile interrupted writes and restore inherited boundaries in dependency
order. A changed identity or unrelated descriptor blocks restoration.
Never remove another policy's permissions as a side effect.

As in the reference provisioning launcher in `setup_launch.rs`, the direct
uninstall helper can start without inheriting an interactive console.
Cageforge retains the pinned helper pair and request through the typed
response and checks the resulting installation state. An absent response
or failed helper still fails removal. Only a closed reader of the CLI's
final success message may be ignored after this verification.

During uninstall, a protected regular file returning to an unprotected
DACL may wait for its managed immediate parent. Check the live identity and
descriptor before deferring the file. Keep the original record intact and
repeat both checks after restoring the parent. Replaced files must still
follow the separate revocation rules while their parent remains managed.

During cleanup, a missing path can retire a settled ACL record when
the original file identity is proven absent. On local NTFS 3.1, require
a read-only query on the recorded volume and check the original file
reference against the [in-use NTFS records](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_ntfs_file_record).
A lower occupied slot or a different live sequence at the same slot
establishes absence. No file is modified in this case. An unavailable
volume, insufficient rights, ambiguous metadata, a renamed file or
another live link leaves the record [pending](#setup-removal). A retry repeats
the proof. This rule does not resolve pending mutations. A volume query
may require an elevated shell under the same owner.

A replacement never receives the deleted object's descriptor. Under the
uninstall lease, allow revocation of copied read grants only after the same
NTFS deletion proof. Require an unmanaged, single-link regular file at the
exact path. Pin the file and its immediate parent on the same volume.
Both must belong to the setup user. Verify the exact additional read grants
for the setup group, installation read SID and one file policy. Offline
adds a package SID. Direct and Proxy add a named capability SID. A file
can have both.

If a managed ancestor exists, require the immediate parent's recorded
identity, unchanged descriptor and matching grants. Never use policy
matching to override a conflicting record. Without a managed ancestor,
require an independent policy match even for Offline. Match the exact
project root and directory identity, or the imported profile digest for
the read-only project and System32 policy. Derive each named capability
and its paired package SID from the recorded policy. Recheck the parent's
identity, owner and descriptor before writing.

Require the exact protected file DACL and preserve protection, ordering and every other
ACE. Journal both identities and the expected change before writing by
handle. Retire the old record only after verified readback. An interrupted
revocation can also finish on the exact protected result after repeating
the checks.

If a cache replaces a file or directory without copying the read grants,
retire only the old record. Require proof of deletion on the same NTFS
volume and a settled read-only change. Pin the unmanaged replacement at
the exact path. Check the setup owner and require a single link for a file.
Accept an unprotected DACL only if it matches the original or contains only
explicit grants to the owner, Local System or Administrators. Check it again
before retirement. Do not write to the replacement. Retain unverified
replacements for [later recovery](#setup-removal).

Restore each managed ancestor of an unprotected replacement by handle
without [propagating its ACL](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo)
to the replacement. Use the same rule for rollback. Before and after the
write, check that no unprotected child still needs propagation to remove
a Cageforge grant. If the check fails, keep the journal for a retry.

For missing paths, persist the creation intent and exact protected descriptor
before creating each component. Verify marker contents and pin marker and
directory identities through the child lifetime. Record removal separately.
On uninstall, work deepest first. Recheck identity, marker and directory
emptiness before deleting by handle. Check the owner, saved descriptor and
marker nonce on the pinned handles. Before removing the marker, verify
that it is the only entry and that both objects have released their ACLs.
Check emptiness again before deleting the directory. Preserve changed or
nonempty objects.
If a directory is missing, require NTFS proof that both the original
directory and its marker are gone. Retire only the settled record at
checkpoint. Do not delete anything at the path. A missing marker in a
live directory leaves that directory pending unless the journal records
the interrupted marker removal.

## Network lowering

[Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) and Windows Firewall both apply.
Verify the effective profile after Group Policy.

Offline setup must prove all of the following:

- Windows Firewall is enabled for every current domain, private, or public
  profile, and an empty or unknown current-profile mask fails closed;
- non-loopback outbound traffic is blocked for every active firewall profile;
- UDP loopback is blocked;
- TCP loopback is blocked except for the configured Cageforge ingress port;
- the Cageforge WFP provider adds a user-scoped default-deny filter at each
  IPv4 and IPv6 `ALE_AUTH_CONNECT` layer. A higher-weight soft permit exists
  only for TCP connections to `127.0.0.1` on the single verified
  Cageforge ingress port. Setup replaces the retired SOCKS permit at its
  original owner-scoped key with a persistent block for that exact IPv4
  loopback endpoint. Verification requires the block, including its action,
  account and endpoint. Uninstall removes both keys. IPv6 has no permit
  because ingress attribution is IPv4-only. Thus an offline process cannot
  use another loopback service or an external service that happens to use an
  ingress port;
- ICMP resource assignment, DNS ports 53 and 853, and SMB ports 139 and 445
  remain independently blocked by the Cageforge WFP provider for IPv4 and
  IPv6; and
- local policy is effective rather than overridden or partially applied by
  Group Policy.

Each engine shares one process-wide HTTP and SOCKS5 listener on `127.0.0.1`.
MXC sets `HTTP_PROXY` and `HTTPS_PROXY` and removes `ALL_PROXY`. To use
SOCKS5 explicitly, connect to the host and port in `HTTP_PROXY` and send
the SOCKS5 handshake.
An IPv4 ingress can carry requests for IPv4 and IPv6 destinations.
[CIDR restrictions](0006-policy-model.md#cidr-network-rules) in the
request or a ceiling require Proxy for enabled IP access. Keep attribution
at ingress and apply the [destination checks](0013-network-proxy.md#exact-address-invariant)
at the gateway. On both engines, verified descendants use the same route
and destination limits as the original command. A later `apply()` cannot
change that route, even for descendants created after the update.

ACL uses the offline account and MXC uses the setup owner.
Each inbound rule requires the matching package SID, account, port,
installed runner executable and exact IPv4 loopback address
at both ends. The executable filter uses the verified long path, including
when Windows supplies a short temporary-directory alias. Setup verifies each installed receiver. Uninstall removes all copies of the owner’s receiver rules.
The offline-account runner launches the receiver suspended in a dedicated
owner-controlled Job. The owner checks Job membership and the runner checks
the receiver's package SID before it resumes. The receiver binds the setup
port exclusively and holds each accepted socket while the owner attributes it.
For an admitted socket, two private pipes carry bytes between that receiver
and the owner-side gateway. A denied socket gets no gateway stream.
Both ACL and MXC pass the [session meter](0013-network-proxy.md#session-limits)
to the gateway. Native connection checks run before the gateway reserves
a session slot. Each command retains its own independent route identity. The frozen implementation's
owner-PID attribution is IPv4-only, so Cageforge does not expose an IPv6
listener whose clients it cannot attribute; the offline boundary continues to
block direct IPv6 loopback. Register the verified AppContainer package SID
and Job with one immutable `NetworkGateway` route. ACL registers the
suspended command before resume. On MXC the broker's Job covers the tree
from launch. An early connection may wait for registration only after
verifying membership in that pending Job. Bound the wait by the handshake
deadline. Admit no traffic until package and Job both match the live route.
Commands with the same file policy may share a file capability. Each
proxied command still needs its own package and Job for routing.
For every accepted connection, ingress:

1. reads the accepted local and peer addresses;
2. queries the exact reversed TCP four-tuple, PID, and TCP context-bind
   timestamp in the Windows owner-module table;
3. opens that PID, requires the process creation time not to be newer than the
   connection timestamp, rechecks the same tuple/PID/timestamp identity, and
   reads the pinned process token’s `TokenAppContainerSid`;
4. requires exactly one live route for that package and verifies the same process
   handle belongs to its Job using `IsProcessInJob`;
5. prepends the private `GatewayIngressKey` proof; and
6. hands the stream to the route's Cageforge gateway.

Missing, duplicate, stale, or unattributable routes fail closed. This prevents
two concurrent sandboxes using different policies from selecting one another's
gateway route. PID lookup, token lookup, and route registration are bounded and
never fall back to an unauthenticated listener. The process-wide admission
limit remains held through PID and route attribution and through the first
protocol byte under the route's handshake deadline. A client therefore cannot
escape the pre-gateway connection bound by obtaining a route and then stalling
before the portable gateway acquires its own per-route connection permit.

Concurrent launches for one setup share a single ingress startup. A waiting
caller has one deadline for the full lookup, covering runner bootstrap,
authenticated pipes, receiver startup and runtime readiness. Registry
notifications do not renew that deadline. The receiver handshake and runtime
readiness each retain their own shorter deadline. A waiting caller that times
out cannot publish a replacement or launch its command through another route.

The process-wide ingress is shared only while at least one routed child retains
its route. When the last route is released, the owning ingress sends an explicit
shutdown signal and performs a bounded join. Transfer the join handle
under the ownership lock. Release the lock before waiting or doing I/O. It aborts any unfinished admission
tasks and releases the fixed listener before another setup may reuse
its port. If the join deadline expires, a recovery owner retains the ingress
thread, Winsock session, and retiring port until the thread exits. A replacement
setup cannot reuse that port while the old ingress may still accept traffic.
The registry retains only a weak reference, so a dropped backend cannot keep a
confirmed-stopped ingress runtime alive across uninstall or reinstall.

Setup derives a port pair from the state root. It stores the even ACL port.
MXC uses the next port. The offline account remains blocked on that port.
Both ports are in the registered user-port range below
Windows' default dynamic client-port range (`49152..=65535`). This avoids
collisions with OS-reserved ephemeral ports. If an exact selected port is
already unavailable, ingress startup returns a typed bind error; it does not
silently switch to an ephemeral port that would no longer match the verified
firewall/WFP allowlist.

A destination rule such as `localhost:8080` is enforced by the gateway at the
requested destination port for both HTTP and SOCKS5. This destination port is
independent of the shared proxy listener port. See the
[domain rule semantics](0006-policy-model.md) for lists and inclusive ranges.

The gateway still performs one DNS snapshot and exact `SocketAddr`
authorization immediately before connect. Firewall and route attribution are
native ingress boundaries, not replacements for portable policy checks.

Windows native commands follow [the Windows command policy](0023-local-ipc-capability.md#windows-command-policy).
The backend rejects strict pipe isolation before spawn with
`UnsupportedCapability(NetworkWindowsNamedPipeRules)`. An owner may select
`os_policy` to use the sandbox token and each pipe's existing permissions.
Launching a command in this mode leaves pipe ACLs intact. Private authenticated
runner channels and standard streams retain their transport-specific controls.

## Environment and standard streams

Use the [standard stream compatibility table](0008-command-model.md#standard-stream-compatibility)
for every command. ACL supports all 27 combinations. MXC uses the SDK's
inherited mode for three inherited streams and pipe mode for the eight
combinations of null and piped streams. Check the same rule before
approval in the CLI and again when preparing the SDK request. The native
policy error remains `windows_mxc_policy`. The CLI reports
`windows_mxc_streams_unsupported` for this specific conflict.

Windows can set `TEMP` and `TMP` to the AppContainer directory on entry.
For [private Temp](0018-cageforge-facade.md#session-lifetime), the facade
pins the embedded `cageforge-temp.exe` in the private directory until cleanup.
This adapter runs inside the same sandbox. It sets `TEMP` and `TMP` from
`TMPDIR` and starts the command without an implicit shell. Keep the original
command for approval. The location of the adapter must not affect quoting
in the program's command line.

The prepared MXC launch tells the adapter when all three streams are
inherited. For an absolute path to an `.exe`, the adapter preserves the
original handles when stdin is a character device without a console mode
(such as `NUL`) and both outputs are pipes. Pass only those handles in an
explicit list, counting a shared output once. Leave executable search and
other stream combinations to the usual launcher. ACL keeps its own stream
handling and private desktop.

The adapter forwards the command's exit code. It returns 126 if it cannot
start the command or if the caller passes a [batch file](#cmd-and-batch-files)
without an explicit interpreter. In the latter case it prints a hint to stderr.

With Proxy, the adapter, command and verified descendants share one
restricted route. Both engines require OS sockets for Proxy. MXC also
requires them for offline private Temp. If this setting is missing on MXC,
report the affected `filesystem.temp` field. The CLI and bindings keep
the same diagnostic code and supply guidance for their own interface.

The backend selects a conservative Windows core environment containing only
the platform variables required for executable lookup, user profile, locale,
system directories, and temporary paths. The complete host environment is
never relabelled as `CoreEnvironment`. For `inherit = "all"`, both engines omit
Windows metadata with a leading `=`, such as the current directory for each
drive (`=C:`). Explicit variable names still reject `=`.

The final environment comes only from
`PreparedBackendRequest::apply_environment`. Environment blocks are sorted by
case-insensitive Windows identity, contain no NUL values, and end with the
required double NUL. Proxy variables are backend-owned overrides applied after
portable transformation and cannot be removed by the user command request.

No unrelated inheritable handle may cross the boundary. The ACL runner uses
an explicit handle list for inherited, null and piped streams.
`WindowsChild` owns the pipe readers and writers and closes them on timeout
and drop. The authenticated runner protocol reports only spawn, typed
failure and exit state. Stream data travels separately.

For piped stdin, the parent retains the write endpoint and duplicates only the
read endpoint into the authenticated runner; for piped stdout and stderr, the
parent retains the read endpoints and duplicates only the write endpoints into
that runner. The runner owns its remote duplicates only for the narrow
`CreateProcessAsUserW` call. Its explicit inherited-handle list transfers the
three stream handles to the sandboxed process, after which the runner closes
its copies before it waits for the child. This prevents a runner-held writer
from delaying EOF without closing a child handle before process creation has
consumed the explicit list. The parent also owns the real kill-on-close Job
Object and duplicates only assign authority to the runner; that duplicate is
closed immediately after atomic child assignment. Neither stream endpoint nor
Job authority is inherited outside the explicit child handle and Job-list
attributes.

## CMD and batch files

Run an executable directly when you can. For a `.cmd` or `.bat` file, start
`cmd.exe /d /c` and pass the script path as a separate argument. This works
on ACL and MXC with or without private Temp.

For example, save the following line as `version.cmd` in an empty directory.
Quote the executable path **inside the script**, even if it has no spaces.

```bat
@"%SystemRoot%\System32\curl.exe" --version
```

From PowerShell in that directory, run the script with Windows named pipe
permissions. It prints the installed curl version and needs no network access.

```powershell
cageforge-cli run --windows-os-pipes --read . -- cmd.exe /d /c "$PWD\version.cmd"
```

Cageforge formats the arguments it receives. It cannot change a line inside
a script or a command string that a child builds for another `cmd.exe`.
On MXC, an unquoted absolute path in either place can produce
`Access is denied` even when the same executable runs directly. This also
applies to programs that pass such a string to `system()`.

| Launch tested in Windows Sandbox | ACL | MXC |
| --- | --- | --- |
| Cageforge starts an allowed EXE directly | Runs | Runs |
| Cageforge starts `cmd.exe /d /c` with an absolute EXE or batch path as a separate argument | Runs | Runs |
| A script or child calls an EXE through CMD with a quoted absolute path | Runs | Runs |
| The same nested call uses an unquoted absolute path without spaces | Runs | Access denied |
| Cageforge starts a `.cmd` file directly with private Temp | Exit 126 | Exit 126 |
| Cageforge starts a `.cmd` file directly without private Temp | Runs | Access denied |

Quoting does not grant file or network access. The child keeps the sandbox
policy. If the quoted command still fails, check that the policy permits
the program and the files it needs.

### How Cageforge passes arguments

For `cmd.exe [/d] [/s] /c`, pass a drive-qualified absolute path to an
`.exe`, `.cmd` or `.bat` file as one argument and each additional argument
separately. In a library argument list, supply the path itself without
embedded quotes. Cageforge preserves `/d` when supplied and uses `/s` once.
The [outer quotes](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)
enclose the command. The inner quotes protect the program path, including
spaces and parentheses in `C:\Program Files (x86)\Example\tool.exe`.
The private Temp adapter forwards the formatted command line once, including
when the child inherits all three standard streams.

This formatting applies to literal arguments. Relative and UNC paths,
shell operators, variable expansion, unquoted command groups and strings
with embedded quotes retain their usual handling. Cageforge does not try
to split a shell expression back into arguments.

For a direct ACL launch, `CreateProcessAsUserW` receives the application
name separately and [does not search `PATH`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw).
The runner resolves the bare name `cmd.exe` case-insensitively in the Windows
system directory. Explicit paths such as `.\cmd.exe` stay unchanged.
Approval still covers the original arguments.

## Diagnostics and native verification

The frozen `windows-sandbox-rs/src/identity.rs` separates readiness checks
from setup refresh. Cageforge's `WindowsSetup::status` checks the installed
pair and validates the protected database or legacy primary under lock.
Inspection leaves both formats and any recovery files untouched.
Only a mutating open can migrate a legacy primary or recover its protected
backup if the primary is absent. It rejects invalid backups.
The optional proxy check probes the system PSEC module and exports without
constructing a launch-capable backend.

ACL setup installs an on-demand Kernel-File service for the owner. Ordinary
launches leave it idle. Uninstall removes the service and executable. Traced
runs can record verified file opens and completion NTSTATUS. Short-lived
descendants can exit before attribution. Keep native paths when there is no
drive mapping.

An optional lookup uses the pinned process ID, token authentication ID and
creation and exit times. Count Security [4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) file handle denials and
[4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) uses of ReadData/ListDirectory within one shared time and event
budget. Never change the workload result, audit configuration or token rights.
Before a traced ACL launch, bookmark the last record in the Security log.
Each stream reads from this position until it has a match of its own.
If a subscription becomes stale, retry the same filter once from its last
confirmed position. Report a gap if Windows cannot confirm the bookmark.
Keep the other streams active and preserve the process exit status.
The frozen Windows runner passes process handles to its caller.
Cageforge uses these handles for read-only diagnostics.
See [Windows diagnostic auditing](0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing) for the file and connection settings.

The Windows Server job exercises setup, offline behavior and refusal without
PSEC. Windows 11 ARM64 exercises Direct and proxy access. Require a working
Direct localhost HTTP control before the PSEC suite. On MXC, run concurrent
Session and OneShot commands with different destination rules. Check that
children reach only their own allowed destinations through Proxy. Include
private Temp, cleanup, a denied port and a blocked direct connection.
Test all three helper feature modes. Keep the native test inventory
and exact filters in
[the Windows runner](https://github.com/m62624/cageforge/blob/main/ci/native/test-windows-backend.ps1).

Check a real window, a paint event and a message round trip on both engines.
With Proxy, check that the same process can reach an allowed HTTP server
after painting and receives 403 without connecting to a second server.
The hosted checks do not establish visibility or keyboard input. Run the
[interactive checks](https://github.com/m62624/cageforge/blob/main/ci/windows/gui.py)
in a disposable Windows Sandbox with clipboard redirection and networking off.
Confirm the ACL window stays on its own desktop and the MXC window accepts
input. Check exit and cancellation separately. An empty window with exit code
zero fails the Edge check.

## Frozen Codex correspondence

The behavioral baseline is the commit recorded in `UPSTREAM.md`. The required
review includes:

| Frozen Codex area | Retained behavior | Cageforge difference |
| --- | --- | --- |
| `windows-sandbox-rs/src/resolved_permissions.rs` | Resolve native roots and choose read-only/write capability families | Consume Cageforge lowering views and reject unsupported shapes explicitly |
| `windows-sandbox-rs/src/token.rs` | Dedicated-user restricted token | Offline uses restricting SIDs. Networked launches use the verified PSEC file capability and an empty restricting-SID set for Schannel |
| `windows-sandbox-rs/src/process.rs` and `proc_thread_attr.rs` | `CreateProcessAsUserW`, explicit handles, atomic job assignment | Backend-owned child API and typed errors |
| `windows-sandbox-rs/src/desktop.rs` | Private desktop for each launch | Private desktop is mandatory |
| `windows-sandbox-rs/src/identity.rs`, `setup.rs`, and setup helper | Versioned users, protected credentials, ACL/firewall reconciliation | Upstream fixed account names become user-SID-scoped Cageforge identities; library does not silently launch weaker fallback |
| `windows-sandbox-rs/src/acl.rs`, `acl_tests.rs`, `deny_read_*`, `allow.rs`, and `setup_provisioning.rs` | Capability ACEs, deny-read/write and persistent reconciliation | Handle-based reparse/TOCTOU validation; profile-scoped identities; protected-DACL writable boundaries preserve inheritable denies without deny/allow ordering or finite branch snapshots; no time-bounded best-effort security scan |
| `windows-sandbox-rs/src/uninstall_windows.rs`, `deny_read_state.rs` and `acl.rs::revoke_ace` | Coordinate teardown and skip writes when there is no grant to revoke | Prove deletion first. Leave verified private replacements unchanged. Revoke only verified copied read grants on a pinned file. Never restore a deleted object's descriptor by name. |
| `windows-sandbox-rs/src/uninstall_windows/principals.rs` and `elevated/runner_client.rs` | Remove the registered profile by SID before deleting the local user | ACL launches load a profile. Use the owner grant and the exclusive setup lease to identify and remove it. |
| `windows-sandbox-rs/src/wfp.rs`, `wfp/loopback.rs` and setup firewall module | Offline-account firewall and WFP filters | WFP failure is fatal, all configured policy is read back, and every active firewall profile must itself be enabled. Cageforge permits only the verified IPv4 ingress and requires a block at the retired owner-scoped key. |
| `mxc-sandbox/src/native.rs` | The frozen implementation calls the MXC SDK directly. | For Proxy, a verified broker invokes the same SDK inside a dedicated Job so Cageforge can attribute descendants. Offline and Direct keep the in-process SDK call. |
| `mxc-sandbox/src/native.rs` and `policy.rs` | Inherit standard streams through the SDK and use the filtered environment for temporary paths. | Cageforge also supports null and piped streams. Its [private Temp adapter](#environment-and-standard-streams) restores the private paths inside the sandbox and preserves the selected streams. |
| `network-proxy/src/windows_tcp_attribution.rs` and `windows_proxy_ingress.rs` | IPv4 four-tuple PID attribution | Cageforge verifies the AppContainer package and command Job before admitting each connection, including those from descendants. |
| `windows-sandbox-rs/src/elevated/*` and command runner | Dedicated-user helper transport and lifecycle | Versioned minimal protocol with no Codex command/profile types |

The Windows security design was initially informed by OpenAI's engineering
article [Building a safe, effective sandbox to enable Codex on
Windows](https://openai.com/index/building-codex-windows-sandbox/), together
with the corresponding frozen Codex source review. The article is a behavioral
design reference for the native Windows route—dedicated process identities,
restricted tokens, filesystem permissions, and OS-enforced network controls—
not a source-code dependency or a license for copying implementation text.

## Native helper distribution

The Windows crate declares the [ordered helper pair](0027-native-helper-distribution.md#host-contract).
Both files are required for release and independently built sets.

Keep the Codex-style separate setup and command runner processes and explicit
`runas` elevation. Sibling and packaged paths locate candidates. Before install
or removal, pin both source handles and compare both hashes with release pins,
a verified set or independent host digests. A mismatch stops before UAC.
The elevated process rechecks both files. Verify protected installed digests
against the expected pair before accepting a ready installation. A different
pair requires an explicit `setup install` after stopping active sandboxes.
Use the same verified pair for setup and launches in every consumer.
Rust accepts `WindowsSetupConfig::with_helpers`. Python accepts
`WindowsSetup.install(backend="acl", helpers=pair)`. Java and Kotlin accept
`WindowsSetup.install(WindowsSetupTarget.ACL, pair)`. In the CLI, repeat
`--helpers-dir PATH --trusted-manifest FILE` for a custom build.
Keep both files and the independent manifest for verification and removal.
Cache removal and MSI uninstall do not remove protected setup state.
See the [resource lifecycle](0027-native-helper-distribution.md).

## Launch and recovery costs

The comparison with OpenAI Codex at
`8aedba0c4f5e0f52abb8e49388d9cc8b1f84ec1e` covers
`windows-sandbox-rs/src/{acl,setup,setup_provisioning,deny_read_resolver}.rs`.
Cageforge groups scans by static root and checks for unchanged descriptors
before writing. It retains the complete requested home tree and checks each
object through a validated handle. A matching parent, an enumeration result
or a concurrent launch cannot vouch for a child's current descriptor. The
installation lock serializes mutations while each launch retains its own
policy, pinned roots and rollback evidence. No directory name implies a skip.

Between writes, bounded readers may verify a contiguous prefix of
regular files under the same pinned, managed parent with the same ACL
template. Each reader opens each file, checks its identity, kind and live
DACL, and revalidates the parent for inherited access. Each reader opens
its own directory handle and verifies its identity and exact path against
the pinned parent. A normalized NT name may confirm a direct child on the
same fixed volume only when the parent's normalized DOS and NT names agree
on the exact volume-relative path and the complete child name matches.
Recheck both parent names before accepting even a partial prefix. Discard
that reader's results if either name changes. Ambiguous spellings,
short-name candidates and streams retain the usual DOS and long-name checks.

Within each nested directory, check siblings in sequence.
They may share name verification buffers. The exact parent spelling and
ACL template must agree throughout the group. Pin the immediate directory
independently and apply all direct-child name checks against that directory.
For inherited access resolve the current managed ancestor, reopen it and
verify its identity and live DACL for each file. An intermediate directory
used for path validation never supplies the managed ACL for that group.

Unlike the frozen workspace rules in `windows-sandbox-rs/src/workspace_acl.rs`,
a watched read session can find a protected journal entry on a subdirectory.
If that entry is the immediate parent, bind its exact path, identity, live
DACL and policy for this group only. Keep the directory in the plan.
Reopen and check it for each inherited file as for other nested groups.
If the binding is unavailable, verify the files individually.

The frozen `setup_provisioning.rs` can run independent write roots in
parallel. Cageforge can instead dispatch read checks for distinct managed
directories in a bounded window of a watched tree. Pin and verify each
directory independently. Use one reader per directory. Never reorder
mutations. Join all workers before accepting results in plan order.
Stop at the first unverified file. Reopen all paths after a repair.

Measure serial cost first. Admit one helper for distinct directories only
when idle capacity permits. Require at least as many files checked serially
as in completed parallel windows. Charge more serial work if elapsed time
or CPU per file rises. Discard credit after an interrupted parallel window.
Missing measurements select serial directory checks. Keep measurements
local to the plan. They never establish access.

The frozen Windows ACL implementation queries the final name by handle.
For a nested group Cageforge may bind the pinned managed ancestor's exact
DOS and NT names independently of the immediate directory. Limit this
binding to a fixed volume and one verification group. For each new open
of that exact ancestor, require a directory with the pinned volume and
file ID and compare the entire normalized NT name, including the device.
If the binding is unavailable, ambiguous or does not match, use the full
DOS and long-name validation. Check the live descriptor through the new
handle in either case. Recheck both directory bindings before accepting
even a partial prefix. Discard the prefix if a binding changed.

Cageforge compares the entire normalized NT name for a batch child.
It may compare the fresh UTF-16 result directly with the
verified parent prefix, one separator and the exact child name. An
ambiguous component or a different spelling takes the full validation
path. Reused input storage must reject embedded NULs before CreateFileW.
Neither the previous output length nor data beyond the current result
can contribute to the comparison.

When ordered discovery runs overlap, preserve the first spelling of
each native path key and merge every applicable trustee in discovery
order. A stable sort can coalesce runs incrementally. The resulting
operations still follow descending depth and native key order, with
pinned roots before their continuations on equal keys.

Cageforge schedules contiguous groups of direct children independently
in plan order. A short group or a pinned operation receives serial
verification without disabling later groups.
The plan may index the positions of pinned parents. An index entry
cannot establish identity, grant access or replace live verification.
Bound speculative work after a partial group and resume verification
with fresh handles at the next eligible group.

The frozen setup code distributes work across write roots. Cageforge
parallelizes only verification inside the locked plan. Reader counts
may respond to the current sibling group, available processors, sampled
idle time and repeated timings of fully verified equal-sized windows.
Timing data is local to one plan. Missing or inconsistent load samples
use the bounded processor and work limits. Reader counts never authorize
reuse or affect the order of accepted files. A partial window supplies
no throughput sample. All readers finish before the next mutation and
before the child can start.

Stop at the first unverified operation in plan order. Discard all later
speculative results before processing that operation serially. A bounded
retry on the remaining operations must use fresh handles and the current
locked state. Rollback records from every accepted prefix and serial change
stay in plan order. Each file retains its own path and identity. Adjacent
rollback records may share immutable DACL storage only after independent
verification and exact equality of the snapshot bytes and protection flag.
All mutations stay serial and obey the same durable journal protocol.

Backend construction may reuse the setup check for an empty named-pipe
journal only while holding the local IPC lease acquired before reading the
locked snapshot. A busy lease or a nonempty journal takes the regular
verification and recovery path. The mutation lock is released before other
setup checks. Each spawn reads current state again under that lock. The
verified runner and manifest handles stay pinned and their security is
checked again before use.

Managed paths and volume/file identities are unique within the locked state.
Both indexes must change together on mutation, rollback, recovery and release.
An indexed ancestor selects a candidate for identity, descriptor and ACE
verification. The legacy version 1 array must be strictly ordered by native path key.

### Session ownership and cleanup

The reference keeps capability identities per directory and tracks denial
state per principal. Its local process registry coordinates shutdown.
Cageforge holds a shared activity lease for the session, including idle time.
Hold the mutation lock only during a state transaction. Take the exclusive
activity lock before pruning. Reject contention without waiting for a child.

Associate the working directory's volume and file ID with each policy
and its file capability mode. Use the installation header for these associations.
The trustees in shared descriptors record object membership. Never infer
ownership from a path prefix. Restore exclusive objects in dependency order.
For a shared object remove only retired trustees. Reduce the group mask to
the remaining grants. Check the pinned identity and descriptor before and
after each change. Commit ownership changes only with the final checkpoint.
Keep the journal on failure. To prune unassigned legacy ACLs, select
all projects. Manual pruning stops on a conflict. [Automatic cleanup](#automatic-acl-maintenance)
can defer work in the active database. [Setup removal](#setup-removal) can
save unresolved records for later recovery.

For new databases and JSON imports, use SQLite FULL auto-vacuum to return
free pages at commit. This does not select a project or change its permissions.

A session can retain verified metadata in a process-wide LRU. On insertion
use the smallest of 192 MiB, 1/16 of physical RAM and 1/8 of available RAM.
If the memory query fails, retain no index. Expire idle entries on use after
60 seconds. Release the entry at
the last close. Recheck database identity, contents, pending intents and
current filesystem permissions. Never cache file contents. Eviction only
releases memory.

Standard runtime paths use existing Windows permissions on System32, SysWOW64,
Fonts, WinSxS, Microsoft.NET and both Program Files directories when present.
Do not grant recursive access to Windows, ProgramData or temporary directories.

### Repeated commands on Windows

The frozen `elevated/runner_client.rs` and `bin/command_runner/win.rs`
authenticate one transport per spawn. Keep their process pinning, account
check and request-specific restriction. An offline session without tracing
can keep one authenticated runner for the same directory and package.
Recheck the pinned helper and credentials. Verify the suspended child
before each resume. Use a new Job, token, desktop and stream set each time.
Join the watchdog and dispatcher. Confirm an empty Job before reuse.
Discard the runner on interruption. Release its profile at shutdown.
OneShot, traced commands and network routes use separate runners.

The frozen `workspace_acl.rs` protects selected subdirectories. Rebuild the
full Cageforge policy and check root handles and ACLs on every command.
The frozen common read capability in `cap.rs` cannot distinguish two
versions of a live policy. For independent read directories, derive one
capability per validated root from the installation, volume, file ID and
canonical path. Only a new token receives the added capability. A service
and the children it starts later retain their original capabilities. Verify
the exact capability set before resume. Keep both existing ACL accounts.

For fixed NTFS read trees, start recursive change notification and record
the USN journal position before scanning each tree. Keep at most 32 roots
and 4 MiB of directory indexes in session memory. Do not cache file contents.
An Offline session can reuse a read directory beside a separate denied
directory. Keep the full package SID and verify the entire denied tree on
each launch. The frozen deny rules still apply. Direct and Proxy use the
composite file capability for such plans. Use full verification for writes,
overlaps, globs, exceptions within a read tree, unresolved paths or too
many roots. Eviction releases only cached
evidence. A fresh token still requires current root and database checks. Require one link per file.
Track the verified directory IDs on that volume. Check both the object and
parent IDs in each event. Skip reuse for an incomplete scan, a reparse point,
an ambiguous path, additional restrictions or a full directory index.
After setup writes, a large tree can need a second pass to start observation.
Start the idle timer after that pass.

Recheck the policy, root identity and database under the mutation lock.
Read the journal through a metadata handle on the directory. Require an
unbroken interval and a quiet notification. A name, attribute or security
change invalidates observation. Repeat the full scan on missing evidence,
journal gaps, unknown formats or expiry. A content edit requires no cache
of the old data. The new child opens the file with current Windows permissions.

On MXC, prepare a new native policy for the new command. Never change the
policy of a running container. Keep the selected backend when validation
fails. See [session lifetime](0018-cageforge-facade.md#session-lifetime).

### ACL journal

The frozen reference stores persistent identities in `cap.rs` and tracks
deny-read paths per principal in `deny_read_state.rs`. Cageforge also
retains exact descriptors, file identities and restoration dependencies.
Never regenerate an installation namespace from corrupt bookkeeping.

Use one embedded SQLite database, `capabilities.db`, per installation.
A new setup with no previous state creates it directly. If the database
is absent, migrate the protected `capabilities.json` snapshot including its chained,
NUL-separated journal. Use the protected backup only when the primary is missing. An
existing installation marker without recovery evidence blocks new setup.
Stage and flush the database, reopen it and compare the complete decoded
state before publishing. Verify the published database before retiring
the source. Resume interrupted retirement without importing it again.
Keep inspection read-only. Migration requires no new public command or API.
After migration use a database-aware CLI and matching setup helper for
repair or uninstall. Older versions cannot read the database.

Pin the directory, database and rollback journal before giving paths to
SQLite. Require the expected protected descriptor, final path and a single
link for each file. Never follow an unexpected WAL or shared-memory file.
Live updates use full synchronization and a rollback journal truncated at
commit. Only a private, unpublished staging database can use an in-memory
rollback journal. Inspect without initiating recovery. Only a mutating
open can roll back an interrupted database transaction.

Index managed objects by volume and file ID. Share identical original and
current descriptor pairs including their protection bits and parent
dependencies. Each object row references a positive, database-local descriptor
ID. Require the full SHA-256 digest of the descriptor bytes and bind each
path to its volume and file identity, descriptor ID and complete digest.
An ID alone cannot establish a match. Keep only live references at checkpoint.
Keep command history and file contents out of the database. Coalesce
activity updates across repeated commands. An activity refresh can change
the SQLite file without changing the installation, ACL or descriptor rows.
When neither the managed state nor the maintenance record changes, a repeat
launch leaves the database file untouched.
Keep identity and descriptor evidence until the corresponding rights have been
restored or their removal has been proven. Time and cache pressure cannot
retire recovery records. The owner can explicitly [discard saved records](#saved-recovery-records)
after removal.
Track changed identities in memory under the mutation lock. Checkpoint
their final states, collect unreferenced descriptors in that transaction
and reuse freed pages. Keep authority assignments stable across policy
switches. New managed objects and distinct profiles can require more space.

Only the final database writes may be reordered by encoded object identity.
Preserve the order of native ACL changes, their durable intents and recovery.
During loading, validate each object before accepting it and reject duplicate
file identities and native path keys. Immutable ACL bytes may be shared across
objects without sharing the authority to modify them.

As in the reference backend's `cap.rs` and `deny_read_state.rs`, retain
authority assignments and ACL obligations across launches. Cageforge keeps
the complete restoration evidence in its protected database. A backend may
retain a compact, validated index for one launch. Reopen and pin the store
under the mutation lock and recheck the entire snapshot before reuse.
Require the same database identity, header, object count and ordered
contents of both tables. A dirty journal, pending operation, migration or
changed snapshot takes the normal load and recovery path.

Bind the verified rows to the complete database in a read transaction.
Compare the image before and after validation. On reuse, check the header,
pins and recovery state. Compare every byte with the saved metadata or
recompute SHA-256 over the full database. If the image differs or the read
fails, verify the rows. Count the saved image against the same RAM limit.
Drop decoded rows before discarding an otherwise usable compact index.

The reference uses canonical path keys for workspace authorities. For
a managed object, compare the file ID, exact path and entire current DACL
directly in the unique index. Use the full native lookup on any difference.
Use path hashes only to select candidate paths. Resolve matches with native
component equality and verify live file identity and permissions. Ambiguous
keys require full duplicate detection.

Keep the complete identity and path indexes during writes.
Move each touched row into the mutable set by both keys. Consult both
sets for ancestors, aliases and prior state. Match untouched rows against
the validated compact index during read-back. Fall back to a full load
when either index cannot be proved. No database lock may span backend
construction and a later launch.

A checkpoint read-back may compare rows directly with the validated state.
Read the entire committed snapshot in one transaction. Check its header,
migration and log markers, every descriptor digest and every row binding.
Match each identity exactly once, including its stored path spelling, original
and current descriptors, protection bits and parent dependencies. Require all
expected rows and reject unreferenced templates. Apply these checks to both
the staged and published images before retiring the legacy source.

Before a native change, durably arm the write-ahead log in the database
and flush and read back the exact intent in protected `capabilities.intent`.
Bind the first frame to the random seed in the database. Chain subsequent
frames with SHA-256 over the previous digest and binary payload. Digests
detect corruption. Trust comes from the protected installation and pins.
A verified success may share the next intent's flush while the previous
handle remains pinned. Flush the last confirmation before completing the transaction.
Reconciliation and rollback confirm synchronously. Validate the log binding,
frame chain and transitions on recovery. Missing required evidence, torn
frames and unexpected transitions block use. A failed write invalidates
the session. Commit changed records and disarm the log in one durable
transaction. Compare the reopened checkpoint with the complete in-memory
state before removing the temporary log. An unresolved intent requires
the same identity and live descriptor verification after recovery.

A first grant can share one durable intent across at most 128 new sibling
files. Each file must have one link, a distinct identity, the same initial
DACL and the same protected target DACL. Exclude managed ancestors, existing
records and directories. Pin the parent and each file against rename with
read access and no delete sharing. Do not read file contents. If a pin
fails, use individual intents for those files. Flush and verify the
intent before the first change. Recheck each file and its DACL before the
write. Verify each result on the same handle. Append its sequence number
to the chained log before the next change. Flush and read back all confirmations
and the group commit together before releasing the handles.

After interruption, the original user must check every identity and DACL.
Only confirmed files can have the target DACL. All later files must still
have their original DACL. A matching DACL alone does not prove who set it.
If a confirmation is missing or a file differs, stop and keep the log.
Elevated setup must not open the recorded user files.

Directory enumeration supplies candidate names and attributes only. The
planner combines overlapping ACE declarations by trustee and mode, shares
the resulting file and directory templates, and selects one using the live
object kind. It merges roots and discovered objects in component order,
then applies deeper levels first. A protected, unchanged descriptor needs
no rollback record. Unprotected descendants retain rollback evidence because
a parent change can propagate. Verification must detect duplicate ACEs,
unexpected opposing modes, changed masks and changed inheritance flags even
when it checks several trustees in one pass. At an existing read-only
boundary inside a writable root, the protected DACL must retain read access.
Only the exact disjoint pair of policy read and execute allowance and write
denial can share a trustee. Verify both before writing and on readback.
An outer read grant stops at each nested restriction.

Journal records cover new authorities, named-pipe recovery, creation,
marker deletion and directory deletion. Each durable phase remains distinct.
An unchanged transaction leaves the checkpoint untouched. Exact matches of
both descriptors, protection flags and restore dependency can refer to the
last explicit descriptor pair in the same verified chain. A restore can
reference the original and current descriptors of the exact indexed object.
Every intent still identifies its path and volume/file identity. A missing
reference, stale identity or phase mismatch fails closed. The references
never substitute for checking the live object.
