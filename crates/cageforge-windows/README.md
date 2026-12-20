> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-windows

`cageforge-windows` runs commands on Windows with dedicated accounts, restricted tokens, ACLs and a Job Object.
Use the [Rust facade](https://crates.io/crates/cageforge) for automatic backend
selection. Use this crate directly for platform-specific preparation and errors.

## Basic use

Add this dependency to `Cargo.toml` to ship a single application EXE.
The native crate's default `bundled-helpers` feature looks for files on
disk. Enable `embedded-helpers` to include the two executables from the
published crate in your application.

```toml
[dependencies]
cageforge-windows = { version = "0.15", features = ["embedded-helpers"] }
```

Run this example once with `cargo run -- --setup` as the user who will
run the sandbox. Approve the UAC prompt if requested. Setup creates
persistent local accounts, installs protected executables and configures
network isolation. Then run `cargo run` to verify the installation and
print the path of the protected runner.

```rust,no_run
use cageforge_windows::{WindowsBackend, WindowsBackendConfig, WindowsSetup, WindowsSetupConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "--setup") {
        WindowsSetup::new(WindowsSetupConfig::new()).install()?;
        return Ok(());
    }
    let backend = WindowsBackend::new(WindowsBackendConfig::new())?;
    println!("Runner: {}", backend.command_runner_path().display());
    Ok(())
}
```

The example's `--setup` branch writes `cageforge-windows-setup.exe` and
`cageforge-windows-command-runner.exe` to
`%LOCALAPPDATA%\Cageforge\helpers\VERSION\TARGET` and verifies both hashes
before elevation. Setup places protected copies in
`%ProgramData%\Cageforge\windows-sandbox\<owner-key>\bin` by default.
Ordinary commands use that installation without requesting UAC.
Calling `cageforge_windows::helpers().embedded()?` alone only prepares
the user cache.

Pass a validated command, an effective policy and its runtime context to
`prepare`. Use the same backend for `spawn`. Each child owns its process
tree and cleanup. See [Prepare and launch a command](#prepare-and-launch-a-command).
The [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
explains `minimal` and additional runtime paths.

## Windows builds for network access

Microsoft lists the following first Windows 11 builds with native process isolation (PSEC). Run `winver` to see your release and full build number.

| Windows 11 release | First build with process isolation |
| --- | --- |
| 24H2 | 26100.9278 |
| 25H2 | 26200.9278 |
| 26H1 | 28000.2804 |
| 26H2 | 26300.9550 |

Cageforge checks the capabilities required by the selected route before starting the command. Proxy needs the PSEC create and close functions. Direct also requires PSEC 1.1 in the version 1 family and host-loopback ingress support. The table gives Microsoft's baseline for process isolation. The capability check determines whether Direct can run on a particular host. [Microsoft's Windows build table](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md) · [Microsoft's loopback support by build](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/networking.md)

If the required capability is missing, preparation returns `windows_psec_unavailable`. For an offline command, explicitly select `network.mode = "disabled"`. This mode works without PSEC and keeps IP networking blocked. Named-pipe policy applies independently of these build numbers.

Browse the [Windows TOML examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md#windows) for runnable commands, filesystem rules, networking and approval.

## Windows requirements and setup

The strong Windows backend has one administrator-approved provisioning step.
An explicit `WindowsSetup::install` can request UAC again even when
the same setup is already present. Ordinary `WindowsBackend::new`, `prepare`, and `spawn` calls use
the verified installed state and do not request UAC for every command.

`WindowsSetup` represents this persistent owner-scoped provisioning, not a
single command sandbox. For one signed-in Windows user, the setup has one
state root: repeated installation with that same root is serialized and
idempotent, while a different root is rejected with the typed
`WindowsSetupError::OwnerSetupConflict` before global account, firewall, or
WFP state is reconciled. To run several isolated workloads, reuse the verified
setup and create one or more `WindowsBackend` instances; each `spawn` then
creates its own launch boundary.

If an interrupted setup left a binding to a root that has since disappeared,
the next owner setup can reclaim that stale binding under the setup lifecycle
lock. A root that still exists is never silently replaced.

Setup creates two persistent ordinary local accounts scoped to the signed-in
owner:

- an offline account for disabled and proxy-routed networking;
- an online account for unrestricted direct networking.

It also creates a managed local group, DPAPI-protected credentials, protected
state and lock files, owner-scoped ACLs, offline firewall rules, and mandatory
WFP filters. The setup marker is written only after all required components have
been configured and read back. If WFP or another mandatory component cannot be
verified, setup fails closed and the backend will not launch a command.

The accounts remain installed between launches. This avoids requiring UAC and
firewall/WFP reconfiguration for every process. `WindowsSetup::uninstall` is an
explicit owner-scoped operation; it refuses to remove state while a backend or
child still holds the lifecycle boundary and never recursively deletes unknown
files.

For explicit downloads, enable `download-helpers`. Pass the result of
`cageforge_windows::helpers().download()?` to `WindowsSetupConfig::with_helpers`.
Both hashes must match trusted pins before elevation. For a custom toolchain
use independent digests with `with_helper_digests`. Changing the source does
not update installed components. Stop active sandboxes and explicitly run
setup to install a different pair. The two locally built EXEs can differ
from the official release. Save their hashes at build time. Keep the same
pins available for later verification and removal.

| Operation | Consequence for an existing installation |
| --- | --- |
| `status()` | Reads the state for this user. Missing and stale are valid results. Use `verify()` when either must fail. |
| `install()` | Creates or reconciles the same protected installation. Stop live sandboxes before changing the pair. No prior uninstall is needed. |
| `with_helpers(&set)` | Selects verified sources for this configuration. It neither copies files into protected storage nor changes other configurations. |
| `uninstall()` | Removes owner-scoped resources and protected copies. An absent state directory succeeds. Stop children and drop backends first. |
| `helpers().remove()` | Clears a verified managed cache independently of setup. A build without an embedded recovery pair can refuse removal. |

For the CLI, `setup install --helpers-dir PATH` selects a verified source
pair for that call. The protected destination is independent of PATH.
For complete removal, run `setup uninstall`, then `helpers remove --yes`,
then uninstall the MSI or remove the three portable program files. The MSI
owns only its installed files. Keep the CLI available through the first two
steps so it can verify and remove the resources.

The Windows CLI ships both helpers beside `cageforge-cli.exe`. Applications
can also use a separate resource directory.

```text
application/
├── bin/application.exe
└── cageforge-resources/
    ├── cageforge-windows-setup.exe
    └── cageforge-windows-command-runner.exe
```

`WindowsSetupConfig` can instead select the sibling executables or explicit
absolute paths. Resource selection uses pinned handles. Every helper and runner
is checked for reparse and final-path changes, hashed, and retained through the
operation that uses it. Without a managed set, when the
`bundled-helpers` feature is enabled, the default configuration checks for siblings
first, then packaged resources; without default features, it selects the
sibling executable layout. The feature does not embed helper binaries or turn
an unverified pathname into a trusted executable. An application can always
select `Bundled`, `Sibling`, or an explicit absolute path through
`WindowsSetupConfig`.

The crate exposes documentation targets for the supported Windows library
architectures:

```toml
[package.metadata.docs.rs]
targets = ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"]
```

Native enforcement is performed by Windows APIs. Cross-compiling the library
checks its target surface; native enforcement requires Windows.

## Command configuration

### TOML profile rule for the Windows runtime

For a restricted Windows launch, include `minimal` read access (or the broader
`root` read access) before preparation. The ACL planner requires one of those
readable platform bases so a system executable and its dependencies can be
opened. The CLI resolves `minimal` from the absolute `SystemRoot` environment
value to `SystemRoot\\System32`; it does not assume that the workspace and
Windows installation use the same drive. The backend validates this protected
platform directory for read/execute access without attempting to rewrite its
DACL. ACL mutation is reserved for application-owned workspace and other
policy roots. Windows has a `tmpdir` scope; it does not have the POSIX
`slash-tmp` scope.

For an application installed outside System32, grant read access to its installation directory in the Windows overlay.

```toml
[profiles.tool.platforms.windows.filesystem]
rules = [
  { target = "absolute", path = 'C:\Apps\ExampleTool', access = "read" },
]
```

Replace the example path and profile name with the ones used by your command. See the [platform configuration example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#windows-application-directory).

The runnable example is
[`runnable/windows/smoke.toml`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/smoke.toml).

### Prepare and launch a command

For the full policy example, add the matching versions of the shared crates.

```sh
cargo add cageforge-backend-api@0.15 cageforge-command@0.15 cageforge-policy@0.15 cageforge-policy-compose@0.15
```

Run the [one-time setup](#basic-use) first. The backend verifies the
installation when you construct it. This example delegates named-pipe
access to the sandbox token and Windows pipe permissions.

```rust,no_run
use std::path::PathBuf;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
use cageforge_policy::{
    AccessMode, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathResolutionContext,
    PathSelector, SandboxPolicy, WindowsNamedPipeMode,
};
use cageforge_policy_compose::{compose, CompositionRequest, PolicyCeiling};
use cageforge_windows::{WindowsBackend, WindowsBackendConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = std::env::current_dir()?;
    let environment = EnvironmentSpec::inherit_core();
    let requested = SandboxPolicy::new(
        FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::minimal(), AccessMode::Read),
            FilesystemRule::new(PathSelector::workspace_root(), AccessMode::Write),
        ]),
        NetworkPolicy::disabled(),
    )
    .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)?;
    let ceiling = PolicyCeiling::new(requested.clone(), environment.clone())
        .with_workspace_roots([workspace.clone()])?;
    let effective = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([workspace.clone()])?,
    )?;

    let system32 = PathBuf::from(std::env::var("SystemRoot")?).join("System32");
    let command = CommandRequest::new(
        CommandSpec::new(system32.join("cmd.exe"))?.with_args(["/d", "/c", "echo", "hello"])?,
    )
    .with_working_directory(workspace.clone())?
    .with_environment(environment);
    let context = PathResolutionContext::new()
        .with_workspace_root(workspace.clone())?
        .with_minimal_path(system32)?
        .with_current_directory(workspace)?;

    let backend = WindowsBackend::new(WindowsBackendConfig::new())?;
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &context)?;
    let status = backend.spawn(prepared)?.wait()?;
    assert!(status.success());
    Ok(())
}
```

`WindowsBackend::prepare` binds the request to the exact backend identity and
validates the complete effective filesystem, network, environment, stdio, cwd,
and timeout contract. `spawn` accepts only that prepared value; it does not
reconstruct policy from the original request.

One `spawn` protects the command and all of its descendants as one process
tree. Separate `spawn` calls are separate sandbox instances and may run at the
same time with different policies. They share host data only where their
effective filesystem scopes deliberately name the same path.

## One policy, several commands

`SandboxPolicy` contains the rules. `WindowsBackend` is the reusable native
execution engine. `CommandRequest` describes one command, and `spawn` creates
one Windows sandbox boundary for that command and every descendant it starts:

```text
SandboxPolicy + WindowsBackend + CommandRequest
                                │
                                ▼
                             spawn()
                                │
                                ▼
                    one token and Job boundary
```

`WindowsSetup::install` is performed once when the owner-scoped setup is not
yet installed or needs reconciliation. It is provisioning for the backend,
not a separate sandbox around one command. After setup, compose the policy and
create the backend once, then prepare and spawn each command separately. The
following uses the `effective`, `context`, `workspace`, and `environment`
values prepared in the example above:

```rust,no_run
use std::error::Error;
use std::path::Path;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
use cageforge_policy::PathResolutionContext;
use cageforge_policy_compose::EffectiveSandbox;
use cageforge_windows::WindowsBackend;

fn run_three(
    backend: &WindowsBackend,
    effective: &EffectiveSandbox,
    context: &PathResolutionContext,
    workspace: &Path,
    environment: &EnvironmentSpec,
) -> Result<(), Box<dyn Error>> {
    let commands: &[(&str, &[&str])] = &[
        ("cargo.exe", &["check"]),
        ("cargo.exe", &["test"]),
        ("git.exe", &["diff", "--check"]),
    ];

    for (program, arguments) in commands {
        let command_spec = CommandSpec::new(*program)?.with_args(arguments.iter().copied())?;
        let command = CommandRequest::new(command_spec)
            .with_working_directory(workspace.to_path_buf())?
            .with_environment(environment.clone());
        let prepared = backend.prepare(
            BackendRequest::new(&command, effective),
            context,
        )?;
        let status = backend.spawn(prepared)?.wait()?;
        if !status.success() {
            break;
        }
    }
    Ok(())
}

let _ = run_three;
```

This creates three independent Windows sandbox instances. They use the same
effective policy, but have separate restricted tokens, Job Objects, process
trees, route state, timeout state, and cleanup lifecycle. If `cargo` starts
`rustc` and `build.rs`, those descendants remain inside the boundary of that
particular `spawn`:

```text
one sandbox boundary
└── cargo
    └── rustc
        └── build.rs
```

For one shared boundary around several steps, an application may explicitly
launch a shell command, but then the shell and all steps form one process tree.
Cageforge itself is a library and does not provide a `cageforge run` command;
an application can expose its own CLI around this API.

## Filesystem behavior

The effective filesystem policy is lowered into a Windows ACL plan before any
launch. Absolute, workspace, root, minimal-runtime, temporary, read-only,
protected, missing-path, and bounded glob forms are validated against native
path identity. Existing objects are inspected through handles that do not
follow reparse points. A path replacement, junction, symlink, alternate data
stream, device path, drive alias, or changed final identity fails closed.

Writable workspace scopes protect `.git` by default. Applications may
explicitly opt out through `FilesystemPolicy::dangerously_allow_git_write()` or
the matching `cageforge-config` setting; additional protected paths remain
protected and an outer `PolicyCeiling` can retain the protection.

Missing protected and read-only paths are materialized only after the existing
ancestor chain has been pinned. The journal and marker make recovery
resumable, while cleanup removes only the exact object that Cageforge created.
An active child, non-empty directory, reparse substitution, descriptor drift,
or unexpected descendant returns a typed cleanup failure rather than deleting
an unrelated host object.

## Protection matrix

The backend combines the following protections according to the effective
policy. A capability is advertised only when its native setup and runtime path
are available; unsupported ownership combinations return a typed error before
launch.

| Protection | When it is active | What it enforces |
|---|---|---|
| Owner-scoped setup identity | Every installed setup | Binds accounts, state, credentials, firewall, WFP, and helper resources to the real user's SID. |
| Persistent low-privilege accounts | Every restricted launch | Runs the command as a verified ordinary offline or online local account, never as the current user or an administrator. |
| DPAPI credentials and protected state | Setup and every launch | Keeps account passwords and capability state out of argv, environment, logs, and public status; protects their files with owner/DACL verification. |
| Pinned helper and runner resources | Setup, verification, and launch | Checks digest, owner, DACL, reparse state, and final path through retained handles so a pathname replacement cannot redirect elevation or execution. |
| Versioned setup lifecycle and lock | Install, launch, cleanup, and uninstall | Serializes mutations, excludes uninstall while children are active, and recovers only exact durable state. |
| Write-ahead ACL journal | Every persistent ACL mutation | Records complete before/after descriptors and file identity before mutation; a replacement or third descriptor state fails closed. |
| Handle-pinned filesystem paths | Restricted filesystem | Checks volume, file identity, final path, and reparse state before applying or restoring ACLs. |
| Capability and profile SIDs | Restricted filesystem | Gives each complete effective filesystem profile its own deny authority and gives each writable root a separate allow authority. |
| Native ACL enforcement | Restricted filesystem | Applies read, write, deny, read-only, protected-path, missing-path, and inherited-DACL rules without widening on a path race. |
| Transactional missing-path materialization | Missing protected or read-only paths | Creates only Cageforge-owned components with their final descriptor, records a random marker, and removes them only after exact identity and descriptor checks. |
| Restricted primary token | Every restricted launch | Drops maximum privileges and verifies the sandbox identity and capability SIDs. Disabled mode applies write-restricted token checks. Direct and Proxy use the verified PSEC file capability. |
| Private desktop | Every restricted launch | Creates a launch-unique desktop in the sandbox logon session with a verified DACL; the child receives no host desktop or window-station handle. |
| Job Object boundary | Every restricted launch | Assigns the child atomically at creation, enables kill-on-close and all configured UI restrictions, and disallows breakaway. |
| Explicit HANDLE list | Every restricted launch | Passes only the three validated standard-stream endpoints to the child; unrelated inheritable handles cannot cross the boundary. |
| Linear HANDLE ownership | Every launch | Closes runner duplicates after process creation and Job assignment while `WindowsChild` retains its parent pipe endpoints until their documented lifecycle boundary. |
| Authenticated runner transport | Every launch | Uses bounded, versioned typed frames for readiness, spawn, failure, and exit; expected failures become typed library errors. |
| Private named-pipe authentication | Runner bootstrap and lifecycle | Uses launch-unique protected pipes, verifies server PID and owner identity, and rejects forged or direct helper protocols. |
| Local named-pipe policy | Native Windows commands | Strict mode refuses launch. An explicit `os_policy` choice uses the sandbox token and the permissions on each pipe. |
| Offline firewall and WFP deny boundary | Disabled and proxy-routed networking | Blocks direct outbound and loopback access for the offline account; failure to verify WFP is fatal. |
| Direct networking account separation | Unrestricted direct networking | Uses the separately verified online account for direct sockets without weakening restricted filesystem enforcement. |
| Four-tuple PID attribution | Proxy-routed networking | Maps an accepted IPv4 connection to its owning PID, pins process identity against PID reuse, and reads its AppContainer package SID. |
| Exact per-process route selection | Proxy-routed networking | Requires one live route for the client package and verifies that the connection owner belongs to its Job. |
| Exact gateway target verification | HTTP and SOCKS5 routing | Resolves once, checks the effective policy, and verifies the exact `SocketAddr` immediately before connecting. |
| Environment isolation | Every launch | Selects `all`, `core`, or `none` through typed transformations, canonicalizes Windows variable identity, terminates the environment block correctly, and owns proxy overrides. |
| Timeout and complete-tree termination | Backend-default or explicit timeout, kill, drop, and parent loss | Terminates the runner-owned Job boundary and descendants, closes pipes, stops watchdogs, and releases routes and ACL leases in a deterministic order. |
| Concurrent-instance isolation | Multiple backend instances or children | Keeps account state, profile authorities, lifecycle leases, routes, gateway policies, and process trees separate. |
| Typed fail-closed errors | Setup, prepare, spawn, wait, and cleanup | Identifies the failing native stage and code. |

`External` filesystem or network ownership and pathname Unix-socket policy are
not advertised as Windows-native capabilities. Unrestricted filesystem
execution and the platform-specific conventional Unix temporary scope are also
rejected before lowering because this backend has no verified native boundary
for them.

## Windows named pipes

The default `strict` mode requests isolation for the program and its descendants.
The Windows backend returns
`windows_unsupported_capability` before launch when strict isolation is
required. TOML profiles for Windows reject the `named_pipes` field earlier,
during profile resolution, including an empty list.

If the owner accepts access to any local pipe permitted by Windows, use:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Windows checks the sandbox token, the pipe's security descriptor and the
access requested. A child may open any pipe allowed by those checks.
A mandatory strict ceiling prevents delegation. Disabling TCP leaves local pipe permissions
in effect. Standard streams and Cageforge's authenticated runner pipes have
separate contracts. See the [Windows command policy](../../specs/0023-local-ipc-capability.md#windows-command-policy).

## Network behavior

Disabled and proxy-routed modes use the verified offline account and its
firewall/WFP deny boundary. Direct mode uses the separately verified online
account. Restricted filesystem plus unrestricted direct networking remains a
native restricted launch. An unrestricted filesystem request is rejected by
common capability preflight; Windows never widens ownership by launching it as
the caller's current identity.

For domain, local-address, or resolved-target restrictions, the backend registers
one gateway policy for the verified AppContainer package and Job before the
command starts. HTTP and SOCKS5 share a fixed IPv4 loopback port. For each
connection, Cageforge identifies the process from the TCP four-tuple, verifies
its creation time, and checks its package and Job membership. The selected
gateway rechecks the exact resolved destination at connect time.

Ingress shutdown has a bounded cleanup wait. If the shared ingress thread does
not confirm exit within that interval, a recovery owner retains the thread,
Winsock session, and exclusive port reservation until the thread exits. A new
setup can then reuse the port.

## Process lifecycle and errors

`WindowsChild` exposes the child identifier, configured standard-stream pipes,
`try_wait`, `wait`, `kill`, and `close_stdin`. Its lifetime retains the runner
boundary, private desktop, Job Object relationship, filesystem enforcement,
network route, and active-child lease. Completion releases the route and ACL
resources only after the process boundary and runner lifecycle have finished.
`kill` reports success only after the complete Job boundary is confirmed empty;
an unconfirmed termination retains the resources for the per-instance recovery
owner instead of releasing enforcement early.

The parent receives `Ready`, `Spawned`, `Exited`, and typed `Failed` frames from
the authenticated runner through the bounded transport. `stderr` is a
non-authoritative diagnostic for direct invocation or for a failure that occurs
before the authenticated failure report can be established.

`WindowsSetup::uninstall` is intentionally separate from child cleanup. Drop or
wait for every `WindowsChild` and backend before uninstalling so that the
protected setup resources can be reconciled in their dependency order.

### Structured reports

Import `cageforge_backend_api::BackendDiagnostic` to produce a shared
`DiagnosticReport` from the typed `WindowsBackendError`. Use `render_human()` or
`to_json()` without parsing or replacing the original error. Windows setup, elevation, account, backend-configuration and standard-stream
errors also implement the report interface, as do unsupported filesystem
shapes and network combinations. Known standard-stream names and
reported Win32 codes are retained, without exposing arbitrary stream labels
or inferring a policy denial. Win32, HRESULT, NetAPI, unsigned process exit
codes and statuses with an unknown namespace remain distinct.

```rust
use cageforge_backend_api::BackendDiagnostic;
use cageforge_windows::WindowsBackendError;

fn describe(error: &WindowsBackendError) -> String {
    error.diagnostic_report().render_human()
}
```

The report is also available through the `cageforge` facade and CLI.

## Windows diagnostic auditing

Full traces can show Kernel-File open paths and completion results. Security audit records separately summarize audited reads, denied file opens and blocked outbound connections without disclosing their object names. An empty event list can mean Windows delivered no matching audit records.

Use `cageforge-cli --diagnostic-trace run` with your usual profile and command.
Add `--diagnostic-format json` before `run` to read the same observations as JSON.
To keep these observations separate from the program's output, select a new
diagnostic file:

```powershell
cageforge-cli --diagnostic-trace --diagnostic-format json --diagnostic-file trace.json run --config sandbox.toml -- tool > output.txt 2> errors.txt
```

The host needs read access to the Windows Security log. Cageforge checks the
audit settings and leaves them unchanged.

### Windows file access auditing

Windows setup installs an on-demand Kernel-File service for the installation owner. A traced run can stream file opens from the command and verified descendants to JSONL, including the path and completion NTSTATUS. Paths on mapped local volumes use drive letters. Other paths retain their native spelling. Short-lived descendants can exit before attribution. Ordinary runs leave the service idle. Setup uninstall removes the service and its executable.

Ordinary sandbox runs and lifecycle traces work with the existing Windows audit
policy. For additional evidence about a service opening a configuration file,
Windows can record a denied handle request (Security event 4656) or use of the
file-read or directory-list right (4663). Cageforge reads matching records for
the traced process. Sandbox setup and UAC approval leave audit settings unchanged.

1. **Configure the Windows audit policy.** As an administrator, open
   `secpol.msc` and navigate to **Advanced Audit Policy Configuration → System
   Audit Policies → Object Access**. In **Audit File System** and **Audit
   Handle Manipulation**, record the current settings, select **Configure the
   following audit events**, then select **Success** and **Failure**. These are
   system policies. On managed machines, the administrator can configure the
   corresponding Group Policy. This combination covers both successful reads
   and denied handle requests.
2. **Select the file and the sandbox identity.** In File Explorer, open the
   configuration file's **Properties → Security → Advanced → Auditing → Add →
   Select a principal**. Select the owner's offline sandbox account for disabled
   or proxy-routed networking, or the online account for direct networking.
   The Rust setup result exposes the names through `details.accounts().offline_name()`
   and `details.accounts().online_name()`. For a CLI profile that permits
   `whoami.exe`, running it with `/user` under that profile also prints the
   workload account and SID.
3. **Choose what to record.** In the auditing entry select **Type → Fail**
   and **Show advanced permissions → List folder / read data**. Apply the entry
   to this file. Choose **All** instead of **Fail** to record successful reads
   as well. Entries on the **Auditing** tab control logging; the file's access
   permissions still govern whether the service can open it.
4. **Repeat the workload with tracing.** Add `--diagnostic-trace=full` before the
   CLI's `run` command. Add `--diagnostic-format json` for machine-readable
   output. The host collecting the trace needs access to the Security log.
   The trace reports system policy under `windows_file_audit_policy` and
   `windows_handle_manipulation_audit_policy`. Each has independent success
   and failure flags, or a Win32 error if the policy query failed.

In a human trace, `Windows system Audit Handle Manipulation: success disabled,
failure disabled` means Windows may omit a 4656 denial even when the service
receives access denied. If both policies are enabled and the trace is empty,
check the audit entry for the workload account, any per-user policy, and the
host's access to the Security log. A trace with `delivery_timed_out` may have
finished before Windows delivered the record. The trace omits file names. A
recorded denial alone does not establish why a service exited. To undo temporary auditing, remove
the file auditing entry you added and restore the previous policy settings.

See Microsoft's [advanced audit policy settings](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
and [file and folder auditing instructions](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/apply-a-basic-audit-policy-on-a-file-or-folder).

### Outbound connection denials

To see where a service tried to connect, open `secpol.msc` as an administrator.
Under **Advanced Audit Policy Configuration → System Audit Policies → Object
Access**, open **Audit Filtering Platform Connection**. Record the original
settings, select **Configure the following audit events**, and enable
**Failure**. On a managed machine, the administrator can set the same subcategory
through Group Policy. Failure auditing is sufficient for Security event 5157.
The file and folder auditing entries above apply only to file access.

Run the service with tracing. For example, a human trace can contain this line:

```text
5. outbound connection (Windows Security 5157): failed (observation), TCP to 127.0.0.1:443, blocked by WFP filter 67434
```

In JSON the event has `operation: "windows_outbound_connection"` and a
`windows_security_5157` object with `destination_address`, `destination_port`,
`protocol` (6 for TCP, 17 for UDP), and `filter_id`. The run-time filter ID
identifies the filter Windows reported. It does not by itself identify a
Cageforge profile rule. The address is the peer the process tried to reach.
For a connection to a proxy, that can be the proxy address. DNS names, URLs
and traffic contents are outside this event.

Each delivered denial for the traced process has its own entry, including
repeated destinations. Cageforge reads the existing records for the process
lifetime and subscribes to later deliveries within a two-second window.
`windows_network_audit.additional_records` identifies overflow past the
32-record scan limit. The trace's event and byte budgets can also omit entries.
If no record arrived, inspect `windows_filtering_platform_connection_audit_policy`
for the system failure-audit setting and `windows_network_audit` for a timeout
or Win32 query error. A service can also fail to connect because the network
is unreachable or the peer refused the connection. Neither requires a WFP
block. Restore the previous audit setting after temporary troubleshooting.

See Microsoft's [Security 5157 field reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157)
and [Filtering Platform Connection audit policy](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection).
