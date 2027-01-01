# Specification 0018: Cageforge Facade Crate

Use `cageforge` to embed the native sandbox in Rust. Build a policy with
`Sandbox::builder()`. Call `start()` for a session or `one_shot()` for one command.
Enable `config` and use [profile resolution](#resolve-a-profile) to load TOML.
The [profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs)
builds a request without starting a child. See the [example guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/README.md)
for programs you can run.

- Cargo selects the platform at compile time. Windows selects MXC or ACL before launch.
- `native_sandbox` uses host defaults. `native_sandbox_with` takes the native configuration.
- `packaged_sandbox` accepts an absolute resource directory and gateway configuration.
- Each launch creates a separate boundary. Sharing a backend shares no grants.

| File or module | Responsibility |
| --- | --- |
| [`cageforge/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/lib.rs) | Public exports |
| [`cageforge/launch.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/launch.rs) | Commands, plans and synchronous launches |
| [`cageforge/session.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/session.rs) | Session lifecycle and one-shot commands |
| [`cageforge/runtime.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/runtime.rs) | Host paths and composition |
| [`cageforge/temp.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/temp.rs) | Private storage and lease cleanup |
| [`CONFIG_TEMPLATES`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/lib.rs) | Sample TOML documents for library callers |
| [`cageforge/profile.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/profile.rs) | Profile context and ceiling |
| [`cageforge/launch/access.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/launch/access.rs) | Command requests, session changes and typed grants |
| [`cageforge/preflight.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/preflight.rs) | Low-level policy review and narrowing |
| [`cageforge/native.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/native.rs) | Selection and packaged resources |
| [`cageforge/journal_launch.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/journal_launch.rs) | Launch with diagnostics |
| [`cageforge/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/error.rs) | Profile, preflight and initialization failures |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.
On Windows, `LaunchPlan::windows_backend()` returns the preference, which
can be `Auto`. Use `selected_windows_backend(Some(&request))` to display
the engine bound to a review. The compatibility check uses that same choice.
An unrelated command cannot reuse the review. The host checks the engine
again before consuming the grant.

On Windows, the facade reexports `WindowsSetup`, `WindowsUninstallReport`
and `WindowsUninstallProgress`. Follow the same [setup removal](0016-windows-backend-implementation.md#setup-removal)
rules as the native crate.

The facade also reexports `WindowsMaintenanceStatus` and
`WindowsMaintenanceSettings`. Call `WindowsSetup::maintenance` to inspect
[automatic ACL maintenance](0016-windows-backend-implementation.md#automatic-acl-maintenance)
for this Windows user and installation. All projects and clients share the
settings. A sandbox profile cannot override them. Check `issue()` before
editing. If the file is invalid, cleanup pauses and `settings()` provides
defaults for repair. Clone the settings, change the fields you need and pass
the result to `WindowsSetup::update_maintenance`. On `MaintenanceConflict`,
read the latest settings and review the change again.

## Managed applications

The [shared adapter](https://github.com/m62624/cageforge/tree/main/crates/bindings/cageforge-bindings-core)
links into the Python and JVM packages. It translates managed references
into single-use Rust grants. The facade and CLI do not depend on it.
The JVM package owns its JNI filenames and the reports needed before loading Rust.

A host can inspect `ProfileInputs::network_limits` before preparing helpers.
`Cageforge::packaged_helpers` verifies the files against compiled release hashes.
`ProfileInputs::into_sandbox` binds the selected helpers to the resolved policy.
Launches use the same checks as a Rust command, including the approval deadline.
After a launch with a diagnostic journal, `Output::capture` can collect the
child's piped output with the same limits as `Command::output`.

## One command or a reusable policy

`SandboxBuilder::build` creates an immutable `Sandbox`. Start a `Session` with
`sandbox.start()`. A session owns its backend lease and active commands. It
reuses the approved configuration. Each command has a new process tree,
streams, time limit and native controls. Shutdown rejects new commands,
waits for pending launches, stops remaining children and releases resources.
Retry a failed shutdown without reopening the session. A saved command or plan
cannot start after shutdown. Closing one session leaves all others active.

Use `sandbox.one_shot()` for a single independent command. Its launch consumes
the selection. `Command::spawn` returns `Child`. `Command::output` returns `Output`.
`NativeBackend` selects the implementation for this OS.

The default `SystemPaths::Standard` includes system tools. `Minimal` selects the basic runtime.
`SystemPaths::custom(paths)` replaces the read-only set with absolute paths.
Reject overlapping write grants, including those in an additional permission request.
Use `path(path, access)` for one input or `paths(iterable, access)` for several inputs.
Relative rules use the host launch base. A working directory or argument grants no access.
Report an invalid `current_dir` under `command.working_directory` and an invalid
relative access request under `filesystem.paths`.
If the base is unreadable and the caller omitted the working directory, select a runtime directory.
Keep network access disabled unless the caller requests it.

`Temp::Disabled` is the default. With `Temp::Private`, bind a host-owned lease on first use.
Only the data directory is writable. Set `TEMP`, `TMP` and `TMPDIR` after filtering the environment.
Hold each lease while its [session policy or command](#session-lifetime) uses it.
Reclaim only recognized abandoned directories. Never remove a locked lease.
A shared temp path requires an explicit rule and exposes other files there.

With `config-templates`, `CONFIG_TEMPLATES` re-exports the
[shared TOML examples](0009-config-model.md#shared-toml-examples).
The `config` feature adds parsing. Select a trusted file with
`Cageforge::from_file(path)?.default_profile()?` or specify a name with `.profile(name)?`.

`output` closes stdin, drains both pipes concurrently and retains at most
1 MiB per stream. Report truncation separately for each stream. `status`
[inherits the caller's streams](0008-command-model.md#standard-stream-compatibility)
by default and respects explicitly closed input. `spawn` returns the
native child handle. A nonzero exit status is a workload result. Every call
uses the selected native backend and creates a new boundary.
For a [live trace](0026-structured-configuration-diagnostics.md#recording-a-live-trace),
pass a journal to `command.spawn_with_journal(journal)?` or
`request.spawn_with_journal(grant, journal)?`. Session supervision still applies.

Use `sandbox.plan(&command)`, `session.plan(&command)` or `one_shot.plan(&command)`
to bind a complete [CommandRequest](0008-command-model.md#commandrequest).
The plan owns an immutable snapshot. It keeps the chosen policy and ceiling.
Use `plan.request().build()?` for a fresh
[approval](0025-dynamic-permission-escalation.md). The CLI uses `plan.terminal()` to inherit each unspecified stream and preserve explicit [stream choices](0008-command-model.md#standard-stream-compatibility). A saved plan does not
acquire rights from a later session change. Only the trusted host can
approve a command. Review the final executable and arguments.

## Configure one command

Use the same command builder in a session and in a one-shot launch.
Use `command(program)` for an explicit executable. Use `template_command()`
to keep the profile program and arguments. The Python and JVM equivalents
are `command(argv)` and `command()`.
A command builder picks up changes made through `apply` until you call
`plan`, build a launch request or start the command. This includes changes
between `command.request()` and `build()`. A request made from a saved plan
keeps that plan's policy. If the session changes before admission, rebuild
the plan and request approval again.

A command inherits its template. Override only the fields you need with
`current_dir`, `env`, `env_remove`, `stdin`, `stdout`, `stderr` and `timeout`.
The last command override for a variable wins. A new command starts from
the template again. The owner can prohibit a variable. A file grant cannot
change the environment. Set a positive limit in whole milliseconds, or use
`timeout_policy` for the backend default or an explicit disabled timeout.

For a complete request, take the program, arguments, working directory,
environment, streams and timeout from the request. Never merge template
arguments or environment values into it. Resolve a relative working directory
against the same single workspace root as a builder override. Keep owner
limits in force. Python and JVM accept a `CommandRequest` in place of argv.

Use `spawn` to manage individual pipes. For `output` use null input and
two output pipes. For `status` use inherited or null streams. Reject
incompatible explicit streams before starting the child. Review the final
streams before approving a command. An approved `run` requires capture.

## Check a plan

Use `plan.check()?` for the current policy or `request.check()?` for a proposed
change. Neither starts the workload or consumes a grant. A standalone check
uses the launch configuration, including the gateway and verified helpers.
A session check borrows its live backend. Prepare an isolated command change
separately. Recheck admission after preparation so a closed session or a
superseded policy cannot report a successful check.

For an embedded policy, pass `NativeSandboxConfig` to `build_with`. For a
profile, use the [gateway settings](0013-network-proxy.md) from the resolved
document. `sandbox.gateway()`, `session.gateway()?` and `plan.gateway()`
expose the same settings. Applying a grant preserves the gateway's timeouts
and per-connection limits. To change them, build a new sandbox.
An unlimited relay byte limit appears as `null` in the review.

Use `session.network_route()?` to check the effective route for the next
command. The original `sandbox.network_route()` stays fixed. Closing the
session makes the session getter return `SessionClosed`.

Commands share the [network index](0006-policy-model.md#reusing-rules)
for their policy version. A command grant leaves the session unchanged.
When [applying a network change](0025-dynamic-permission-escalation.md#requesting-a-network-range),
publish the new policy for subsequent commands in one step. Reuse unchanged
layers and address families. Running processes and open tunnels retain their
original policy. Changing a port range preserves the session's usage counters.

Set [session network limits](0025-dynamic-permission-escalation.md#session-network-limits)
with `SandboxBuilder::network_limits`. Use `session.network_usage()?` to
track charged payload bytes and open connections across all policy versions.
A host can change these limits with a session grant.

## Session lifetime

A session can run commands with different versions of its policy.
The process that starts a child determines which version the child uses.

1. The host starts a script in the session. The script starts A. After A exits,
   the script waits for a signal. The session is still busy.
2. The host [approves a change](0025-dynamic-permission-escalation.md#changing-access)
   and calls `session.apply(grant)`. It can continue without waiting for the script to exit.
3. If the script starts B after the signal, B keeps the script's original rights.
   If the host creates and starts B with a new `session.command(...)` after
   `apply` succeeds, B gets the updated rights.

To give a service new rights, stop it when safe and start it again from
the session. Cageforge does not restart a service or retry a failed operation.
If a script has exited, check what it already changed before you repeat it.
The [session example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_session.rs)
compares a waiting reader with a new command after a change.

| Method on an open session | Effect on active commands | Accept new commands? |
| --- | --- | --- |
| `is_idle()` | Check once. | Yes |
| `wait_idle(timeout)` | Wait for idle. Return false if the wait expires. | Yes |
| `close(timeout)` | Wait for completion. On timeout, report `CloseTimeout` and let active commands continue. | No, even after a timeout |
| `shutdown()` | Terminate the remaining process trees and confirm cleanup. | No |

Check the session and its policy together when admitting a launch. A command
prepared before `close` or `shutdown` returns `session_closed` if closing started
before admission. On an open session, a command prepared under a superseded
policy returns `approval_stale_request`. Both decisions precede native process
creation and leave other sessions unaffected.

After a close timeout, retry `close` or call `shutdown`. An idle result is a
snapshot. Never close a session because of a pause, an empty PID list or a
missing trace event. Keep resources until pending launches, policy updates
and native cleanup finish. Report idle only after these operations finish.
Do not hold the registry lock during I/O or waits.

For one command, use `child.wait()` to wait or `child.kill()` to stop its tree.
`child.wait_timeout(timeout)` limits only the wait. A command timeout
stops the tree even if the caller does not poll. After confirmed cleanup, the
session can become idle while the caller still holds the child. The child
keeps the timeout error for later waits.

`command.status()`, `output.status` and child waits preserve the same
[`ChildCompletion`](0011-backend-api-contract.md#process-ownership).
After `shutdown`, a child stopped without a command status reports
`Terminated`. A command that already exited keeps its status.
See the [session lifecycle example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session_lifecycle.rs).

With private temp enabled, ordinary commands share a directory while the
session policy stays the same. After `apply` succeeds, new commands use a
new directory. Earlier commands keep the old one until they finish.
OneShot and commands with one-time additional access get separate directories.
Release the directory when its last owner finishes. Shutdown releases the
session's current directory. Project files and build outputs remain. The [helper cache](0027-native-helper-distribution.md#locations)
and [Windows ACL records](0016-windows-backend-implementation.md#session-ownership-and-cleanup)
have separate cleanup procedures.

## Native configuration

`SandboxBuilder::build_with` accepts native helper settings from a trusted
host. For TOML, use [`ProfileFile::with_helpers`](0027-native-helper-distribution.md#supplying-helpers-from-rust)
before selecting a profile. The runtime retains its gateway settings. On Windows, `Auto` selects
MXC when available. MXC rejects filesystem globs before launch. Only ACL
supports them. Use `windows_os_pipes` to accept Windows pipe permissions.
For IP access or writable MXC paths, use `windows_os_sockets` to accept
Windows socket permissions. This option alone does not enable IP access.
Inline flags never relax a bound runtime.

## Cargo features and dependency boundaries

The package exposes these features:

| Feature | Enables | Target |
| --- | --- | --- |
| `embedded-helpers` | Matching native launchers and Linux Bubblewrap | native targets |
| `download-helpers` | Explicit HTTPS retrieval and archive validation | native targets |
| `linux-bundled-bubblewrap` | `cageforge-linux` with its embedded Bubblewrap resource | Linux |
| `config-templates` | `CONFIG_TEMPLATES` without the parser | all targets |
| `config` | `config-templates`, TOML parser and profile re-exports | all targets |
| `network-runtime` | `cageforge-network-proxy` runtime | all targets |

The default feature is `embedded-helpers`. Portable model crates are always available;
the config crate is optional. Native dependencies are unconditional inside
target-specific dependency sections, so Cargo selects only the backend for the
compilation target. The facade must not compile a native backend module on a
different target, and CI checks each supported OS natively and with explicit
cross-target checks.

The facade must not depend on Bubblewrap source or compile third-party native
source. Linux's optional dependency consumes the staged resource according to
Specification 0015.

The package metadata for docs.rs must build the facade with all features for
the supported x86_64 and AArch64 Linux, Windows, and macOS targets. Each
target still receives only its matching native re-export through
target-specific dependencies and guards.

## Resolve a profile

Choose a [named or default profile](0009-config-model.md#choosing-a-profile)
with `Cageforge::from_file(path)?.profile("reader")?` or
`Cageforge::from_toml(text)?.with_base(base)?.default_profile()?`.
An explicit Rust name, even an empty one, uses named resolution.
`with_base` requires an absolute path and overrides the file's captured
directory. It leaves an [independent ceiling](0010-policy-composition.md#independent-ceilings)
bound to its own directory.

`ProfileFile::resolve_base` accepts the selected host or document directory.
Without either, a profile that needs a base returns `RunError::MissingBase`.
Other profiles may use the current directory. Choosing a base grants no
access and does not start a session.

With `config`, call `ProfileInputs::resolve` with a resolved profile, the
absolute host directory and an optional minimal root. Resolution includes
workspace roots, runtime aliases and the selected environment.
An invalid path or composition returns `RuntimeInputError`. Capture the
context before consuming the inputs.

The default runtime root is `/usr` on Linux, `/usr/bin` on macOS and
`System32` on Windows. The optional minimal root replaces that root for
Minimal and Standard. Standard keeps its additional paths. A custom
system list replaces both sets. Linux runtime aliases apply to Minimal
and Standard.

- `into_base` accepts disabled and on-demand approval. Preflight modes return
  `GrantRequired`.
- `preflight` binds the host identity and configured program to the original
  composition. Check any program override against the authorized request.
- Only on-demand modes permit [additional access](0025-dynamic-permission-escalation.md).
  Approve a single launch or the future commands of one session.

See the [profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs). Pass a separate maximum with
`with_ceiling(&limits)` or `Sandbox::builder().ceiling(&limits)`. A profile
can only reduce this maximum. For an existing [composition](0010-policy-composition.md),
use `Sandbox::builder().composition(input, &context)`. Do not redefine
policy fields on this builder.

File profiles use the parent directory of the selected file. For relative
rules in a string, supply the host base. Resolve a separate owner document
against its own base. Select a different child directory without changing
any of these roots. Keep all host, inherited and profile limits. Check their
intersection when loading a profile, reviewing a change and admitting a
command. An absent limit grants nothing. Use the requested environment as
the input to each check. A filesystem decision cannot enable inheritance
or restore a removed variable.

## Execution

`Backend::launch` combines backend-bound preparation and spawn. The
concrete `PreparedExecution` API exposes the two steps separately. A shared backend can
serve independent requests concurrently. Use [SharedChild](0011-backend-api-contract.md) when control
and pipe operations run on separate threads. The public API is synchronous.

The packaged constructor checks the resource directory before joining
`PackagedNativeResource` filenames. Windows provisioning remains explicit.
Missing helpers and unsupported platforms return typed errors. A facade call
never starts the command outside the selected sandbox.

The design follows the execution boundary in the frozen Codex review.
No product session, PTY or telemetry types cross the API.
