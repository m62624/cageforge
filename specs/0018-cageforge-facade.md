# Specification 0018: Cageforge Facade Crate

Use `cageforge` to embed the native sandbox in Rust. Build a policy with
`Sandbox::builder()`. Call `start()` for a session or `one_shot()` for one command.
Enable `config` and use [profile resolution](#resolve-a-profile) to load TOML.
The [example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs) builds a request
without starting a child.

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
| [`CONFIG_TEMPLATES`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/lib.rs) | Names and TOML examples for profile export |
| [`cageforge/profile.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/profile.rs) | Profile context and ceiling |
| [`cageforge/launch/access.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/launch/access.rs) | Command requests, session changes and typed grants |
| [`cageforge/binding.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/binding.rs) | Shared request and grant ownership for Python and the JVM |
| [`cageforge/preflight.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/preflight.rs) | Low-level policy review and narrowing |
| [`cageforge/native.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/native.rs) | Selection and packaged resources |
| [`cageforge/journal_launch.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/journal_launch.rs) | Launch with diagnostics |
| [`cageforge/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/error.rs) | Profile, preflight and initialization failures |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## One command or a reusable policy

`SandboxBuilder::build` creates an immutable `Sandbox`. Start a `Session` with
`sandbox.start()`. A session owns its backend lease and active commands. It
reuses the approved configuration. Each command has a new process tree,
streams, time limit and native controls. Stop admission before shutdown.
Wait for pending launches, terminate remaining children, then release resources.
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
Hold the lease until session shutdown or standalone child completion.
Reclaim only recognized abandoned directories. Never remove a locked lease.
A shared temp path requires an explicit rule and exposes other files there.

With `config`, use `CONFIG_TEMPLATES` for sample documents. Select a trusted file with
`Cageforge::from_file(path)?.default_profile()?` or specify a name with `.profile(name)?`.

`output` closes stdin, drains both pipes concurrently and retains at most
1 MiB per stream. Report truncation separately for each stream. `status` uses
terminal streams and respects explicitly closed input. `spawn` returns the
native child handle. A nonzero exit status is a workload result. Every call
uses the selected native backend and creates a new boundary.

Use `Session::plan` or `OneShot::plan` for an argv override. The plan keeps
the original policy and ceiling. Use `plan.request().build()?` for a fresh
[approval](0025-dynamic-permission-escalation.md). A saved plan does not
acquire rights from a later session change. Only the trusted host can
approve a command. Review the final executable and arguments.

## Configure one command

Use the same command builder in a session and in a one-shot launch.
Use `command(program)` for an explicit executable. Use `template_command()`
to keep the profile program and arguments. The Python and JVM equivalents
are `command(argv)` and `command()`.
A command inherits its template. Override only the fields you need with
`current_dir`, `env`, `env_remove`, `stdin`, `stdout`, `stderr` and `timeout`.
The last command override for a variable wins. A new command starts from
the template again. The owner can prohibit a variable. A file grant cannot
change the environment. Set a positive limit in whole milliseconds, or use
`timeout_policy` for the backend default or an explicit disabled timeout.

Use `spawn` to manage individual pipes. For `output` use null input and
two output pipes. For `status` use inherited or null streams. Reject
incompatible explicit streams before starting the child. Review the final
streams before approving a command. An approved `run` requires capture.

## Session lifetime

Use `is_idle()` for a snapshot or `wait_idle(timeout)` to wait for idle.
Both keep admission open. A script waiting for service A, a signal or a timer
before it starts B remains active. If the host starts B later, it uses the
policy in effect at admission. Never close a session because of a pause,
an empty PID list or a missing trace event.

A command timeout stops its process tree even if the caller does not poll.
After confirmed cleanup, the session can become idle while the caller
still holds the child. The child keeps the timeout error for later waits.
A short `wait_timeout` only limits the wait. It does not stop the command.

Use `close(timeout)` to stop admission and drain accepted commands.
A timeout keeps admission closed. Retry close or use `shutdown()` to
terminate the remaining trees. Keep old resources until pending launches, policy updates
and native cleanup finish. Report idle only after these operations finish. Do not hold the registry lock during I/O or waits.
The session owns private temporary files. Project files and builds remain.

`SandboxBuilder::build_with` accepts native helper settings from a trusted
host. The runtime retains its gateway settings. On Windows, `Auto` selects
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
| `config` | `cageforge-config` and TOML profile re-exports | all targets |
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

With `config`, call `ProfileInputs::resolve` with a resolved profile, the
absolute host directory and an optional minimal root. Resolution includes
workspace roots, runtime aliases, executable roots and the selected environment.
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
