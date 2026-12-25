# Specification 0018: Cageforge Facade Crate

Use `cageforge` to embed the native sandbox in Rust. Build a policy with
`Sandbox::builder()`. Call `start()` for a session or `one_shot()` for one command.
Enable `config` and use [profile resolution](#resolve-a-profile) to load TOML.
The [example](../crates/cageforge/examples/profile.rs) builds a request
without starting a child.

- Cargo selects the platform at compile time. Windows selects MXC or ACL before launch.
- `native_sandbox` uses host defaults. `native_sandbox_with` takes the native configuration.
- `packaged_sandbox` accepts an absolute resource directory and gateway configuration.
- Each launch creates a separate boundary. Sharing a backend shares no grants.

| File or module | Responsibility |
| --- | --- |
| [`cageforge/lib.rs`](../crates/cageforge/src/lib.rs) | Public exports |
| [`cageforge/launch.rs`](../crates/cageforge/src/launch.rs) | Commands, plans and synchronous launches |
| [`cageforge/session.rs`](../crates/cageforge/src/session.rs) | Session lifecycle and one-shot commands |
| [`cageforge/runtime.rs`](../crates/cageforge/src/runtime.rs) | Host paths and composition |
| [`cageforge/preset.rs`](../crates/cageforge/src/preset.rs) | Built-in policies and file selection |
| [Built-in TOML profiles](../crates/cageforge/assets/profiles/) | Static inputs for export and policy resolution |
| [`cageforge/profile.rs`](../crates/cageforge/src/profile.rs) | Profile context and ceiling |
| [`cageforge/preflight.rs`](../crates/cageforge/src/preflight.rs) | Approval and relaunch |
| [`cageforge/native.rs`](../crates/cageforge/src/native.rs) | Selection and packaged resources |
| [`cageforge/journal_launch.rs`](../crates/cageforge/src/journal_launch.rs) | Launch with diagnostics |
| [`cageforge/error.rs`](../crates/cageforge/src/error.rs) | Profile, preflight and initialization failures |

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

The default `SystemAccess::Standard` includes system tools. `Minimal` keeps only the basic runtime roots. `Custom` starts with no implicit system paths. Add absolute
paths with `system_read`. Profiles select the same set through
`runtime.system_access` and `runtime.system_paths`. A new mode or a new list
resets inherited additions. The runtime selector must grant read access.
Keep workspace rules, executable mapping, network access and explicit denials
separate. Never infer more access from program arguments.
Use `Preset::configured_toml` to apply runtime options to the selected
preset. Preserve the base profiles and validate the result before export.
If a profile grants only runtime reads and sets no working directory,
start in the runtime directory. Keep the original workspace roots. An explicit
command directory must pass the usual access check.

`Cageforge::command` starts with core environment variables, read access to
the platform runtime and current workspace, no writes and no network access.
Relative rules resolve against the selected workspace. A builder creates an
immutable sandbox. Commands on that sandbox can replace argv but cannot add
permissions. Keep policy, context, command and gateway together for launch.

With the `config` feature, `Preset` selects a built-in policy. The CLI defaults
to `Standard`. It disables IP access, as do `Minimal`, `Workspace` and `Build`.
`StandardOnline` and `WorkspaceOnline` allow IP access, including localhost
and the local network. Built-ins supply no command template. To specify a
program and its environment, use a trusted TOML file and select a profile
with `Cageforge::from_file(path)?.profile(name)?`.

`output` closes stdin, drains both pipes concurrently and retains at most
1 MiB per stream. Report truncation separately for each stream. `status` uses
terminal streams and respects explicitly closed input. `spawn` returns the
native child handle. A nonzero exit status is a workload result. Every call
uses the selected native backend and creates a new boundary.

With `config`, `Cageforge::from_file` reads one trusted document. Selecting
a profile applies the current platform overlay. The simple runtime refuses
profiles requiring host approval. Hosts issuing grants use the explicit
preflight API below. Grant identity must cover the actual selected executable
and the same document bytes that were parsed.

Use `Session::plan` or `OneShot::plan` to bind a command to its original
paths and host ceiling. `LaunchPlan::preflight` requests the
actual program, including replacements. `into_authorized` validates a grant
against a freshly derived request and returns `AuthorizedLaunch`. The
authorized object owns the command, effective policy and context. The host
can launch it directly or borrow its request and context for tracing.
The program grant covers an executable. Hosts that restrict arguments must
review the complete command separately.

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

- `into_base` accepts disabled and on-demand approval. Preflight modes return
  `GrantRequired`.
- `preflight` binds the host identity and configured program to the original
  composition. Check any program override against the authorized request.
- Only on-demand modes permit an explicit [escalation](0025-dynamic-permission-escalation.md). A new grant
  authorizes a separate launch.

See the [profile example](../crates/cageforge/examples/profile.rs). For a
separate host ceiling use the [composition API](0010-policy-composition.md) directly.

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
