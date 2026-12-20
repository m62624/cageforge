> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-macos

`cageforge-macos` runs commands on macOS with Seatbelt and a per-command launchd helper.
Use the [Rust facade](https://crates.io/crates/cageforge) for automatic backend
selection. Use this crate directly for platform-specific preparation and errors.

## Basic use

To ship the macOS helper inside your application, enable embedding in
`Cargo.toml`. The native crate leaves this feature off by default.

```toml
[dependencies]
cageforge-macos = { version = "0.15", features = ["embedded-helpers"] }
```

Create the backend as the signed-in user. Construction prepares the helper
offline and checks the host's Seatbelt support. No separate installation
command, CLI or administrator approval is needed.

```rust,no_run
use cageforge_macos::{MacosBackend, MacosBackendConfig, helpers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _backend = MacosBackend::new(MacosBackendConfig::new())?;
    let files = helpers().resolve()?;
    println!("Helper directory: {}", files.directory().display());
    Ok(())
}
```

The published crate supplies `cageforge-macos-helper` for your target.
The first backend construction writes it under
`$HOME/Library/Application Support/Cageforge/helpers/VERSION/TARGET`.
Later constructions verify and reuse it. Each command gets a temporary
launchd service in the user's session. The executable stays in the cache
when the service exits.

Pass a validated command, an effective policy and its runtime context to
`prepare`. Use the same backend for `spawn`. Each child owns its process
tree and cleanup. See [Prepare and launch a command](#prepare-and-launch-a-command).
The [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
explains `minimal` and additional runtime paths.

Browse the [macOS TOML examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md#macos) for runnable commands, filesystem rules, networking and approval.

## macOS requirements

The backend enters the native Seatbelt boundary through the absolute trusted
executable `/usr/bin/sandbox-exec`. `MacosBackend::new` checks that the
configured executable exists, is a regular file, and is not a symbolic link.
An application with a different trusted package layout may select another
absolute executable with `MacosBackendConfig`.

Call `cageforge_macos::helpers().embedded()?` to prepare the cache ahead
of time. Use `download-helpers` for explicit downloads. You can also ship
a sibling executable or set an absolute path. Cache removal leaves the
system Seatbelt tools untouched.

For your own package, place `cageforge-macos-helper` in a private directory
and pass the result of `helpers().directory(path).resolve()?` to
`MacosBackendConfig::with_helpers`. Resolution only checks existing files.
Use a physical absolute path. A temporary path beginning with `/var` may
cross a symbolic link. Resolve the trusted parent when creating your own
directory. Never follow an unexpected link to repair an existing cache.
Running with `sudo` changes the user context and cannot repair a missing
launchd domain in the intended session.

The macOS host must provide Seatbelt, generation-bound process signalling
(`proc_signal_with_audittoken`), and coalition accounting. These include native
interfaces outside Apple's stable public API; a future OS update can require a
backend update. Missing native support fails closed, without silently reverting
to process-group-only cleanup. Backend construction checks that the versioned
signalling API is available before any command is launched. Cross-target
compilation checks the Rust API surface; native enforcement requires macOS. A
missing executable or native operation is returned as a typed
`MacosBackendError`; the backend does not silently fall back to an ordinary
unsandboxed process.

`MacosBackendConfig::with_default_timeout` controls the timeout used when a
command selects `TimeoutPolicy::BackendDefault`. Gateway bounds can be changed
with `with_network_gateway`. These settings apply to each spawned instance;
the backend itself is reusable.

## Command configuration

### TOML profile rule for the macOS runtime

`minimal` is a symbolic platform scope, not a literal `/usr` path. The CLI
supplies `/usr` and the Seatbelt profile includes the standard system runtime
baseline needed by ordinary macOS command-line programs. Include `minimal`
read access in application profiles when the profile relies on the platform
runtime explicitly; it keeps the policy portable and makes the dependency
visible. Use the workspace rule for application data rather than broadening
the policy to `root`.

The runnable example is
[`runnable/macos/smoke.toml`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/smoke.toml).

For a third-party runtime outside the system baseline, grant read access and executable mapping to its installation directory.

```toml
[profiles.tool.platforms.macos.filesystem]
rules = [
  { target = "absolute", path = "/opt/example-tool/runtime", access = "read" },
]

[profiles.tool.platforms.macos.runtime]
executable_roots = ["/opt/example-tool/runtime"]
```

Replace the example path and profile name with the ones used by your command. See the [platform configuration example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-native-runtime). See also the
[runnable runtime profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/runtime-executable.toml).

### Prepare and launch a command

For the full policy example, add the matching versions of the shared crates.

```sh
cargo add cageforge-backend-api@0.15 cageforge-command@0.15 cageforge-policy@0.15 cageforge-policy-compose@0.15
```

Compose the portable values first, provide the runtime paths used by symbolic
selectors, then prepare and spawn through the same backend instance:

```rust,no_run
use std::path::PathBuf;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
use cageforge_macos::{MacosBackend, MacosBackendConfig};
use cageforge_policy::{PathResolutionContext, SandboxPolicy};
use cageforge_policy_compose::{compose, CompositionRequest, PolicyCeiling};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = std::env::current_dir()?;
    let environment = EnvironmentSpec::inherit_core();
    let requested = SandboxPolicy::workspace();
    let ceiling = PolicyCeiling::new(SandboxPolicy::workspace(), environment.clone())
        .with_workspace_roots([workspace.clone()])?;
    let effective = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([workspace.clone()])?,
    )?;

    let command = CommandRequest::new(CommandSpec::new("/bin/echo")?.with_arg("ready")?)
        .with_working_directory(workspace.clone())?
        .with_environment(environment);
    let context = PathResolutionContext::new()
        .with_root(PathBuf::from("/"))?
        .with_workspace_root(workspace.clone())?
        .with_minimal_path(PathBuf::from("/usr"))?
        .with_tmpdir(std::env::temp_dir())?
        .with_slash_tmp(PathBuf::from("/tmp"))?
        .with_current_directory(workspace)?;

    let backend = MacosBackend::new(MacosBackendConfig::new())?;
    let prepared = backend.prepare(BackendRequest::new(&command, &effective), &context)?;
    let status = backend.spawn(prepared)?.wait()?;
    assert!(status.success());
    Ok(())
}
```

Preparation is bound to the exact `MacosBackend` identity. A prepared request
cannot be launched by another instance, substitute a broader path context, or
bypass capability checks by returning to the original command or policy.

## One policy, several commands

`SandboxPolicy` contains the rules. `MacosBackend` is the reusable native
execution engine. `CommandRequest` describes one command, and `spawn` creates
one macOS sandbox boundary for that command and every descendant it starts:

```text
SandboxPolicy + MacosBackend + CommandRequest
                              │
                              ▼
                           spawn()
                              │
                              ▼
                    one Seatbelt boundary
```

Compose the policy and create the backend once, then prepare and spawn each
command separately. Each call creates a separate boundary, even when it uses
the same policy and backend.

If `cargo` starts `rustc` and `build.rs`, those descendants remain inside that
command's boundary:

```text
one sandbox boundary
└── cargo
    └── rustc
        └── build.rs
```

For one shared boundary around several steps, an application may explicitly
launch a shell command; the shell and all its steps then form one process
tree. Cageforge is a library and does not provide a `cageforge run` command.

## Filesystem behavior

The effective filesystem policy is lowered into a closed-by-default Seatbelt
profile before launch. The backend supports absolute, workspace, root,
minimal-runtime, temporary, and `/tmp` scopes; read/write modes; read-only
carve-outs; protected paths; missing-path behavior; and bounded deny globs.
Native validation rejects unsafe symbolic-link and path-boundary relationships
before the profile is started.

The fixed profile grants only the read-only system paths needed by ordinary
macOS command-line runtimes. Caller filesystem scopes are added explicitly by
the effective policy; they do not inherit an accidental global read or write
grant. A scope that cannot be represented safely in the Seatbelt profile is
rejected with a typed `MacosFilesystemError`.

Writable workspace scopes protect `.git` by default. Applications may
explicitly opt out through `FilesystemPolicy::dangerously_allow_git_write()`
or the matching `cageforge-config` TOML setting; additional protected paths
remain protected and an outer `PolicyCeiling` can retain that protection.

## Protection matrix

The backend combines these protections according to the effective policy. A
capability is advertised only when its native lowering is available;
unsupported combinations are rejected before launch.

| Protection | When it is active | What it enforces |
|---|---|---|
| Seatbelt profile | Every sandboxed launch | Applies a closed-by-default macOS authorization profile to the complete descendant tree. |
| Launchd coalition | Every launch | Retains descendants across fork, exec, and group/session changes; kernel accounting confirms complete termination. |
| Parent-death helper | Every launch | Detects loss of the application's PID generation and terminates its owned descendants. |
| Explicit filesystem scopes | Restricted filesystem | Allows only the effective read/write scopes, read-only carve-outs, and required fixed runtime paths. |
| Protected paths and deny globs | Configured protected or denied paths | Rejects unsafe path lowering and blocks protected metadata and matching glob targets. |
| Symlink and path-boundary checks | Filesystem lowering | Prevents a writable symbolic link or alternate path relationship from escaping the requested scope. |
| Network isolation | Disabled or restricted networking | Blocks direct networking when disabled and routes restricted connections through the authenticated gateway. |
| Exact gateway authorization | Domain, local-address, or resolved-target restrictions | Resolves once, checks the effective policy, and verifies the exact destination immediately before connecting. |
| Local IPC policy | Local IPC restrictions | Isolates local IPC and supports exact pathname Unix-socket rules; unsupported deny combinations fail typed and closed. |
| Environment isolation | Every launch | Applies the selected inherited base, filters, and overrides only to the sandboxed command. |
| Explicit standard streams | Every launch | Uses only the requested inherit, null, or pipe endpoints and closes unrelated descriptors before execution. |
| Timeout | Backend-default or explicit limit | Independently initiates termination of all owned tasks when the prepared deadline expires. |
| Recovery owner | Failed termination or cleanup | Retains the boundary and enforcement resources, retries bounded termination and gateway cleanup, and releases them only after confirmation. |
| Typed errors | Setup, prepare, spawn, wait, and cleanup | Identifies the failing native stage without requiring callers to parse display text. |

External filesystem or network ownership is not treated as local macOS
enforcement. The backend returns a typed unsupported result unless a trusted
integration supplies the required boundary.

## Network behavior

Disabled networking is enforced by the native profile. Restricted domain,
local-address, and resolved-target policies use a private authenticated
per-instance gateway; the profile allows only that instance's ingress path.
The gateway applies the complete effective network policy and connects only to
the exact checked `SocketAddr`. Direct connections from the child cannot
bypass the route.

Gateway sockets, authentication state, connection limits, timeout state, and
cleanup handles are owned by each launch. Separate instances therefore use
independent network policies and lifecycle limits.

Gateway shutdown has a bounded cleanup wait. If the gateway thread does not
confirm exit within that interval, a recovery owner retains the thread and its
launch-owned runtime until it exits; cleanup does not release the boundary as
if shutdown had already been confirmed.

## Process lifecycle and errors

`MacosChild` exposes the child identifier, configured standard-stream pipes,
`try_wait`, `wait`, and `kill`. `kill` terminates and confirms the complete
coalition before successful cleanup. Normal completion, timeout, explicit
termination, and parent loss all retain the boundary until its termination is
confirmed.

Normal completion removes the per-launch registration and its service files.
If the application is killed without running destructors, the helper retains
the ingress-port reservation until descendants are gone, then removes its
registration and known files. Replaced entries or unexpected directory
contents are preserved rather than recursively deleted. macOS does not create
persistent sandbox accounts or system firewall rules.

Use `MacosBackendError` and its nested typed error enums for construction,
preflight, lowering, gateway, process, timeout, and cleanup failures. The
parent does not parse command output or diagnostics as a protocol. Display
text is for humans; applications match error variants and their sources.

### Structured reports

Import `cageforge_backend_api::BackendDiagnostic` to produce a shared
`DiagnosticReport` from the typed `MacosBackendError`. Use `render_human()` or
`to_json()` without parsing or replacing the original error. The same report interface is available for filesystem, network, helper, native-profile and backend-configuration errors. Observed POSIX errno values do not establish a policy denial.

```rust
use cageforge_backend_api::BackendDiagnostic;
use cageforge_macos::MacosBackendError;

fn describe(error: &MacosBackendError) -> String {
    error.diagnostic_report().render_human()
}
```

The report is also available through the `cageforge` facade and CLI. Use `--diagnostic-trace=full` to see launch stages, exit status and available Seatbelt file and network denials. `--diagnostic-log trace.jsonl` streams them while the command runs. Descendants inherit the profile's diagnostic tag. The collector runs as the current user. macOS can hide targets, delay or omit reports. Successful opens do not produce denial records. An unavailable log stream is reported explicitly.
