> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge

Use `cageforge` to run commands in a native sandbox on Linux, macOS or Windows.
The host provides the execution policy. Each child and its descendants receive
a separate boundary. For a terminal wrapper, use `cageforge-cli`.

## Add the crate

Add the published crate to your application's `Cargo.toml`.

```toml
[dependencies]
cageforge = "0.15"
```

Cargo selects the backend for your target. The default `embedded-helpers`
feature includes its executables in your application. You can ship the
application without installing the CLI or downloading a helper archive.

## Run a command

On **Linux and macOS**, run this example with `cargo run`. The backend
prepares its helpers automatically. On **Windows**, first run
`cargo run -- --setup` once as the user who will run the sandbox and approve
the UAC prompt if requested. Then use `cargo run` for ordinary launches.
The example defines `--setup` so installation stays separate from execution.

```rust,no_run
use cageforge::Cageforge;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    let command = Cageforge::command("/bin/echo").arg("hello");

    #[cfg(windows)]
    let command = {
        use cageforge::{WindowsSetup, WindowsSetupConfig};

        if std::env::args_os().nth(1).is_some_and(|arg| arg == "--setup") {
            WindowsSetup::new(WindowsSetupConfig::new()).install()?;
            return Ok(());
        }
        let root = std::path::PathBuf::from(std::env::var("SystemRoot")?);
        Cageforge::command(root.join(r"System32\cmd.exe"))
            .windows_os_pipes()
            .args(["/d", "/c", "echo", "hello"])
    };

    let output = command.output()?;
    assert!(output.status.success());
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}
```

The command can read the current workspace and platform runtime. It gets
a core environment and runs offline. On Windows the default strict pipe
policy blocks launch. Use `.windows_os_pipes()` only if you accept access
under the sandbox token and each pipe's Windows permissions. In a TOML
profile the equivalent is `windows_named_pipe_mode = "os_policy"`.
See [Windows pipe modes](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md#windows-named-pipes).

## Native helpers

On Linux and macOS, creating the first backend writes the helper files to
a private directory. On Windows, setup writes them there before elevation.
Cageforge checks their hashes before use and reuses matching files offline.
Run preparation as the account that will use the sandbox. Each crate
version and target gets its own directory.

| OS | Default helper directory | What runs |
| --- | --- | --- |
| Linux | `$XDG_DATA_HOME/cageforge/helpers/VERSION/TARGET` or `$HOME/.local/share/cageforge/helpers/VERSION/TARGET` | `cageforge-linux-helper` and a compatible system `bwrap` when available. The cache includes a verified `bwrap` fallback and `bwrap.sha256`. |
| macOS | `$HOME/Library/Application Support/Cageforge/helpers/VERSION/TARGET` | A temporary user-domain launchd service runs `cageforge-macos-helper` for each command. The executable stays in the cache. |
| Windows | `%LOCALAPPDATA%\Cageforge\helpers\VERSION\TARGET` | Setup verifies `cageforge-windows-setup.exe` and `cageforge-windows-command-runner.exe` before elevation. Ordinary launches use protected copies under `%ProgramData%\Cageforge`. |

To prepare the files ahead of time, call `Cageforge::helpers().embedded()?`.
This only populates the user cache. On Windows, call `install()` on
`WindowsSetup` as shown above to provision accounts and protected files.
Stop active sandboxes before changing the installation. Repeating
`install()` for the same owner and state directory reconciles the
installation and may request UAC again. `status()` on that setup reports
missing or stale state. `verify()` requires a ready installation.
Call `uninstall()` before removing the application.

### Choose a deployment

| Deployment | First use | Later use |
| --- | --- | --- |
| Self-contained application | Keep the default features. On Windows run the setup step above. | Reuses a verified matching set offline. |
| Your installer supplies the files | Unpack the matching official helper archive into a private directory. Call `directory(path).resolve()?`. | Pass the set to each new builder or command. The directory is never registered globally. |
| Small executable with optional provisioning | Disable defaults, enable `download-helpers` and call `download()?` explicitly. | A matching cache avoids a request. An ordinary launch never downloads. |
| Custom toolchain | Call `build_from_source()?` and retain its manifest separately. | Supply those trusted bytes to a new process before resolving the set. |

Cargo downloads the same native `.crate` archive for a given version with
or without `embedded-helpers`. Enabling the feature includes only the selected
target's executables in your application. Disabling it keeps the release
manifest for verification. Check `cargo tree -e features` if another dependency
also enables embedding. Linux can include Bubblewrap independently.

### Use a custom directory

`Cageforge::helpers().status()?` shows the location. Inspect an existing
installation with `resolve()` or `verify()`. A custom directory is used
exactly as supplied and only by the manager and commands that receive it.
For this Unix example, set `APP_HELPER_DIR` to a private absolute path
outside the workload. If your installer already supplied the files, use
`resolve()?` in place of `embedded()?`.

```rust,no_run
use cageforge::Cageforge;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let location = std::path::PathBuf::from(std::env::var("APP_HELPER_DIR")?);
    let helpers = Cageforge::helpers().directory(location).embedded()?;
    let command = Cageforge::command("/bin/echo").helpers(&helpers).arg("hello");
    println!("{}", helpers.directory().display());
    #[cfg(unix)]
    assert!(command.output()?.status.success());
    Ok(())
}
```

On Windows pass `WindowsSetupConfig::new().with_helpers(&helpers)?` to
`WindowsSetup::new` before installation. Select the same set for launches.

A selection made on `Cageforge::builder().helpers(&helpers)` applies to all
commands from that runtime. A command already bound to a runtime rejects
attempts to switch sets. If a selected file changes, verification fails
without switching to another copy.

### Download official helpers

To omit embedded files, set `default-features = false`. With
`features = ["download-helpers"]`, call `Cageforge::helpers().download()?`
to fetch the exact release. The compiled manifest authenticates the archive
and each component. Reusing a valid set requires no connection.

### Build from source

Call `Cageforge::helpers().build_from_source()?` to build the matching native
crate from crates.io. For a trusted checkout, use
`Cageforge::helpers().source("/opt/src/cageforge").build_from_source()?`
or `.source(r"D:\src\cageforge")` on Windows. Point to the workspace
containing `Cargo.lock`. Use an unprivileged account and a separate directory
for custom builds. Retain `helpers.manifest()?` in a trusted application
resource for later use with `.trusted_manifest(bytes).resolve()?`. Never
accept a digest read from the same writable cache as an independent pin.

A local executable can have a different SHA-256 from the official build.
Cageforge checks it against your build's own hashes. Changing the compiler,
target or checkout can invalidate reuse even if the version stays the same.
Use a new directory or explicitly rebuild with `replace()` and save the new
manifest. The checkout must be trusted, including its build scripts.

## Optional features

| Feature | Adds | Use it when |
| --- | --- | --- |
| `embedded-helpers` | Native executables for this target | Default, offline first launch |
| `download-helpers` | HTTPS and archive support | Explicit release downloads |
| `linux-bundled-bubblewrap` | Only the verified Bubblewrap fallback | You supply the Linux launcher separately. Already included with `embedded-helpers`. |
| `config` | TOML profile API | Configuration is supplied as named profiles |
| `network-runtime` | Gateway and resolver runtime | The application uses the standalone gateway API |

Linux packages include the pinned Bubblewrap v0.13.1 fallback by default.
The host still needs to support the required namespaces and system calls.
Linux and macOS profiles can request Unix sockets by absolute path.
For the complete TOML flow and runnable profiles for each operating system,
see the [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md).

## Grant write access

Create output directories first and grant writes only where needed.
This Unix example assumes a system Python installation.

```rust,no_run
use cageforge::{Cageforge, RunError};

fn main() -> Result<(), RunError> {
    let result = Cageforge::command("python3")
        .arg("build.py")
        .write("./dist")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()?;
    if !result.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&result.stderr));
    }
    Ok(())
}
```

`arg` and `args` collect literal arguments. Call `plan()?` to validate the
request without launching it. The launch methods run the same validation.
For example, an argument containing a NUL byte returns
`RunError::Command(CommandError::ArgumentContainsNul)` before native startup.

`output()` closes stdin, reads both streams concurrently and keeps the
first MiB of each. Check `stdout_truncated` and `stderr_truncated`.
`status()` connects terminal streams while respecting explicit null input.
`spawn()` returns a supervised child with the template's streams. Without
a template, stdin is closed and both outputs are piped. Drain both pipes
when managing a child yourself. A nonzero exit is a command result.

## Reuse a policy

```rust,no_run
use cageforge::{Cageforge, RunError};

fn main() -> Result<(), RunError> {
    let sandbox = Cageforge::builder()
        .workspace(".")
        .read("./assets")
        .write("./output")
        .offline()
        .build()?;
    let result = sandbox.command("python3").arg("script.py").output()?;
    println!("{}", result.status);
    Ok(())
}
```

Use `.net("api.example.org")` for a restricted gateway destination.
`.offline()` clears earlier destinations. Windows networked commands
also require explicit `.windows_os_sockets()` delegation. A bound runtime
accepts new argv only. An attempt to add grants fails at planning.

With the `config` feature, choose `Preset::Minimal`, `Preset::ReadOnly`,
`Preset::Workspace` or `Preset::Build` by the filesystem access you need.
For example, `Cageforge::builder().preset(cageforge::Preset::Build)`
allows writes under `dist`. For a toolchain, define your own named
profile with its paths, environment and command in a trusted TOML file.

```rust,no_run
# #[cfg(feature = "config")]
# fn launch() -> Result<(), cageforge::RunError> {
use cageforge::Cageforge;

let sandbox = Cageforge::from_file("sandbox.toml")?.profile("report")?;
let status = sandbox.command("report-tool").arg("input.txt").status()?;
println!("{status}");
# Ok(())
# }
```

If the profile requires preflight approval, call `.plan()` on the
command, inspect `plan.command()` and obtain the permission request with
`plan.preflight(identity.clone())`. After host review, use
`plan.into_authorized(Some((identity, grant)))?.launch()?`. The short
launch methods refuse to bypass approval. For host-controlled ceilings
and on-demand grants, use the [lower-level API](#unified-execution-api).

## Build a request

Use `CommandRequest::from_argv` when the caller already has an executable
and arguments. Use `template.with_argv` to preserve existing execution settings.

With `config`, `ProfileInputs::resolve` applies the profile to the host
directory. Keep the context for launch. Call `into_base` for a profile
that allows a launch without prior approval. If the profile requires approval,
use `preflight` and authorize the exact request before launch.
See the [runnable profile example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs).

For an HTTPS Git clone and a Cargo build with a workspace-local cache, see the [build profile and setup](https://github.com/m62624/cageforge#clone-and-build-in-a-sandbox) and its [shared TOML example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/build.toml).

## Unified execution API

`native_sandbox()` selects the native backend for the compilation target. It returns `Box<dyn DynSandbox>`, so an application
can launch commands through one API without naming a Linux, Windows, or macOS
backend type. The static `Sandbox` API is available when the application needs
direct access to a concrete backend and its native configuration.

```rust,no_run
use std::process::ExitStatus;
use cageforge::{
    native_sandbox, BackendRequest, CommandRequest, EffectiveSandbox, PathResolutionContext,
};

fn run_command(
    command: &CommandRequest,
    policy: &EffectiveSandbox,
    context: &PathResolutionContext,
) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    let sandbox = native_sandbox()?;
    let mut child = sandbox.launch(BackendRequest::new(command, policy), context)?;
    Ok(child.wait()?)
}
```

The host supplies a command, a composed policy and its runtime paths.
The [configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#the-minimal-selector)
explains the platform defaults used by the CLI and bindings.
The backend checks the effective policy before starting the command.
The child exposes standard streams, `try_wait`, `wait`, and `kill`.
New requests use null stdin. To disable input on a request that inherits
streams, call `request.without_stdin()`. The child reads EOF and keeps
its stdout and stderr settings.

<details>
<summary>When does a command need files beyond minimal?</summary>

A tool may start from the system runtime and still need a configuration file,
a third-party library or its own installation directory. Add a read rule for
the required path in the host policy. A macOS native runtime outside the
system baseline also needs an executable root.

- [Linux: grant a configuration file](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#linux-configuration-file)
- [macOS: allow a native runtime directory](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-native-runtime)
- [Windows: grant an application and its adjacent DLLs](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#windows-application-directory)

</details>

Reuse `native_sandbox()` across launches. Use `native_sandbox_with` for
native settings. For a packaged helper directory, pass an absolute path and
a `GatewayConfig` to `packaged_sandbox`. On Windows, install `WindowsSetup`
explicitly before constructing the backend.

The concrete `Sandbox` API exposes `prepare` and `spawn` separately.
`NativeSandboxError` reports initialization failure. `SandboxExecutionError`
retains the native source of a failed operation.

To wait and terminate from separate threads, wrap a dynamic child in
`Arc<SharedChild>`. Use `streams()` for independent pipe access. Closing
stdin prevents new writes. An active write releases the pipe when it returns.

## Rust preflight integration

The crate exposes the same typed permission flow used by the CLI, Python, and
Java adapters. A `PreflightPlan` describes the exact launch identity and
capabilities; only a trusted `GrantAuthority` can produce the opaque grant
that authorizes it. The grant is checked before native launch and is combined
with the existing policy ceiling:

```rust,no_run
use cageforge::{
    native_sandbox, sha256_digest, BackendRequest, CommandRequest, EffectiveSandbox,
    GrantAuthority, PathResolutionContext, PreflightPlan, SandboxPolicy,
};

fn launch_with_preflight(
    requested: &SandboxPolicy,
    context: &PathResolutionContext,
    effective: EffectiveSandbox,
    command: &CommandRequest,
    config_bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let plan = PreflightPlan::from_policy_current(
        requested,
        context,
        effective,
        "my-tool",
        env!("CARGO_PKG_VERSION"),
        sha256_digest(b"my-tool-manifest"),
        sha256_digest(config_bytes),
    )?;

    // This authority belongs to the trusted host or approval adapter.
    let grant = GrantAuthority::new().approve(plan.request());
    let authorized = plan.authorize(grant)?;
    let sandbox = native_sandbox()?;
    let mut child = sandbox.launch(
        BackendRequest::new(command, authorized.effective()),
        context,
    )?;
    let _status = child.wait()?;
    Ok(())
}
```

The request is descriptive and the grant is opaque. A mismatched, expired, or
insufficient grant returns a typed `PreflightError` before the backend can
start a process. For profiles using `on-demand` approval, create a
`PermissionEscalationPlan` from the active `PreflightPlan`, obtain a grant for
its additional capabilities, stop the old child, and launch the authorized
plan as a new sandbox. The existing process is never widened in place.

The escalation request contains only explicit filesystem, network, or local
IPC additions. The trusted host may approve a subset; the base grant remains
in the new request. Unrestricted sentinels, deny-only additions, and changing
the child-process identity are rejected before native launch.

The three request types have different security roles:

- `CommandRequest` describes what to execute: the program, arguments,
  environment, working directory, and lifecycle settings.
- `BackendRequest` couples that command to a composed `EffectiveSandbox` for
  one native backend handoff.
- `PermissionRequest` is the host-facing preflight description of what the
  tool asks to receive before launch. It carries the tool identity and
  version, manifest and configuration digests, platform and architecture, and
  filesystem, network, and child-process capabilities.

`PermissionRequest` is descriptive and has no authority. A trusted host turns
it into an opaque `PermissionGrant`; the grant is checked against the request
and the policy ceiling before the `BackendRequest` reaches Linux, macOS, or
Windows enforcement. The permission request is generated from the resolved
TOML profile and runtime context, so identity and native path data cannot be
silently replaced by a hand-edited TOML grant.
Rust hosts that persist decisions can use `PermissionStore` with the same
request digest and audit metadata used by the language bindings.

The store path belongs to the trusted host. `PermissionStore::open` accepts
the chosen path; the CLI exposes the same choice as `--permission-store PATH`,
which takes priority over its OS-native per-user default. The CLI default is
`$XDG_STATE_HOME/cageforge/permissions.json` (falling back to
`~/.local/state/cageforge/permissions.json`) on Linux,
`~/Library/Application Support/Cageforge/permissions.json` on macOS, and
`%LOCALAPPDATA%\\Cageforge\\permissions.json` on Windows. A trusted host may
deliberately share one path across projects or choose separate stores. The
Python and Java bindings expose `PermissionStore` with the same explicit
`open/get/put` sequence. A store is used only for explicitly persistent grants
and is protected by the native filesystem security rules of the host OS. It is
revocable host state: the owner may delete it to clear all saved approvals.
Hosts should keep it outside any workspace that the sandbox can write.

For management, `PermissionRequest::grant_id()` yields a stable lowercase
SHA-256 ID. `PermissionStore::list_page` returns bounded `GrantSummary` values
and an opaque cursor; `PermissionStore::revoke` removes one future approval
without changing an already-running sandbox. The CLI, Python, and Java
bindings expose the same page and revoke semantics. Summary values contain
only safe audit metadata, never approved capability payloads or secrets.

## Re-exported API

The root module re-exports the portable public APIs from
[`cageforge-command`](https://docs.rs/cageforge-command/latest/cageforge_command/),
[`cageforge-policy`](https://docs.rs/cageforge-policy/latest/cageforge_policy/),
[`cageforge-policy-compose`](https://docs.rs/cageforge-policy-compose/latest/cageforge_policy_compose/),
[`cageforge-path`](https://docs.rs/cageforge-path/latest/cageforge_path/), and
[`cageforge-backend-api`](https://docs.rs/cageforge-backend-api/latest/cageforge_backend_api/).
The public configuration types from
[`cageforge-network-proxy`](https://docs.rs/cageforge-network-proxy/latest/cageforge_network_proxy/)
are always re-exported; enable `network-runtime` to expose its standalone
gateway and resolver runtime as well. Native backends use that runtime
internally when their effective policy requires routed networking.
The `config` feature also re-exports
[`cageforge-config`](https://docs.rs/cageforge-config/latest/cageforge_config/).
The target OS re-exports that backend's configuration, child, and typed error
types.

`Sandbox` is the common high-level trait for `prepare` and `spawn`.
`SandboxChild` covers the common child lifecycle: standard streams, polling,
waiting, and termination. Native child types and errors remain available when
platform-specific behavior or diagnostics are needed.

With the `config` feature, pass a resolved profile's `source_context()` and
the original native error to
`config_diagnostic_for_runtime_failure`. The facade then combines the
backend-owned error code and field with the TOML path, profile, platform, and
line/column metadata. The returned diagnostic is presentation data; the
original typed error remains available for programmatic handling.

For the shared versioned report without TOML, use
`native_diagnostic_report(&error)`. With a resolved profile, use
`native_diagnostic_report_with_source` to add safe source context. The report
has `render_human()` and `to_json()` methods; neither consumes the original
error. For command, policy and composition failures, import
`BackendDiagnostic` and call `diagnostic_report()` on the typed error.

```rust
use cageforge::{DiagnosticReport, native_diagnostic_report};

fn describe(error: &(dyn std::error::Error + 'static)) -> DiagnosticReport {
    native_diagnostic_report(error)
}
```

For a live JSONL file, open a `TraceJournal` and pass it to
`launch_with_journal(backend.as_ref(), request, &context, Some(journal))`.
Each launch appends events under its own run ID. A successful wait drains the
writer before returning the workload status. To attach a file to an existing
recorder, pass `journal.sink()` to `with_sink` and call `journal.finish()?`
after the last event to check for write errors.

Permission and store errors use `permission_diagnostic_report` and
`store_diagnostic_report`; owner-directory errors use
`owner_directory_diagnostic_report`; host-side preflight access failures use
`PreflightAccessError::diagnostic_report`. `RuntimeInputError` preserves
lexical path, policy-input and composition errors through runtime-input
construction and delegates reports to their owning domains. Unclassified native errors retain
known execution stages and typed host I/O status values without inventing
an authorization cause. `NativeResourceError` identifies a required package
resource by its known basename, without exposing the package's host path.
Gateway-configuration errors use
`gateway_config_diagnostic_report`. `native_diagnostic_report` preserves separately retained execution errors as
ordered related reports. `DiagnosticTraceRecorder` supports
caller-selected bounded lifecycle observations and separate trace sinks,
without changing the operation result. On Windows, the trace can also include file
access events and outbound connection denials from the Security log. For the required audit policies, file settings,
and trace fields, see [Windows diagnostic auditing](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-diagnostic-auditing).

The public API is synchronous. Internal network gateways may use helper
threads or asynchronous tasks. An async application only needs to run the
blocking process operations in its blocking-task facility.

For complete platform-specific behavior and native setup, see the
documentation for [`cageforge-linux`](https://docs.rs/cageforge-linux/latest/cageforge_linux/),
[`cageforge-windows`](https://docs.rs/cageforge-windows/latest/cageforge_windows/),
and [`cageforge-macos`](https://docs.rs/cageforge-macos/latest/cageforge_macos/).
The same guides are available directly in the repository: [Linux README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/README.md),
[Windows README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md),
and [macOS README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/README.md).
