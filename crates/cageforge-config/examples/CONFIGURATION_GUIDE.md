# Configuration guide

The TOML files in this directory describe policy and command intent. They are
not a replacement for native backend setup. The complete integration is:

```text
TOML -> Config::from_file -> resolve profile -> runtime context
     -> compose effective policy -> native backend prepare -> spawn
```

`cageforge-config` validates the document and resolves inheritance. It does
not discover the current directory, choose system paths, or launch a process.
The application or adapter supplies those runtime values.

## Runnable examples

The native smoke profiles are separated by operating system because executable
and filesystem path syntax is not portable:

| Target | Profile | Command |
|---|---|---|
| Linux | [`runnable/linux/smoke.toml`](runnable/linux/smoke.toml) | `/bin/echo` |
| macOS | [`runnable/macos/smoke.toml`](runnable/macos/smoke.toml) | `/bin/echo` |
| Windows | [`runnable/windows/smoke.toml`](runnable/windows/smoke.toml) | `C:\Windows\System32\cmd.exe` |

Run the profile for the host operating system only. Windows paths and
`cmd.exe` are not valid Linux or macOS commands; `/bin/echo` is not a Windows
command. Each restricted smoke profile includes `minimal` read access and a
writable workspace root.

### First launch and local IPC

Declare filesystem and local IPC settings separately. This example selects a
Unix socket on Linux and macOS. On Windows it delegates pipe access to Windows
permissions for the sandbox token.

```toml
[profiles.tool.filesystem]
mode = "restricted"
rules = [
  { target = "minimal", access = "read" },
  { target = "workspace-root", access = "write" },
]

[profiles.tool.network]
mode = "disabled"

[profiles.tool.platforms.linux.local_ipc]
unix_sockets = ["/run/tool/service.sock"]

[profiles.tool.platforms.macos.local_ipc]
unix_sockets = ["/var/run/tool/service.sock"]

[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

On Linux and macOS this profile permits a connection to the listed Unix socket.
IP networking stays disabled, including TCP connections to localhost. On Linux,
the socket must exist in the command’s mounted filesystem, and the kernel must
support Landlock ABI 9 (mainline Linux 7.1 or later). On stock kernels through
7.0, or when Landlock is disabled, preparation rejects an offline command that
requests a socket. A distribution can backport the feature. A plain offline
command without a socket grant works without it. [Linux ABI table](https://man7.org/linux/man-pages/man7/landlock.7.html#VERSIONS)

Use `workspace-root` only when the command actually starts in or writes to the
workspace. Add other filesystem rules explicitly for other inputs or outputs.
In the Windows example the program and its descendants can open any local pipe
permitted by their token and the pipe's security descriptor. A mandatory
strict ceiling prevents this launch. File and TCP permissions apply independently.
This offline Windows profile works without PSEC. For Direct and proxy profiles,
see the [Windows build numbers and required capabilities](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md#windows-builds-for-network-access).

**Unsupported Windows example.** Resolving the following profile for Windows
returns a configuration error at `local_ipc.named_pipes`, before launch:

```toml
[profiles.tool.platforms.windows.local_ipc]
named_pipes = ['\\.\pipe\tool-service']
```

Keep the default `strict` mode if isolation is mandatory. The current native
Windows backend refuses to launch a command that requires strict isolation.

Linux also needs a compatible Bubblewrap and unprivileged namespaces. The
bundled feature supplies the pinned Bubblewrap resource:

```console
cargo run --locked -p cageforge-cli --features linux-bundled-bubblewrap -- run \
  --config crates/cageforge-config/examples/runnable/linux/smoke.toml
```

macOS needs Seatbelt and the native Cageforge helper; the CLI packages the
helper and needs no install command:

```console
cargo run --locked -p cageforge-cli -- \
  run --config crates/cageforge-config/examples/runnable/macos/smoke.toml
```

Windows needs the one-time owner-scoped setup, the two packaged helper
executables, and an administrator-approved UAC operation. Build the CLI and
helpers beside one another, then run the release CLI:

```powershell
cargo build --locked --release -p cageforge-cli
cargo build --locked --release -p cageforge-windows --bins --features bundled-helpers
& target/release/cageforge-cli.exe setup install
& target/release/cageforge-cli.exe run `
  --config crates/cageforge-config/examples/runnable/windows/smoke.toml
```

## The `minimal` selector

`minimal` is a symbolic filesystem target. TOML does not contain a universal
path for it. The runtime context supplies one or more absolute paths, and the
policy must explicitly allow the selector:

```toml
[profiles.smoke.filesystem]
mode = "restricted"
rules = [
  { target = "minimal", access = "read" },
  { target = "workspace-root", access = "write" },
]
```

The CLI, Python and JVM adapters supply the following defaults.

| Platform | Default `minimal` paths | Additional runtime requirements |
| --- | --- | --- |
| Linux | `/usr`, `/bin`, `/lib`, plus `/lib64` when present | Grant other dependencies explicitly, for example a runtime installed under `/opt` or `/nix/store`, or a configuration or certificate file under `/etc`. |
| macOS | `/usr` | A fixed Seatbelt baseline covers system libraries and frameworks. See [macOS executable runtime roots](#macos-executable-runtime-roots) for third-party native runtimes. |
| Windows | The CLI uses `%SystemRoot%\System32`. Python and JVM append `Windows\System32` to their selected root. | For a nonstandard Windows installation, pass the actual System32 path as the binding's `RuntimeContext` minimal path. Grant the installation directory of a separate application explicitly. |

Direct Rust callers supply the paths in `PathResolutionContext`. For example,
a Linux host can supply the CLI defaults:

```rust,no_run
let mut context = PathResolutionContext::new()
    .with_root("/")?
    .with_minimal_path("/usr")?;
for path in cageforge_linux::linux_minimal_runtime_aliases() {
    context = context.with_minimal_path(path)?;
}
```

A `root` rule covers the root supplied by the host. On Unix the adapters
use `/`. On Windows the CLI uses the root of the current working directory.
Python and JVM normally use the parent of `%SystemRoot%`, falling back to the
working-directory root when needed. For a missing library or data file, a rule
for its specific path keeps the rest of that volume outside the grant.

## Additional files and runtime directories

Start with the [smoke profile](README.md) for your OS. Keep its `minimal`
read rule, workspace rules and local IPC settings. Add the relevant overlay
below, replacing `tool` with your profile name and the example path with an
existing path your command needs. If the overlay already has a `rules` array,
append the entry there. A read rule can name a single file or a directory
and its contents. A read rule leaves network and write permissions unchanged.

The [complete policy example](additional-runtime-paths.toml) combines all three
overlays in one file. Each platform selects its own paths.

### Linux configuration file

A tool installed under `/usr` can still need a configuration file under
`/etc`. Grant just that file. The same syntax accepts a specific certificate
bundle or a runtime directory outside the standard loader paths.

```toml
[profiles.tool.platforms.linux.filesystem]
rules = [
  { target = "absolute", path = "/etc/example-tool/tool.conf", access = "read" },
]
```

### macOS native runtime

For a third-party executable or native library outside the system baseline,
grant read access and declare the directory where native code may be mapped.
For a data file, use only the read rule.

```toml
[profiles.tool.platforms.macos.filesystem]
rules = [
  { target = "absolute", path = "/opt/example-tool/runtime", access = "read" },
]

[profiles.tool.platforms.macos.runtime]
executable_roots = ["/opt/example-tool/runtime"]
```

### Windows application directory

A tool installed outside System32 can need its own executable and adjacent
DLLs. This rule grants read access to that installation. If the tool also
reads a settings file under `ProgramData`, add a rule for that file using its
actual absolute path.

```toml
[profiles.tool.platforms.windows.filesystem]
rules = [
  { target = "absolute", path = 'C:\Apps\ExampleTool', access = "read" },
]
```

## macOS executable runtime roots

On macOS, Seatbelt treats reading a runtime directory and mapping a Mach-O
file executable as separate permissions. A native runtime outside the fixed
system baseline therefore needs both declarations:

```toml
[profiles.tool.platforms.macos.filesystem]
rules = [
  { target = "minimal", access = "read" },
  { target = "absolute", path = "/opt/example-runtime", access = "read" },
]

[profiles.tool.platforms.macos.runtime]
executable_roots = ["/opt/example-runtime"]
```

`runtime.executable_roots` accepts existing absolute directories only. The
backend rejects relative paths, parent traversal, missing roots, and symlinked
ancestors before spawning. Each selected root is canonicalized and added only
to Seatbelt's explicit `file-map-executable` allowlist; it does not make the directory
writable and does not make other readable roots executable. Keep the root as
narrow as the runtime layout permits. The complete runnable fixture is
[`runnable/macos/runtime-executable.toml`](runnable/macos/runtime-executable.toml).

The path syntax is checked against the platform named by the overlay, not
against the machine that merely parses the document. A portable TOML file may
therefore contain Linux, macOS, and Windows overlays together; only the
selected platform overlay enters the runtime context. This declaration is
macOS-specific, and Linux or Windows native backends reject an executable-root
context instead of ignoring or widening it.

Linux adds standard executable and loader roots when minimal
defaults are requested, macOS adds its standard runtime/framework rules, and
Windows carries platform defaults as an explicit native input. On Windows,
`%SystemRoot%\\System32` is an existing OS-readable platform root, not a
user-owned ACL target. Cageforge therefore validates it with read access and
leaves its protected system DACL unchanged; workspace and other application
roots still use the handle-pinned ACL transaction. Cageforge keeps the public
TOML schema independent and requires the corresponding symbolic policy rule
before a backend can use any of these paths.

## Paths and selectors

Use `workspace-root` for the declared workspace itself and `workspace` for a
relative path below it. Use `absolute` for a native absolute path, `tmpdir`
for the platform temporary directory, and `slash-tmp` only for a POSIX `/tmp`
mapping. `absolute-glob` and `workspace-glob` are deny patterns.

POSIX examples use `/var/lib/tool` and `/var/tmp/tool/**/*.json`. Windows
examples use drive-qualified paths such as `C:/ProgramData/tool`; forward
slashes avoid TOML escaping and are accepted by the Windows path layer. Do not
copy a Windows absolute path into a Linux/macOS profile or a POSIX `/tmp` rule
into a Windows profile.

`workspace_roots` is a declaration map. Relative entries are resolved by the
adapter against its chosen current directory and then supplied to
`PathResolutionContext`. The config crate never assumes that the process
working directory is the workspace.

## Other profile sections

- `filesystem` selects restricted, unrestricted, or externally owned access;
- `network` selects disabled, direct enabled, or external ownership and can
  restrict domains and Unix sockets;
- `local_ipc` selects Unix-socket paths in the Linux/macOS overlays or the
  named-pipe mode in the Windows overlay;
- `command` contains the executable, argv, working directory, environment,
  stdio, and timeout;
- `command.environment` applies the documented base/filter/set/remove stages;
- `network.gateway` bounds proxy runtime resources independently of domain
  authorization; and
- `inherits` composes named profiles, with semantic child overrides.

### Standard input

To run without host input, add this table to a profile with a command.
Replace `build` with your profile name. See [build.toml](build.toml).

```toml
[profiles.build.command.stdio]
stdin = "null"
```

The command reads EOF, including when you replace its arguments. The CLI
can still ask you to approve the launch. It inherits stdin for all other
settings and always forwards stdout and stderr.

Rust, Python and JVM requests default to null stdin and piped stdout and
stderr. Use `stdin = "pipe"` to send data from the host through a pipe.
Close the pipe to send EOF. Use `stdin = "inherit"` only if the child
can read the host's standard input.

### Preflight approval and the permission request

The TOML controls the policy and approval behavior; it does not contain a
grant. When a resolved profile uses `approval.mode = "preflight"`, the Rust
`cageforge` crate, CLI, Python binding, or Java binding builds a
`PermissionRequest` from the resolved policy and runtime identity. That request
includes the selected `PlatformId`, architecture, executable/tool identity,
config and manifest
digests, resolved native paths, network capabilities, and child-process
capabilities. A trusted host then returns an opaque `PermissionGrant` before
the native backend is launched.

These are three separate artifacts:

1. TOML is the application's policy and profile input.
2. `PermissionRequest` is the typed, temporary description sent to the
   trusted host. `request.json()` in Python or `request.json` in Java is only
   a stable transport representation of that request.
3. `PermissionGrant` is the opaque approval. If its scope is persistent, the
   host stores it in `permissions.json` so an identical future request can be
   approved without asking again. The store is a grant cache, not another
   TOML file and not a source of additional permissions.

For every later launch, the host still resolves the selected TOML profile and
rebuilds the request. The stored grant is reused only when its complete
identity and capability set still match; changing the profile or requested
permissions creates a new request and requires a new approval.

Use [`permission-preflight.toml`](permission-preflight.toml) for one profile
that applies the same policy to all three operating systems while adding a
different native config path for each platform. The platform overlay is chosen
by the typed `PlatformId`; Linux paths are never compared with Windows paths.

Use [`permission-session.toml`](permission-session.toml) when approval should
last only for the current host session. It still requires a trusted approval
before launch, but its `session` persistence must remain in memory and must not
create or update `permissions.json`. Use
[`permission-inheritance.toml`](permission-inheritance.toml) when a shared
approval policy needs a narrower child profile: scalar approval fields merge
field-by-field, and a platform overlay is applied after inheritance. In that
example the Windows overlay disables approval while retaining the inherited
timeout and persistence values for inspection.

The [local IPC example](local-ipc-platforms.toml) demonstrates Unix-socket
rules on Linux and macOS and Windows-managed pipe access on Windows. The
[Windows smoke profile](runnable/windows/smoke.toml) includes a command to run.

Approval is disabled when the `[profiles.<name>.approval]` section is omitted.
`mode = "preflight"` is fail-closed: an absent or late approval denies the
launch. `persistence = "session"` keeps the grant in memory, while
`persistence = "persistent"` allows the trusted host to write it to its
host-owned `permissions.json` store after approval. The store is not policy
input and must not be edited as TOML.

### Requesting additional access for a new sandbox

Permissions are fixed for one sandbox launch. A profile with
`approval.mode = "on-demand"` or `"preflight-and-on-demand"` may create a
typed escalation request when the running tool needs an explicitly declared
resource. The trusted host approves all or a subset of that request, the
current child is stopped, and the host launches a new sandbox with the
expanded immutable policy. The current process is never widened in place.

The TOML still defines the base policy and approval mode. It does not contain
an approval grant or a list of future approvals. Use
[`permission-on-demand.toml`](permission-on-demand.toml) for the smallest
base profile:

```toml
[profiles.tool.approval]
mode = "on-demand"
persistence = "session"
```

From Rust, Python, or Java the host creates an escalation from the active
runtime, sends its structured request to the trusted approver, and relaunches
with the returned `PermissionGrant`. Filesystem read/write and
`map-executable` roots, domains, and typed local-IPC endpoints are supported
when the selected backend can enforce them. Unrestricted sentinels,
deny-only additions, and changing the child-process identity are rejected
with a typed error. A persistent grant is only a cache for the exact expanded
request in `permissions.json`; it is not a second policy file.

The CLI currently exposes the static preflight launch path. Applications that
need an interactive on-demand approval loop use the Rust, Python, or Java host
API and keep the approval UI or broker outside the sandbox library.

If the host does not use dynamic escalation, the equivalent explicit-profile
flow remains available. Command A uses the base profile and command B uses a
separate profile with the additional rule:

```toml
[profiles.base]
workspace_roots = { "." = true }

[profiles.base.approval]
mode = "preflight"
persistence = "session"

[profiles.base.filesystem]
mode = "restricted"
rules = [
  { target = "minimal", access = "read" },
]

[profiles.more]
inherits = ["base"]

[profiles.more.filesystem]
rules = [
  { target = "minimal", access = "read" },
  { target = "absolute", path = "/opt/data", access = "read" },
]
```

The host resolves `base` for A and `more` for B and repeats the same request,
approval, and launch sequence. All three paths use the same TOML and Rust
capability model. A request is structured data, not a command string, and
contains the complete filesystem, network/local-IPC, executable, and identity
information for that launch.

The additional access is therefore granted only to B's new sandbox. A keeps
its original immutable policy. `PermissionStore` can reuse a matching
persistent grant on a later launch, but it never changes a running process.

An omitted filesystem section resolves to an empty restricted policy. An
omitted network section denies networking. A profile without `command` is
valid for a harness that supplies its own typed command or for the CLI when
argv is provided after `--`.

## Rust, CLI, and JVM integration

For Rust, enable `cageforge`'s `config` feature. The `cageforge` crate selects
the native backend from the compilation target; resolve the profile, build the runtime
context, compose an effective policy, and call `native_sandbox().launch` or
the concrete backend's `prepare`/`spawn`.

For the CLI:

```console
cageforge-cli run --config sandbox.toml --profile smoke -- echo ready
cageforge-cli schema > cageforge-schema.json
```

The command after `--` is argv, not shell text. If the profile has a command,
the CLI uses it when no argv follows.

For the JVM binding, `Cageforge.fromTomlFile` and `Cageforge.checkToml` accept
the same profile. `RuntimeContext` supplies the absolute current directory and
an optional custom minimal path. Supplying a runtime path alone is not enough:
the TOML must still contain the `minimal` read rule.

```kotlin
val context = RuntimeContext(workspace.toAbsolutePath(), Path.of("/usr"))
Cageforge.checkToml(Files.readString(configPath), "smoke", context)
Cageforge.fromTomlFile(configPath, "smoke", context).use { sandbox ->
    sandbox.launch(listOf("/bin/echo", "ready")).use { process ->
        check(process.waitFor().exitCode == 0)
    }
}
```

## Validation

The [example catalog](README.md) identifies host requirements and sample paths.
The configuration tests parse every TOML file and resolve the applicable profiles on each host. Native jobs exercise the examples with real processes, temporary workspaces and local services. Windows Server covers offline behavior; Windows 11 ARM64 covers networking with PSEC. Linux exercises the offline socket grant in the ABI 9 guest. The strict Windows target reference is an expected preparation error.

To run the portable configuration checks:

```console
cargo test --locked -p cageforge-config --all-targets
```

For backend requirements and lifecycle behavior, continue to the [`cageforge`
README](https://github.com/m62624/cageforge/blob/main/crates/cageforge/README.md),
[Linux README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/README.md),
[macOS README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/README.md),
[Windows README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md),
or [JVM binding README](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md).
