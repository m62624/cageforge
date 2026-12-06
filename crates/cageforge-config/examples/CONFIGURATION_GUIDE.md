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

The first launch must declare the ordinary command resources and the IPC
resource independently. A local-IPC entry only authorizes the named endpoint;
it does not authorize the executable's runtime files, the working directory,
or network access. A minimal restricted profile therefore normally looks like
this:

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
named_pipes = ['\\.\pipe\tool-service']
```

Use `workspace-root` only when the command actually starts in or writes to the
workspace. Add other filesystem rules explicitly for other inputs or outputs.
The platform overlay changes only the native endpoint spelling: Linux and
macOS use absolute Unix-socket paths, while Windows uses the local named-pipe
namespace. An IPC rule never enables TCP loopback or unrelated local IPC.

The Windows backend returns `windows_unsupported_capability` before starting a command with this strict profile. For an owner-approved command that can use the existing Windows pipe permissions, replace the entire Windows `local_ipc` table above with:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

The program and its descendants can then use any local named pipe accessible to their sandbox token. File and network restrictions still apply. A mandatory strict ceiling blocks this launch. The CLI, Rust, Python and JVM APIs share the same profile.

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

The meaning on each platform is:

| Platform | Paths supplied by the built-in adapters | Why `minimal` matters |
|---|---|---|
| Linux | `/usr`, `/bin`, `/lib`, and `/lib64` | Bubblewrap starts from a fresh root. Without `minimal` or readable `root`, the executable or its ELF loader is absent. |
| macOS | `/usr` by default; Seatbelt also has an explicit standard-runtime baseline | A simple system command can use the fixed baseline, but `minimal` keeps the platform-runtime dependency explicit and portable. It does not grant the workspace or arbitrary host paths. |
| Windows | The absolute `SystemRoot` value plus `SystemRoot\\System32` | `minimal` is the narrow platform-runtime read base for system executables. The native backend validates this protected OS directory for read/execute access but does not try to rewrite its DACL; ACL mutation remains limited to application-owned policy roots. |

The CLI and JVM binding populate these paths automatically. A direct Rust
backend caller must provide the paths for the target OS explicitly. This is a
Linux example; use `/usr` plus the Seatbelt runtime paths on macOS, and the
drive-qualified system root plus `Windows\\System32` on Windows:

```rust,no_run
let context = PathResolutionContext::new()
    .with_root(PathBuf::from("/"))?
    .with_minimal_path(PathBuf::from("/usr"))?
    .with_minimal_path(PathBuf::from("/bin"))?
    .with_minimal_path(PathBuf::from("/lib"))?
    .with_minimal_path(PathBuf::from("/lib64"))?;
```

Use `root` only when the command needs the entire supplied system root. It is
broader than `minimal`; neither selector is inferred from the TOML text.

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

This follows the same platform-default principle reviewed in the local Codex
baseline: Linux adds standard executable and loader roots when minimal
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
- `local_ipc` declares typed platform endpoints: absolute Unix sockets under
  the Linux/macOS overlays and local `\\.\pipe\name` named pipes under the
  Windows overlay;
- `command` contains the executable, argv, working directory, environment,
  stdio, and timeout;
- `command.environment` applies the documented base/filter/set/remove stages;
- `network.gateway` bounds proxy runtime resources independently of domain
  authorization; and
- `inherits` composes named profiles, with semantic child overrides.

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

For Local IPC, use [`local-ipc-platforms.toml`](local-ipc-platforms.toml).
Linux and macOS retain the existing Unix-socket enforcement. Windows validates
named-pipe names and enforces the exact local endpoint through the Windows
native boundary. A Unix socket requested on Windows remains a typed
unsupported-capability error; the request is never converted to TCP or
launched without the requested boundary.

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

The configuration test suite parses every checked-in `.toml` fixture. Each
target-specific native crate also loads the fixtures through the Rust API and
resolves host-compatible profiles on its matching Linux, macOS, or Windows
runner. Its native backend test launches the matching `runnable/*/smoke.toml`
profile through `Config`, policy composition, and the backend API, then checks
the command output. The files under `runnable/` remain copyable platform-
specific launch examples, but CI does not invoke them through a separate CLI
smoke step. The remaining fixtures are deliberately parse-and-resolve examples because they
describe policy, inheritance, platform syntax, or an external service rather
than one universally runnable command. Run the portable fixture check locally:

```console
cargo test --locked -p cageforge-config --all-targets
```

For backend requirements and lifecycle behavior, continue to the [`cageforge`
README](https://github.com/m62624/cageforge/blob/main/crates/cageforge/README.md),
[Linux README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/README.md),
[macOS README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/README.md),
[Windows README](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md),
or [JVM binding README](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md).
