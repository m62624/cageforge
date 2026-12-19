# Cageforge

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

**[Choose your platform](#choose-your-platform) · [Use it as a library](#start-with-the-cageforge-crate) ·
[Install the CLI](#install-the-command-line-adapter) · [Workspace packages](#workspace-packages) ·
[Isolation model](#isolation-model-and-references) ·
[License](#license)**

## What Cageforge is

Cageforge runs a program and its descendants in a native Linux, macOS, or
Windows sandbox. A policy specifies which files the program can read or
write, which network connections it can make, and which environment it receives.

Use the CLI to run a command from a TOML profile. Applications can use the
same sandbox through Rust, Python, or Java/Kotlin.

## Choose your platform

Start with the host requirements, then run the matching smoke profile from the
repository root. Each profile already declares a command.

| Host | Read first | Profile to try |
| --- | --- | --- |
| Linux | [Bubblewrap and namespace requirements](crates/cageforge-linux/README.md#linux-requirements) | [Linux smoke profile](crates/cageforge-config/examples/runnable/linux/smoke.toml) |
| macOS | [Seatbelt and the launch helper](crates/cageforge-macos/README.md#macos-requirements) | [macOS smoke profile](crates/cageforge-config/examples/runnable/macos/smoke.toml) |
| Windows | [Provision the sandbox](crates/cageforge-cli/README.md#windows-first-time-setup), then check the [local pipe policy](crates/cageforge-windows/README.md#windows-named-pipes) | [Windows smoke profile](crates/cageforge-config/examples/runnable/windows/smoke.toml) |

Install the [CLI](#install-the-command-line-adapter) to try a profile before
embedding it. For example, after Windows setup, run:

```console
cageforge-cli --diagnostic-trace run --config crates/cageforge-config/examples/runnable/windows/smoke.toml
```

On Linux or macOS use the matching profile from the table. Review the preflight
request when prompted. The [configuration guide](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
explains how to adapt the profile for your command.

The smoke profiles give a system command read access to `minimal` and write
access to the workspace. They disable networking. The CLI expands `minimal`
to the following runtime paths.

| Host | What a `minimal` read rule covers in the CLI |
| --- | --- |
| Linux | `/usr`, `/bin`, `/lib`, and `/lib64` when present. |
| macOS | `/usr`. Seatbelt also supplies a fixed baseline for system libraries and frameworks. |
| Windows | `%SystemRoot%\System32`. The smoke profile explicitly lets Windows check local named-pipe permissions. |

For a program installed elsewhere, grant read access to its installation and
required dependencies. On macOS, a third-party native runtime can also require
[`runtime.executable_roots`](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-executable-runtime-roots).
Use `root` only when access across the configured filesystem root is intended.
It can expose unrelated files on the same volume.

See [how to grant an extra file or runtime directory on your OS](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#additional-files-and-runtime-directories).

For application integration, use the [Rust facade](crates/cageforge/README.md),
[Python package](crates/bindings/cageforge-python/README.md), or
[Java/Kotlin binding](crates/bindings/cageforge-java/README.md).
The facade selects the native backend automatically. The three platform guides
above cover host-specific requirements and access controls.

Choose a [TOML example by platform and task](crates/cageforge-config/examples/README.md) for an offline command, a restricted build, local IPC or approval.

## Start with the cageforge crate

Most applications should begin with [`cageforge`](https://crates.io/crates/cageforge).
```toml
[dependencies]
cageforge = "x.y.z"
```

The `cageforge` crate selects `cageforge-linux`, `cageforge-windows`, or
`cageforge-macos` automatically from the compilation target. Add `config` only
when profiles should come from TOML.

On Linux, `linux-bundled-bubblewrap` is an optional alternative when the
application should carry its Bubblewrap resource. It includes Cageforge's
pinned Bubblewrap `v0.13.1` resource; the embedded version is fixed at build
time.

`native_sandbox()` chooses the backend for the current OS, returning
`Box<dyn DynSandbox>`. The command-running part of an
application uses the same API on all three operating systems:

```rust,ignore
let sandbox = cageforge::native_sandbox()?;
let mut child = sandbox.launch(
    cageforge::BackendRequest::new(&command, &effective_policy),
    &context,
)?;
let status = child.wait()?;
```

`command`, `effective_policy`, and `context` come from Cageforge's portable
builders or a resolved TOML profile. Use `native_sandbox_with(config)` for
native configuration and `Arc<dyn DynSandbox>` to share one reusable backend
between threads. Windows provisioning remains an explicit preceding step.
The [`cageforge` README](crates/cageforge/README.md) includes examples and the
concrete `prepare`/`spawn` API.

The execution flow is:

```text
CommandRequest + SandboxPolicy
             │
             ▼
       policy composition
             │
             ▼
   launch(request, context)
       prepare → spawn
             │
             ▼
  one boundary for the command
  and all of its descendants
```

Each `launch` or concrete `spawn` creates an independent sandbox instance. A reusable backend and
policy can prepare several commands, while every instance owns its own native
process boundary, timeout, lifecycle, and network state. If Cargo starts
`rustc`, `build.rs`, or a linker, those descendants remain inside the same
boundary as Cargo.

The `cageforge` crate is synchronous. An application with an async runtime can execute
blocking preparation, spawning, and waiting in its blocking-task facility.

## Install the command-line adapter

Applications can embed the `cageforge` crate directly, or install
`cageforge-cli` when a standalone wrapper is more convenient. The CLI accepts a
TOML profile that names the files, environment, network destinations, and
timeout a program needs, then runs one explicit argv command inside the
matching OS sandbox.

CLI releases are built for Linux, macOS, and Windows on x86_64 and ARM64 on
every tagged release. Choose one installation method; each method installs the
same `cageforge-cli` binary. The release page contains target-labelled
archives, checksums, shell and PowerShell installers, and Windows `.msi`
packages.

### Homebrew (macOS / Linux)

From the [`m62624/homebrew-cageforge`](https://github.com/m62624/homebrew-cageforge)
tap:

```console
$ brew install m62624/cageforge/cageforge-cli
```

### Installer script (no Rust toolchain)

`latest` points to the newest published release:

```console
# Linux / macOS (POSIX sh)
$ curl --proto '=https' --tlsv1.2 -LsSf https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.sh | sh
```

```powershell
# Windows (PowerShell), alternative to the .msi
> powershell -ExecutionPolicy Bypass -c "irm https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.ps1 | iex"
```

### Windows `.msi`

Download `cageforge-cli-*.msi` from the
[Cageforge releases page](https://github.com/m62624/cageforge/releases). Double-click
the installer; Windows registers it for normal upgrades and uninstalls.

### `cargo binstall`

After the first crates.io release, [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall)
can download the prebuilt binary instead of compiling it:

```console
$ cargo binstall cageforge-cli
```

### From source

Source installation requires a Rust toolchain. The native backend is selected
automatically for the target operating system:

```console
# Linux, using a system Bubblewrap
$ cargo install --locked cageforge-cli

# Linux, with the verified embedded Bubblewrap resource
$ cargo install --locked cageforge-cli --no-default-features --features linux-bundled-bubblewrap

# Windows and macOS use the same command on their respective runners.
```

From a local Cageforge checkout, replace the package name with the path:

```console
$ cargo install --path crates/cageforge-cli --locked
```

`linux-bundled-bubblewrap` is the only platform-specific build option: it
embeds the verified Bubblewrap resource in a Linux binary. There is no
unsandboxed fallback on an unsupported target.

### Uninstall

```console
$ cargo uninstall cageforge-cli
```

For Homebrew use `brew uninstall cageforge-cli`. For an MSI, uninstall
`Cageforge CLI` from Windows Installed apps. Shell and PowerShell installers do
not install an uninstaller; remove the installed binary manually from
`~/.cargo/bin/cageforge-cli` on Linux/macOS or
`%USERPROFILE%\.cargo\bin\cageforge-cli.exe` on Windows.

The Linux and macOS release binaries embed their native helper entry points, so
a separate helper executable is not installed. macOS registers an unprivileged
per-launch service and requires no administrative setup. Windows requires the
explicit first-time `cageforge-cli setup install` step described in the
[CLI README](crates/cageforge-cli/README.md#windows-first-time-setup).

For the CLI command reference, see the [`cageforge-cli` README](crates/cageforge-cli/README.md).

## Clone and build in a sandbox

Start in an empty directory dedicated to this build. Keep your copy of
[`build.toml`](crates/cageforge-config/examples/build.toml) outside that directory. The profile
grants write access to the working directory, including Git metadata, and
stores downloaded crates in a separate `.cargo-home` there. Its gateway permits
`github.com:443`, `index.crates.io:443` and `static.crates.io:443`. Edit those
destinations to match the repository and registry you trust. Each entry permits
the whole host on that port, including repositories owned by other users.

Give the profile read access to the installed Git HTTP helper, Rust toolchain
and TLS trust bundle your installation uses. For rustup, use the actual binaries
reported by `rustup which cargo` and `rustup which rustc`. Put the toolchain's
`bin` first on the build PATH or set `RUSTC` to that absolute compiler path in
the command environment. Keep temporary build files under the workspace.
The [platform path examples](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#additional-files-and-runtime-directories)
show the TOML syntax, including executable runtime roots on macOS.

On Windows, use a dedicated directory such as `C:\build-work`. Git for
Windows checks ancestor directories while writing refs, which can fail under a
private user directory such as `%TEMP%`. For a private HTTPS registry,
configure Cargo to trust the certificate authority used by that registry.

With the tools configured, run both commands from the same build directory.
Replace the profile path and repository URL with yours.

```console
$ cageforge-cli run --config ../build.toml -- git clone https://github.com/OWNER/REPO.git checkout
$ cageforge-cli run --config ../build.toml -- cargo build --locked --manifest-path checkout/Cargo.toml
```

On Linux and macOS the profile closes local Unix sockets. On Windows it
delegates AF_UNIX and named-pipe access to Windows permissions. Use it for
workloads permitted to contact local services. The Windows gateway requires
PSEC and the usual first-time backend setup.

## Diagnostics

The CLI emits human-readable errors by default. Select machine-readable JSON
with `--diagnostic-format json`; enable bounded lifecycle observations with
`--diagnostic-trace`. Its human output shows a short stage chain on Cageforge errors.

| Host | What a traced run can show beyond launch stages |
| --- | --- |
| GNU/Linux x86-64 and AArch64 | Supervised file opens and socket calls, their results, and available paths or destinations. |
| macOS | Seatbelt can report file and network denials for the command and its descendants, with targets when disclosed. |
| Windows | Exit status, file paths and open results when Kernel-File is available, and matching Security audit events for file access and blocked outbound connections. |

Use `--diagnostic-trace=full` to show all recorded events, including on success. Use `--diagnostic-file PATH` to keep CLI reports and traces separate from
the program's inherited stdout and stderr. Use `--diagnostic-log PATH` for a live, append-only JSONL file. Configure human terminal colors
with `--color auto|always|never` (default `auto`, honors `NO_COLOR`).
These are global options on Linux, macOS, and Windows.

```console
$ cageforge-cli --diagnostic-format json permissions list --page-size 0
$ cageforge-cli --diagnostic-trace=full schema
$ cageforge-cli --color never --diagnostic-trace=full schema
$ cageforge-cli --diagnostic-trace --diagnostic-format json --diagnostic-file trace.json run --config sandbox.toml -- tool > output.txt 2> errors.txt
```

The Rust facade provides `DiagnosticReport` and caller-owned lifecycle
recording. Python's `CageforgeError.diagnostic_json` and the JVM's
`CageforgeException.getDiagnosticJson()` expose the same report schema when
available. These interfaces preserve the original operation result; an OS
status alone is not evidence of a policy denial. Linux traces can include file opens and socket destinations. macOS can report Seatbelt denials. Windows traces can also report
audited file access and blocked outbound connections for the workload. For setup and an explanation of missing events, see [Windows diagnostic auditing](crates/cageforge-windows/README.md#windows-diagnostic-auditing).

See the [CLI diagnostics guide](crates/cageforge-cli/README.md#diagnostic-reports)
and [structured diagnostics specification](specs/0026-structured-configuration-diagnostics.md).

## Workspace packages

The public Rust entry point is [`cageforge`](crates/cageforge/README.md).
For platform-specific APIs use [`cageforge-linux`](crates/cageforge-linux/README.md),
[`cageforge-macos`](crates/cageforge-macos/README.md), or
[`cageforge-windows`](crates/cageforge-windows/README.md).

<details>
<summary>All workspace packages and their roles</summary>


| Package | Role | Native target or feature |
| --- | --- | --- |
| [`cageforge`](crates/cageforge/README.md) | Unified application-facing crate | Native backend selected from `target_os` |
| [`cageforge-cli`](crates/cageforge-cli/README.md) | Explicit command-line adapter over the `cageforge` crate | Native backend selected from `target_os` |
| [`cageforge-permissions`](crates/cageforge-permissions/README.md) | Typed preflight requests, grants, and host-owned permission store | Portable |
| [`cageforge-java`](crates/bindings/cageforge-java/README.md) | Internal JNI implementation for the JVM binding | Linux, macOS, or Windows |
| [`cageforge-python`](crates/bindings/cageforge-python/README.md) | PyO3 implementation for the Python binding published through maturin | Linux, macOS, or Windows |
| [`cageforge-backend-api`](crates/cageforge-backend-api/README.md) | Capability preflight and backend-bound handoff | Portable |
| [`cageforge-command`](crates/cageforge-command/README.md) | Validated command, environment, stdio, and timeout values | Portable |
| [`cageforge-config`](crates/cageforge-config/README.md) | TOML profiles and inheritance resolution | Portable, optional `cageforge` feature `config` |
| [`cageforge-network-proxy`](crates/cageforge-network-proxy/README.md) | Policy-enforcing HTTP/SOCKS gateway | Portable; runtime feature is optional |
| [`cageforge-path`](crates/cageforge-path/README.md) | Native lexical path identity and containment | Portable |
| [`cageforge-policy`](crates/cageforge-policy/README.md) | Filesystem and network policy model | Portable |
| [`cageforge-policy-compose`](crates/cageforge-policy-compose/README.md) | Requested-policy and ceiling intersection | Portable |
| [`cageforge-linux`](crates/cageforge-linux/README.md) | Linux native process sandbox | Linux |
| [`cageforge-macos`](crates/cageforge-macos/README.md) | macOS native process sandbox | macOS |
| [`cageforge-windows`](crates/cageforge-windows/README.md) | Windows native process sandbox | Windows |
| [`cageforge-bwrap`](crates/cageforge-bwrap/README.md) | Builds and stages the pinned Bubblewrap resource | Linux build/release support |
| `cageforge-upstream-review` | Read-only internal upstream comparison tool | `publish = false` |

</details>

## Policy and command boundaries

Filesystem and network restrictions are explicit. Restricted policies start
from denial and add only validated scopes or destinations. An outer
`PolicyCeiling` can narrow a request further; native lowering consumes the
complete effective result rather than reconstructing a broader request.

Network authorization is bound to the exact resolved `SocketAddr` that a
backend is about to connect to. Filesystem policy is combined with native
symlink, mount, reparse-point, and TOCTOU-safe enforcement by the selected
backend. Unsupported native requirements become typed errors before launch.

Commands launched outside an application’s Cageforge integration are not
automatically sandboxed. A CLI can wrap the `cageforge` crate, for example:

```text
my-tool cargo test --workspace
```

The wrapper constructs a `CommandRequest`, applies its policy, and starts
Cargo through `spawn`.

## Isolation model and references

At runtime, the application supplies the command and policy to `prepare`,
which validates the request and narrows it with the optional safety ceiling.
`spawn` then asks the selected native backend to create the boundary around the
root process and every descendant it creates.

Unlike a virtual machine, Cageforge uses the host kernel rather than booting a
guest operating system. Unlike a Docker container, it starts no container
daemon and builds no image. The library uses the host's process, filesystem,
and network controls, so the host OS and its security configuration remain part
of the trust boundary. A program must be started through Cageforge for the
boundary to apply.

Cageforge's sandbox model was reviewed against the open-source
[Codex](https://github.com/openai/codex) sandbox and the native enforcement
mechanisms described in OpenAI's [Windows sandbox article](https://openai.com/index/building-codex-windows-sandbox/).
The Linux, macOS, and Windows backends implement the model independently for
their respective operating systems. Cageforge has its own public API and does
not expose Codex product protocols or runtime integrations.

| Protection layer | What the sandbox enforces |
| --- | --- |
| Command boundary | One explicitly launched root command and its complete descendant process tree share the selected boundary. |
| Filesystem | The effective policy grants only declared scopes and modes, with native checks for symlinks, mounts, reparse points, and TOCTOU-sensitive operations. |
| Environment | The command receives the validated environment selected for the instance; it cannot use environment changes to widen native permissions. |
| Network | Direct, disabled, and routed access are lowered by the selected backend, with authorization tied to the exact resolved destination where applicable. |
| Local IPC | Linux and macOS accept Unix-socket path rules. Windows rejects strict pipe isolation before launch. An owner can select `os_policy` to delegate pipe access to Windows. |
| Lifecycle | Timeouts and termination apply to the complete process tree, and native resources are released only after the boundary reaches a confirmed terminal state. |
| Descriptors and handles | Only explicitly authorized standard streams and other transport handles cross the launch boundary. |
| Native enforcement | Linux uses namespaces, mounts, seccomp, and Bubblewrap; Windows uses restricted tokens, ACLs, Job Objects, and firewall/WFP; macOS uses Seatbelt profiles and native process controls. |

This is an OS-enforced library boundary, not a promise that every possible
host or application failure is harmless. Its guarantees depend on a correct
host OS, functioning native mechanisms, and a correct Cageforge
implementation.

The TOML examples are in
[`crates/cageforge-config/examples`](crates/cageforge-config/examples/README.md).
The [configuration guide](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
shows which profile to run on Linux, macOS, or Windows and how `minimal` maps
to each native runtime.
The [local IPC example](crates/cageforge-config/examples/local-ipc-platforms.toml)
selects Unix-socket paths on Linux and macOS and `os_policy` on Windows.
See [Windows named pipes](crates/cageforge-windows/README.md#windows-named-pipes)
for the strict default and the effect of delegating access.

The legal and provenance records are maintained in
[`specs/0001-project-charter-and-licensing.md`](specs/0001-project-charter-and-licensing.md),
[`specs/0023-local-ipc-capability.md`](specs/0023-local-ipc-capability.md),
[`specs/0024-macos-executable-runtime-roots.md`](specs/0024-macos-executable-runtime-roots.md),
[`specs/0025-dynamic-permission-escalation.md`](specs/0025-dynamic-permission-escalation.md),
[`specs/0026-structured-configuration-diagnostics.md`](specs/0026-structured-configuration-diagnostics.md),
[`NOTICE`](NOTICE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), and
[`UPSTREAM.md`](UPSTREAM.md).

## License

Cageforge's Rust code is Apache-2.0. The separately maintained Bubblewrap
component retains its LGPL-2.1-or-later license; see the
[`cageforge-bwrap` README](crates/cageforge-bwrap/README.md) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
