# Cageforge

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

**[Choose your platform](#choose-your-platform) · [Use it as a library](#start-with-the-cageforge-crate) ·
[Install the CLI](#install-the-command-line-adapter) · [Workspace packages](#workspace-packages) ·
[Isolation model](#isolation-model-and-references) ·
[License](#license)**

Cageforge runs a program and its descendants in a native Linux, macOS or
Windows sandbox. Choose the files, network destinations and environment
that the program can use. The CLI, Rust, Python and JVM APIs share the same
TOML profiles.

## Start with the cageforge crate

The published facade with `embedded-helpers` includes the launchers for your
platform. Add it with `cargo add cageforge`. The first run prepares a verified
local copy without a network connection. Windows requires explicit
[setup](crates/cageforge-cli/README.md#windows-first-time-setup) and a pipe
policy. This example runs on Linux and macOS.

```rust
use cageforge::{Cageforge, RunError};

fn main() -> Result<(), RunError> {
    let output = Cageforge::command("/bin/echo").arg("hello").output()?;
    assert!(output.status.success());
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}
```

Enable the `config` feature to load TOML profiles.
Keep the default features for a self-contained application. If your installer
already supplies the executables, see [custom directories, downloads and
builds](crates/cageforge/README.md#native-helpers). The published native crates
carry release files. A [source checkout](ci/README.md) needs a separate
preparation step before embedding them.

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

## Build a request

For a host that supplies its own policy, build a request from native arguments. Use a template to keep the original
directory, environment, standard streams and timeout when you change argv.

```rust
use cageforge::{CommandError, CommandRequest};

fn main() -> Result<(), CommandError> {
    let check = CommandRequest::from_argv(["cargo", "check"])?;
    let metadata = check.with_argv(["cargo", "metadata", "--no-deps"])?;
    assert_eq!(metadata.command().args().len(), 2);
    Ok(())
}
```

Try the [profile example](crates/cageforge/examples/profile.rs) in this
checkout. It resolves read-only workspace access and builds a request
without starting the program.

```sh
cargo run --locked -p cageforge --features config --example profile
```

For execution, pass the request and runtime context to `DynSandbox::launch`.
Each child owns a separate boundary. You can reuse one backend across
threads. Run blocking operations on a worker if your application is async.
See the [launch example](crates/cageforge/README.md#unified-execution-api)
and [approval flow](crates/cageforge/README.md#rust-preflight-integration).

## Install the command-line adapter

The [CLI guide](crates/cageforge-cli/README.md#install-the-cli) covers
Homebrew, installers, MSI, Cargo and removal.

```sh
cargo install --locked cageforge-cli
```

Linux prefers compatible system Bubblewrap and carries a verified fallback.
All three platforms include their matching helpers. On Windows complete
[first-time setup](crates/cageforge-cli/README.md#windows-first-time-setup)
before running a command. [Remove setup before uninstalling the CLI](crates/cageforge-cli/README.md#uninstall).

Choose the `cageforge-cli-` archive to run commands. The separate
`cageforge-helpers-` archives are for applications supplying their own
native files. Match the application's exact version and architecture.

Run `cageforge-cli manual` for examples and the requirements for this OS.
The [offline guide](crates/cageforge-cli/README.md#offline-help) shows how to
save a man page or read the text in PowerShell.

## Try a built-in profile

```sh
cageforge-cli doctor
cageforge-cli profile list
cageforge-cli explain --preset read-only -- echo hello
cageforge-cli profile export read-only > sandbox.toml
cageforge-cli explain --config sandbox.toml
```

All four built-ins start offline. With no configuration selected,
`run -- PROGRAM` uses `read-only`. Edit the exported file to
[create profiles for your tools](crates/cageforge-cli/README.md#custom-profiles).
Select a trusted file with `--config` or `CAGEFORGE_CONFIG`.
To [save a copy](crates/cageforge-cli/README.md#save-a-configuration),
use `cageforge-cli profile save sandbox.toml --name work`. Preview it with
`cageforge-cli explain --saved work`.
The [CLI guide](crates/cageforge-cli/README.md#run-without-a-file) shows
path grants, network destinations and Windows IPC options.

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

## Isolation model and references

Only commands started through Cageforge enter a sandbox. The host kernel and
the native controls are part of the trust boundary. The effective policy
combines the request with the host's ceiling. If the OS cannot enforce an
access requirement, launch fails.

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

See the [Linux](specs/0014-linux-backend-implementation.md),
[macOS](specs/0017-macos-backend-implementation.md) and
[Windows](specs/0016-windows-backend-implementation.md) mechanisms.
The [configuration guide](crates/cageforge-config/examples/CONFIGURATION_GUIDE.md)
covers [local IPC](specs/0023-local-ipc-capability.md) and
[macOS runtime roots](specs/0024-macos-executable-runtime-roots.md).
Hosts can also request [additional permissions](specs/0025-dynamic-permission-escalation.md)
and collect [diagnostics](specs/0026-structured-configuration-diagnostics.md).

The [charter](specs/0001-project-charter-and-licensing.md), [NOTICE](NOTICE),
[third-party notices](THIRD_PARTY_NOTICES.md) and [upstream record](UPSTREAM.md)
document the source and license of each component.

## License

Cageforge's Rust code is Apache-2.0. The separately maintained Bubblewrap
component retains its LGPL-2.1-or-later license; see the
[`cageforge-bwrap` README](crates/cageforge-bwrap/README.md) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
