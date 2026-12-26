# Specification 0021: Cageforge Python Binding and Version Contract

Use the [Python binding](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md)
to check a TOML profile with `Cageforge.check_toml`. For preflight, build the final
`session.command(argv).request().build()` and review it before launch.
Use [typed approvals](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#binding-contract)
with `PermissionApprover` and `PermissionScope`. A profile inspection alone
cannot approve an invocation. Close the child before closing the sandbox.

Use `Cageforge.config_toml` for an inline policy. Use `template_toml` for a sample and `profile_description` for its description.
Each path has an explicit access mode. The system list replaces the read-only defaults.
A session can keep one private temporary directory. Each OneShot gets a separate directory.
Resolve file, profile and inline policies through the same Rust validation.

- Build one resource set per wheel target. Keep Linux Bubblewrap in the wheel resource directory, with no second copy in the CPython extension or adapter.
- Release the GIL for blocking calls. Keep errors typed until the detached operation finishes.
- Generate the type stub from the same API that ships in the wheel.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-python/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/lib.rs) | Module and runtime |
| [`__init__.py`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/python/cageforge/__init__.py) | Public imports and host approval |
| [`cageforge-python/session.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/session.rs) | Session and OneShot commands |
| [`cageforge-python/access.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/access.rs) | Command and session approvals |
| [`cageforge-python/grants.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/grants.rs) | Permission objects |
| [`cageforge-python/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/error.rs) | Exception mapping |
| [`cageforge-python/process.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/process.rs) | Operations and close |
| [`cageforge-python/setup.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/setup.rs) | Windows setup |
| [`cageforge-python/bin/stub_gen.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/bin/stub_gen.rs) | Type stub generation |

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## Interpreter and ABI contract

The package metadata declares `requires-python = ">=3.10"`. This is the
minimum supported interpreter for the public package and the lower bound used
by PyO3's stable `abi3-py310` extension ABI.

The release matrix produces two wheel forms for every supported operating
system and architecture:

| Wheel form | Supported interpreter contract | Purpose |
| --- | --- | --- |
| `abi3` | CPython 3.10 and newer | Stable limited-API wheel for ordinary CPython releases |
| `cp314t` | Free-threaded CPython 3.14t | Native free-threaded build without the GIL |

The free-threaded wheel is built from an explicitly installed CPython 3.14t
of the matrix architecture. It is not inferred from the runner's default
interpreter. A free-threaded build must not be presented as evidence that the
ordinary ABI3 wheel has no GIL; they are separate interpreter/ABI artifacts.

The binding must release the GIL around blocking native waits, process
termination, and standard-stream I/O. The native Rust implementation must
not retain a Python callback, Python lock, or GIL while waiting for a child,
performing blocking I/O, or entering another foreign-language boundary.

## Version source and package identity

The Cargo workspace version is the single release version for
`cageforge-python`. `Cargo.toml` uses `version.workspace = true`, while
`pyproject.toml` declares a dynamic Python version so maturin reads the same
Cargo package version. The Python project name and import package are both
`cageforge`; the internal Cargo package remains `cageforge-python`.

The release workflow builds the sdist and all wheels from the tested release
tag. It must reject a missing or inconsistent version rather than introducing
a Python-only fallback. The wheel and sdist metadata therefore identify the
same version as the workspace release.

## Native resource layout

Each wheel contains exactly one target-specific resource directory:

```text
cageforge/native/<os>-<architecture>/
```

Linux resources contain the JNI-independent Python extension, the Linux
helper, the reviewed Bubblewrap executable, its SHA-256 manifest, and the
Bubblewrap license notice. macOS resources contain the extension and Seatbelt
helper. Windows resources contain the extension and the owner-scoped setup
and command-runner helpers. A wheel must not contain resources for another
target or an accidental nested `native/native` directory.

The source distribution contains source, metadata, generated stubs, and
license/attribution files but no target-specific native resources. A clean
machine builds or installs the native artifact from the declared package
inputs; it does not depend on a development checkout's resource path.

## Public error and lifecycle contract

`WindowsSetup.status(backend="auto", uses_proxy=False)` returns a read-only
`WindowsSetupStatus`. Use `state` for `missing`, `stale` or `ready`. Only a
ready installation lists verified `installed_backends`. A stale installation
reports `stale_reason` as `version`, `owner` or `account_identity`.

`selected_backend` is the result of native selection. Set `uses_proxy=True`
only for Proxy. ACL always sets `requires_setup`. MXC sets it only for Proxy.
`install_target` is `acl` or `mxc` when the required component is missing.
It is `None` for stale state, an installed component or a mode that needs
no setup. Read `hint` for the next step if setup is stale. Selection and verification
errors raise `CageforgeWindowsSetupError`. Only an explicit install can request UAC.

Use `WindowsSetup.stats()` to get the database size, object count, unassigned
flag and project list. Each project has an ID, root path and profile count.
Preview ACL cleanup with `WindowsSetup.prune(project=project_id, dry_run=True)`
or `WindowsSetup.prune(all=True, dry_run=True)`. A preview changes no permissions.

For stale state, `verify()` and initialization errors carry the same hint in
the message and the JSON report. Only a version mismatch suggests an explicit
update. For an owner or account mismatch, check the identities first.
`WindowsSetup.verify()` can recover interrupted updates and reports a missing
installation without creating one.

Expected failures are exposed through the structured `CageforgeError`
hierarchy: configuration, initialization, launch, permission, process,
stream, Windows setup, and unsupported-platform failures retain stable Python
exception categories. A Rust panic must never cross the PyO3 boundary.
The optional `CageforgeError.diagnostic_json` attribute exposes the complete
versioned Rust report when supplied, while retaining existing exception
classes and legacy fields. Its schema and safe human rendering follow
[Specification 0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md).

`PermissionRequest`, `PermissionGrant`, and `PermissionStore` preserve the
same identity, grant, persistence, and closed-handle semantics as the Rust
facade. `SandboxProcess` owns the native child boundary and exposes Pythonic
wait, status, termination, and stream operations; blocking methods release
the GIL. Async waiting delegates to a worker without polling from the Python
event loop, and cancellation terminates the native boundary.

Both the profile command and an explicit argv keep the resolved stream
modes. With `stdin = "null"`, the child reads EOF and `has_stdin()` returns
`False`. Only `pipe` creates a host stream for the binding.

`SandboxProcess.warnings` exposes the ordered preparation warnings for a
successful launch, each with a stable `code` and a human-readable `message`.

For an unsupported [Windows pipe policy](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy), `CageforgeLaunchError` exposes `code`, `category` and `hint`.

Local IPC follows the shared contract in Specification 0023. Python receives
validated endpoint objects and the same platform-overlay behavior as Rust:
absolute Unix-socket paths on Linux/macOS and the pipe mode on Windows.
An explicit `named_pipes` list raises a configuration error when resolving for Windows.
Unsupported endpoint kinds and native setup failures use stable exception
categories before child creation; Python does not encode transports as an
unvalidated string or widen a denied network policy.

## Close ordering

Reject new operations when close starts. Terminate through
[SharedChild](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md), wait for active operations and release detached pipes
before notifying other callers. A write that finishes after `close_stdin`
cannot restore its pipe. Preserve the primary error and attach any separate
close error as a related report.

## Validation contract

Every target row runs Rust formatting, Clippy, stub generation, strict mypy,
Ruff, and Python tests. macOS and Windows rows execute native smoke tests
with the resources staged for that exact runner. Linux additionally passes
the tested wheel through the disposable QEMU/KVM consumer suite. Release
validation audits wheel members, target isolation, ABI tags, license files,
and the sdist member set before trusted PyPI publication. The configuration
crate and each target-specific native crate check the checked-in TOML examples
through the Rust API; binding consumer tests validate the packaged foreign-
language surface without adding a separate CLI runnable-smoke step.

The generated `_cageforge.pyi` file is a checked-in release artifact. Any
public binding change must regenerate it and fail CI if the committed stub is
out of date. Compare the stub with the loaded extension using `mypy.stubtest`.
Check that the package exports all public extension names.

## Native helper distribution

Stage the verified native set for the wheel target and keep executable
permissions on Unix. The Python extension uses its packaged resources.
No external CLI or runtime download is required.
See the [resource lifecycle](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).

## Session lifecycle

Use `with sandbox.start() as session` for repeated calls to `session.launch()`.
Use `sandbox.one_shot()` for one independent launch. A file profile uses
its parent as the path base unless you supply `RuntimeContext`. Inline TOML
uses the process directory. [System paths](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#resolve-a-profile)
and project grants are separate.

Use `session.request().path(path, Access.READ).build()` for a session change.
Pass the confirmed `SessionGrant` to `session.extend`. A running service and
its future children keep their original access. Restart the service from
the updated session when safe. A `LaunchGrant` applies to one invocation.
Pass it to `run` for bounded output or `spawn` for a process with streams.
The optional `reason` can contain at most 160 Unicode characters.

Use `is_idle()` or `wait_idle(timeout_ms)` to check for idle.
Timed close stops admission. A timeout allows another close or shutdown.
Shutdown releases the GIL during native work.

On Windows, inspect `WindowsSetup.stats()` and preview cleanup with
`WindowsSetup.prune(project=id, dry_run=True)`. Select `all=True` for all projects.
