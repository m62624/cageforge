# Specification 0021: Cageforge Python Binding and Version Contract

Use the [Python binding](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md)
to check a TOML profile with `Cageforge.check_toml` or `check_toml_file`.
Neither check prepares helpers or launches a process. For preflight, build the final
`session.command(argv).request().build()` and review it before launch.
Use [typed approvals](0025-dynamic-permission-escalation.md#binding-contract)
with `PermissionApprover` and `PermissionScope`. A profile inspection alone
cannot approve an invocation. Close the child before closing the sandbox.
Keep saved approvals in a [host-owned directory](0022-permission-store-management.md#host-owned-directories).
Use `PermissionStore` to [list or revoke grants](0022-permission-store-management.md#listing-and-revocation).

Use `help(cageforge.Session)` in the installed package for the session methods.
See the [native type hints](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/python/cageforge/_cageforge.pyi)
and [Python wrappers](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/python/cageforge/__init__.py)
for signatures and return types.

See [profile limits](#policies-and-owner-limits), [session lifecycle](#session-lifecycle)
and [errors](#public-error-and-lifecycle-contract).

Use `Cageforge.builder()` for a simple policy and `Cageforge.config_toml` to
export an offline profile. To start from a [shared TOML example](0009-config-model.md#shared-toml-examples),
call `Cageforge.template_names()` for a fresh `list[str]` in catalog order.
Pass a name to `Cageforge.template_toml(name)` and inspect the document with
`profile_description`. An unknown name raises `CageforgeConfigurationError`.

Each path has an explicit access mode. The system list replaces the read-only defaults.
With private temp enabled, ordinary commands share a directory until `apply`
changes the session policy. New commands then use a new directory.
Each OneShot gets its own directory.
Resolve file, profile and inline policies through the same Rust validation.

- Build one resource set per wheel target. Keep Linux Bubblewrap in the wheel resource directory, with no second copy in the CPython extension or adapter.
- Release the GIL for blocking calls. Keep errors typed until the detached operation finishes.
- Generate the type stub from the same API that ships in the wheel.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-python/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/lib.rs) | Module and runtime |
| [`__init__.py`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/python/cageforge/__init__.py) | Public imports and host approval |
| [`cageforge-python/session.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/session.rs) | Session and OneShot commands |
| [`cageforge-python/request.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/request.rs) | Reusable command descriptions and argument selection |
| [`cageforge-python/review.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/review.rs) | Read-only owner and gateway settings |
| [`cageforge-python/command.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/command.rs) | Command settings, direct launch and capture |
| [`cageforge-python/policy.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/policy.rs) | Policy builders and owner limits |
| [`cageforge-python/options.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/options.rs) | Typed options and exact integer conversion |
| [`cageforge-python/helpers.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/helpers.rs) | Verified helper selection |
| [`cageforge-python/access.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/access.rs) | Command and session approvals |
| [`cageforge-python/grants.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/grants.rs) | Permission objects |
| [`cageforge-python/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/error.rs) | Exception mapping |
| [`cageforge-python/process.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/process.rs) | Operations and close |
| [`cageforge-python/setup.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/setup.rs) | Windows setup |
| [`cageforge-python/bin/stub_gen.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/src/bin/stub_gen.rs) | Type stub generation |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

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

The [shared adapter](0018-cageforge-facade.md#managed-applications) owns
profile serialization, request lifetimes and single-use grants. Cargo links
`cageforge-bindings-core` into the native library. It has no separate
distribution or runtime dependency.

The release workflow builds the sdist and all wheels from the exact candidate
commit that receives the final tag after validation. Reject a missing or
inconsistent version. The wheel and sdist metadata therefore identify the
same version as the workspace release.

## Native resource layout

Each wheel installs one `cageforge._cageforge` extension for its Python ABI.
Maturin places it next to `__init__.py`. Do not copy a second build of the
library into the helper directory.

```text
cageforge/native/<os>-<architecture>/
```

The directory contains helpers for one target. Linux includes the Linux
helper, Bubblewrap, its SHA-256 manifest and its license. macOS includes
the Seatbelt helper. Windows includes the setup and command-runner helpers.

The source distribution contains source, metadata, generated stubs, and
license/attribution files but no target-specific native resources. A clean
machine builds or installs the native artifact from the declared package
inputs; it does not depend on a development checkout's resource path.

## Public error and lifecycle contract

`WindowsSetup.status(backend="auto", uses_proxy=False)` returns a read-only
`WindowsSetupStatus`. Use `state` for `missing`, `stale` or `ready`. Only a
ready installation lists verified `installed_backends`. A stale installation
reports `stale_reason` as `version`, `owner`, `account_identity` or
[`legacy_acl`](0016-windows-backend-implementation.md#upgrade-an-older-acl-installation).
Read `hint` before deciding to keep ACL or switch to MXC.

`selected_backend` is the result of native selection. Set `uses_proxy=True`
only for Proxy. ACL always sets `requires_setup`. MXC sets it only for Proxy.
`install_target` is `acl` or `mxc` when the required component is missing.
It is `None` for stale state, an installed component or a mode that needs
no setup. Read `hint` for the next step if setup is stale. Selection and verification
errors raise `CageforgeWindowsSetupError`. Both install and uninstall can request UAC.

For [automatic cleanup](0016-windows-backend-implementation.md#automatic-acl-maintenance),
call `WindowsSetup.maintenance()` on an ACL or Both installation. This read
returns a `WindowsMaintenanceStatus` with the file `path`, `settings`,
`uses_defaults`, `issue`, `last_cleanup_unix_seconds` and `deferred_records`.
A missing file uses built-in values. If `issue` is present, cleanup pauses.
Review the file before saving. The last cleanup time is `None` until the first cleanup.

Each method on `WindowsMaintenanceSettings` returns a new copy. Use
`with_enabled`, `with_check_interval_hours`, `with_unused_days`, `with_max_database_mib`,
`with_target_database_mib` and `with_idle_seconds`. Pass the copy to
`WindowsSetup.update_maintenance(settings)` to save it for all apps using
that installation. The result is the new snapshot. The native backend
checks the settings and revision together. A stale edit raises
`CageforgeWindowsSetupError` with code `windows_setup_maintenance_conflict`.
Read the latest snapshot and review the change before retrying.
Other platforms raise `UnsupportedPlatformError` for Windows setup operations.

`WindowsSetup.stats()` returns `WindowsSetupStats`. Read `database_bytes`,
`objects`, `unassigned` and `projects`. Each `WindowsProject` has an `id`,
a display path `root` and a count of `profiles`. Use the ID for cleanup.
Preview with `WindowsSetup.prune(project=project.id, dry_run=True)` or
`WindowsSetup.prune(all=True, dry_run=True)`. The `WindowsPruneReport`
counts objects eligible for restoration in `restored` and those still used
by other policies in `shared`. A preview changes no permissions.

Exit the runtime and session context managers before uninstalling.
Closed sessions and consumed launch requests release their native resources
even if the application keeps the objects for review.

`WindowsSetup.uninstall()` removes all installed backends and returns a
`WindowsUninstallReport`. Its `restored` and `unresolved` fields count
resolved and pending records. A removal failure raises `CageforgeWindowsSetupError`.

`WindowsSetup.prune_recovery()` retries [saved records](0016-windows-backend-implementation.md#saved-recovery-records)
even if setup is `missing`. It keeps any new installation. Use `dry_run=True`
to preview either action. Use `discard=True` to permanently delete the
records without restoring permissions.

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
versioned Rust report when supplied. The exception's `code` and `category`
match that report. Read `stage`, `field` and `hint` directly when present.
The schema and safe human rendering follow
[Specification 0026](0026-structured-configuration-diagnostics.md).

`PermissionRequest`, `PermissionGrant`, and `PermissionStore` preserve the
same identity, grant, persistence, and closed-handle semantics as the Rust
facade. `SandboxProcess` owns the native child boundary and exposes Pythonic
wait, status, termination, and stream operations; blocking methods release
the GIL. Async waiting delegates to a worker without polling from the Python
event loop. Cancellation submits `kill()` to an independent worker even if
all threads in the default executor are blocked in `wait()`. It propagates
`CancelledError` after the stop attempt.

For a profile review, `Cageforge.permission_request(..., ceiling=owner)`
applies any independent owner limits before producing the request. Use
`architecture()`, `manifest_digest()` and `config_digest()` to inspect its
identity. All TOML loaders normalize CRLF and CR to LF. The default config
digest uses this normalized text. Explicit digests are preserved.
Two `GrantId` values with the same bytes compare equal and share a hash.

Use `grant.approved()` for the capabilities the owner selected, which can be a
subset of the request. `grant.matches(request)` checks identity and that subset.
Check expiration separately with `grant.is_valid_at(unix_seconds)`.
`issued_at()` and `expires_at()` use Unix seconds. A profile grant alone
cannot launch a process.

Both the profile command and an explicit argv keep the resolved stream
modes. With `stdin = "null"`, the child reads EOF and `has_stdin()` returns
`False`. Only `pipe` creates a host stream for the binding.

`SandboxProcess.warnings` exposes the ordered preparation warnings for a
successful launch, each with a stable `code` and a human-readable `message`.

For an unsupported [Windows pipe policy](0023-local-ipc-capability.md#windows-command-policy), `CageforgeLaunchError` exposes `code`, `category` and `hint`.

Local IPC follows the shared contract in Specification 0023. Python receives
validated endpoint objects and the same platform-overlay behavior as Rust:
absolute Unix-socket paths on Linux/macOS and the pipe mode on Windows.
An explicit `named_pipes` list raises a configuration error when resolving for Windows.
Unsupported endpoint kinds and native setup failures use stable exception
categories before child creation; Python does not encode transports as an
unvalidated string or widen a denied network policy.

## Close ordering

Reject new operations when close starts. Terminate through
[SharedChild](0011-backend-api-contract.md), wait for active operations and release detached pipes
before notifying other callers. A write that finishes after `close_stdin`
cannot restore its pipe. Preserve the primary error and attach any separate
close error as a related report.

## Validation contract

Install the standard and free-threaded wheels in clean interpreter
environments on Linux, macOS and Windows. Check the ABI tag, installed
extension bytes, typed package files, imports, call signatures, properties
and enum members. The free-threaded interpreter must keep the GIL disabled
after import. Test the source distribution independently. It must not
inherit the previous wheel's helper pins from the Cargo cache.

Check the combined Python and generated PyO3 declarations against the
operation inventory. Regenerate the checked-in `_cageforge.pyi` with
`stub_gen` and reject a stale stub. Compare the stub with the installed
extension using `mypy.stubtest`. Run strict mypy and Ruff on the package,
examples and tests. Check Rust formatting and Clippy.

Exercise every executable README example and example script with the
installed wheel. Run native consumers for both variants on macOS and
Windows and the standard wheel in the disposable Linux QEMU guest.
Associate each report with its source revision, actual backend, wheel
digest and fixture digests. Check native resource bytes, license files
and the source distribution member set before publication.

## Native helper distribution

Stage the verified native set for the wheel target and keep executable
permissions on Unix. The default backend verifies the complete set against
the release hashes compiled into the extension. `Cageforge.packaged_helpers()`
lets the application perform that check before creating the backend. The wheel directory and helpers
may belong to the current user or the system installer. On Windows this means
the built-in Administrators group. On Linux and macOS it means root.
The [package checks](0027-native-helper-distribution.md#installed-packages)
apply again when the host verifies or reads a selected helper.
An unsafe path raises `CageforgeInitializationError` with code
`helper_unsafe_path`. Read `hint` for platform-specific installation advice.
When available, the first cause in `diagnostic_json` distinguishes
`owner_directory_owner_mismatch` from `owner_directory_excess_access`.
When `CAGEFORGE_NATIVE_DIR` is set, both `packaged_helpers()` and backend
creation use `Cageforge.helpers().directory(path).resolve()`. Apply the
managed directory checks even if the path points into the wheel.
On Linux, require the [three helper files](0027-native-helper-distribution.md#linux-helper-directory).
Check `bubblewrap-COPYING` only as part of the wheel.
An explicit `helpers` argument takes precedence over both sources. Failed
verification stops the operation without selecting a different set.

Pass the same `helpers=pair` to `WindowsSetup.install`, `status`, `verify`,
`maintenance`, `update_maintenance`, `stats`, `prune` and `uninstall` when
using a custom Windows build. `prune_recovery` operates on recovery data
even if setup and its binaries are gone. Only setup operations that change
the protected installation can request elevation.

`Cageforge.helpers()` manages an independent directory. Inspection,
resolution and verification do not download binaries or build from source.
Only explicit `download()` and `build_from_source()` calls perform those
operations. Pass a verified selection as `helpers` to a loader or use the
builder's `helpers` method. No external CLI or runtime download is required.
See the [resource lifecycle](0027-native-helper-distribution.md).

## Policies and owner limits

`SandboxBuilder.linux_gui(LinuxGuiMode.AUTO)` allows a
[private display per command](0014-linux-backend-implementation.md#private-display-boundary).
Choose `WAYLAND` or `X11` to limit the client protocol. The default is
`DISABLED`. A display requires offline or proxied networking without external IPC.
`Cageforge.config_toml(linux_gui=...)` writes an enabled mode to
`[profiles.default.platforms.linux.gui]`. Other platforms ignore this section
when loading TOML. A builder with an explicit enabled mode raises
`UnsupportedPlatformError` at `build()` outside Linux.

Read the effective mode from `Cageforge.linux_gui`, `Session.linux_gui`,
`PermissionRequest.linux_gui()` or `PolicyReview.linux_gui`. Review JSON
includes the enabled mode and allowed protocols. The host sets the mode
before launch and `apply()` cannot change it.
[Stored approvals](0022-permission-store-management.md#stable-identities)
bind the mode to the request.

Start a policy with `Cageforge.builder(context=None)`. Use `path` for one path
or `paths` for a collection. Supply `Access.READ`, `READ_WRITE` or `DENY`.
Each `net(domain, access)` needs a `DomainAccess.ALLOW` or `DENY`.
Use a host, IP or [CIDR prefix](0006-policy-model.md#cidr-network-rules)
with an optional port or range, for example `192.168.0.0/24:443`. Use
the same syntax with `PolicyCeiling.builder()` and `session.request()`.
The whole request must fit each ceiling. Wildcards are static rules only.
See `Cageforge.template_toml("network-cidr")` for a single-host exception.

The [session example](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/examples/permissions.py)
approves, closes and reopens a subnet. Inspect `request.changes().domains`
for the actual additions and revocations. A subnet can split into smaller
ranges. In `request.review_json()`, `network_request` shows the original
selectors and `dns_reopened` lists the lifted CIDR denials for DNS answers.
These fields are omitted when empty.

On the sandbox builder, `offline()` clears earlier destinations. A later
`net` starts a fresh list. Use `current_dir(path)` and `env(name, value)`
for child defaults without changing the path base or adding permissions.
The last `system` or `system_paths` selection wins on either builder.
Windows named pipes and Unix sockets require separate decisions. Use `approval(mode)` to enable approval.
The default is disabled, with a 10000 ms deadline, denial on timeout and
session persistence. Use `ApprovalPersistence` to cap how long the host
can remember decisions. Use `PermissionScope` for a particular grant.

For a command or session change, the approval deadline starts after the
first target fingerprint. Building the rest of the request, reviewing it
and rechecking the target before approval all count toward the deadline.
A grant expiry limits when an approved decision can be used.

Use `PolicyCeiling.builder()` for a simple maximum or load a named maximum
with `PolicyCeiling.from_toml` or `from_toml_file`. The trusted host supplies
this immutable object to `builder.ceiling(limits)` or the loaders' `ceiling`
parameter. Each sandbox preserves all restrictions in its profile and its
owner's limits. An owner limit alone grants no access.
An explicit `paths([], Access.READ)` closes the owner's path list.
Omitting all filesystem settings leaves that area unconstrained.
A ceiling cannot combine `offline()` and `net()` in either order.

Repeated `builder.ceiling(limit)` calls and `first.intersect(second)` keep
all declarations. Read `limits.layers` in declaration order and
`limits.workspace_roots` for the combined roots. A layer's `source` identifies
its name, base directory and which areas the owner specified. Check those
flags before interpreting its path, network, IPC, temporary directory or
environment settings. Layer snapshots omit environment values.

`sandbox.gateway` and `session.gateway` report the effective gateway settings
from the [network profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml).
Timeouts are in milliseconds. A `relay_byte_limit` of `None` leaves each
HTTP exchange or tunnel unlimited by that setting. To change gateway
settings, open a new sandbox with the updated profile.

For [profile selection](0009-config-model.md#choosing-a-profile), an omitted
name, `None` or `""` selects `default_profile`. An explicit name takes
precedence. For example, `Cageforge.check_toml_file(file, "reader")` uses
the file's absolute parent. The equivalent string call is
`Cageforge.check_toml(text, "reader", RuntimeContext(file.absolute().parent))`.
Neither validation nor permission review starts a session.

A supplied context overrides the document directory for just that input.
`RuntimeContext()` captures the working directory when created. Without
context, a string with relative rules raises `CageforgeConfigurationError`
with code `config_missing_base`. A self-contained profile may use the
current directory. A builder captures its base once. The base, command
arguments, environment variables and working directories grant no access.

### Shared proxy limits

Pass `NetworkLimits(bytes=104857600, connections=4)` to the sandbox or
ceiling builder's `network_limits` method. This limits a session to 100 MiB
of proxy payload and four open connections. It grants no destinations.
Read the effective limits from `sandbox.network_limits` or
`session.network_limits`. An owner's `network_limits` combines the lowest
maximum for each field. Inspect `layer.network_limits` for each declaration.

Use positive integers up to `2**64 - 1` bytes and `2**32 - 1` connections,
or `None` to leave a field unrestricted. Direct TOML input, owner ceilings
and session requests support this full range. The sandbox builder
serializes its initial byte limit as a signed TOML integer, so values
above `2**63 - 1` raise `CageforgeConfigurationError` on `build()`.
A session must start offline or with a proxy to support these limits.

Only a session can request a change. Build
`session.request().network_limits(new_limits).build()`. This replaces
both fields, so copy any value to keep from `session.network_limits`.
The owner can block an increase or removal before approval. Compare
`current_network_limits()` with `proposed_network_limits()` on the request.
`changes().network_limits` gives the `before` and `after` values or `None`
if unchanged.

`session.network_usage` snapshots the cumulative payload bytes and current
connections. Applying a grant preserves this usage. A lower cap affects
the next payload chunk and new connections. Existing connections can
finish within the remaining byte allowance. Running commands keep their
original maximum after a raise. Each session and OneShot starts with
independent counters. See [how the proxy counts usage](0013-network-proxy.md#session-limits).

## Session lifecycle

Use `with sandbox.start() as session` for repeated calls. Use
`sandbox.one_shot()` for one independent launch. A command from either
source accepts the same options. Keep each OneShot single-use across
references, request builders, failed starts and concurrent calls.

An ordinary command builder uses the session policy in effect at launch
or when preparing a review. A request already built before `apply()`
and any grant for that request stay bound to the old policy. Rebuild
the request and review it again.

Use `command()` for the profile command. Use `command(argv)` to replace
its executable and arguments while keeping its other settings. An explicit
empty list is invalid. To supply every setting independently, bind
`command(CommandRequest(argv))` to a sandbox, session or OneShot. The same
three choices apply to `launch`.

Each `CommandRequest` setter returns a new description. Its defaults are
`EnvironmentBase.CORE`, no overrides, null stdin, piped output and the
backend timeout. Use `environment_base=` at construction and `env_filter`
for inherited variables. A description carries no approvals. Reuse it across
sessions under each session's active policy and owner limits. Native strings
round-trip through Python's filesystem encoding. An executable or permission
path that approval cannot represent raises `approval_path_encoding`.
A path that cannot be encoded in TOML raises `config_path_encoding` on
the corresponding filesystem field.

Set `current_dir`, `env`, `env_remove`, `stdin`, `stdout`,
`stderr` and `timeout_ms` for one command. Use `StdioMode.NULL`, `PIPE` or
`INHERIT` independently. Set a positive integer time limit in milliseconds,
or explicitly select `timeout_disabled()` or `timeout_backend_default()`.
A Boolean, float or out-of-range integer is invalid.

Use `check()` to validate the command without running it. Use `spawn()`
to control a process, `status()` to wait without capture or `output()` to
close stdin and collect both outputs concurrently. Explicit pipes conflict
with `status()`. Capture requires null input and two piped outputs. Both
checks apply to the reusable request and the bound command. Capture retains at most
1 MiB per stream and reports each truncation separately. A direct launch
still requires any mandatory preflight. Supply `diagnostic_log` for a live
journal. Results preserve the native exit status and preparation warnings.
A normal exit supplies `exit_code`, including nonzero codes. A native Unix
signal supplies `signal`. Only a confirmed stop without a native status sets
`terminated`. Repeated waits on an open child keep that same result.

Use `session.request().path(path, Access.READ).build()` for a session change.
Use `command(argv).request()` for a command change or preflight. Set final
stream modes before review. Check the request, compare `current()` with
`proposed()`, and review `additional()`, `revoked()` and `scopes()`.
Use `changes()` for each resource's before and after modes. Compare
`current_route()` with `proposed_route()` before approval. A transition
to `NetworkRoute.PROXY` needs a proxy-aware client.
Read the effective route directly from `sandbox.network_route` or
`session.network_route`. On each `PolicyReview`, use `route`, `permissions`
and `network_limits` for the result after composition.
`requested_network_mode`, `requested_domain_mode`, `requested_domains`
and `requested_local_network_access` show the requested policy. For
example, a requested domain can remain listed when the owner forces
the effective route to `OFFLINE`.

Review the launch arguments with `argv()` and the environment with
`environment_base()`, `environment_filters()` and `environment_overrides()`.
Only the final edit for each variable appears. A value of `None` removes
the variable. Keep arguments and values out of logs.
The optional `reason`
can contain at most 160 Unicode characters. An expiry is an absolute Unix
timestamp in seconds. Review a narrowed or time-limited request again.

Pass a confirmed `SessionGrant` to `session.apply`. A running service and
its future children keep their original access. Restart the service from
the updated session when safe. A `LaunchGrant` applies to one invocation.
Pass it to `run` for bounded output or `spawn` for a process with streams.
Revoking a saved decision stops future lookups. It leaves active sessions
unchanged.

Use `wait_timeout(timeout_ms)` on a child for a bounded wait. A return
value of `None` leaves the process running. Use `kill()` to stop its tree.
A command timeout stops the tree even without a wait. After cleanup the
session can become idle. On the open child, `try_wait()` and `wait()` still
report the timeout as a `CageforgeProcessError`.

Use `is_idle()` for a snapshot. `wait_idle(timeout_ms)` keeps the session
open and returns false on timeout. Use `close(timeout_ms)` to reject new
commands and wait for completion. If the wait expires, active commands
continue. Retry `close` or call `shutdown()` to stop the remaining trees.

Leaving the session's `with` block calls `shutdown()`. If you need commands
to finish first, wait inside the block. Shutdown releases the GIL during
native work. See [session lifetime](0018-cageforge-facade.md#session-lifetime).

On Windows, inspect `WindowsSetup.stats()` and preview cleanup with
`WindowsSetup.prune(project=id, dry_run=True)`. Select `all=True` for all projects.
