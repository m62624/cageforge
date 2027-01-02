# Specification 0020: Cageforge JVM Binding

Use the [JVM binding](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md) from
Java 17 or Kotlin/JVM on desktop Linux, macOS and Windows. Check the
profile with `Cageforge.checkToml`. For preflight, build the final
`session.command(argv).request().build()` and review it before launch.
Use [typed approvals](0025-dynamic-permission-escalation.md#binding-contract)
with `PermissionApprover` and `PermissionScope`. A profile inspection alone
cannot approve an invocation. Close the child before closing the sandbox.
Keep saved approvals in a [host-owned directory](0022-permission-store-management.md#host-owned-directories).
Use `PermissionStore` to [list or revoke grants](0022-permission-store-management.md#listing-and-revocation).

For parameter types and overloads, open the Javadoc JAR for your version.
The [public Kotlin sources](https://github.com/m62624/cageforge/tree/main/crates/bindings/cageforge-java/jvm/src/main/kotlin/ai/cageforge)
also show which methods Java can call.

See [commands and review](#commands-policy-and-review), [session lifecycle](#session-lifecycle)
and [package verification](#package-verification).

Use `Cageforge.builder()` for an inline policy. To start from a
[shared TOML example](0009-config-model.md#shared-toml-examples), call
`Cageforge.templateNames()` for an immutable `List<String>` in catalog order.
Pass a name to `Cageforge.templateToml(name)` and inspect the document with
`profileDescription`. An unknown name raises `CageforgeConfigurationException`.

Each path has an explicit access mode. The system list replaces the read-only defaults.
With private temp enabled, ordinary commands share a directory until `apply`
changes the session policy. New commands then use a new directory.
Each OneShot gets its own directory.
Resolve file, profile and inline policies through the same Rust validation.

- Build the JNI adapter with profile support. Keep Linux Bubblewrap in the JAR resource directory, with no second copy in the adapter.
- Validate handles and inputs at the JNI boundary. Map typed failures to stable exception categories.
- Retain every handle until its last active JNI call finishes.

| File or module | Responsibility |
| --- | --- |
| [`Cageforge.kt`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/jvm/src/main/kotlin/ai/cageforge/Cageforge.kt) | Public entry point |
| [`Session.kt`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/jvm/src/main/kotlin/ai/cageforge/Session.kt) | Session and OneShot commands |
| [`AccessRequest.kt`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/jvm/src/main/kotlin/ai/cageforge/AccessRequest.kt) | Command and session approvals |
| [`cageforge-java/access.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/access.rs) | JNI requests and grant consumption |
| [`cageforge-java/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/lib.rs) | JNI runtime and launch |
| [`cageforge-java/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/error.rs) | Exception categories and typed causes |
| [`cageforge-java/grants.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/grants.rs) | Grant and store handles |
| [`cageforge-java/process.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/process.rs) | Child and stream calls |
| [`cageforge-java/setup.rs`](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/src/setup.rs) | Windows setup |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## Native bridge and distribution

The Rust implementation is a `cdylib` with a narrow JNI surface. It stores
opaque runtime and child handles and delegates configuration parsing, policy
composition, backend preparation, native launch, process-tree termination,
and typed native failures to `cageforge`.

The public Maven artifact contains the JNI library and the helper resources for
each supported target:

```text
META-INF/native/linux-x86_64/
META-INF/native/linux-aarch64/
META-INF/native/macos-x86_64/
META-INF/native/macos-aarch64/
META-INF/native/windows-x86_64/
META-INF/native/windows-aarch64/
```

Each target directory contains its JNI library and the helper binaries needed
by that native backend. Linux target directories additionally contain
Cageforge's reviewed `bwrap` executable and its `bwrap.sha256` manifest. The
native configuration keeps the `system-then-bundled` selection behavior: a
compatible system Bubblewrap is preferred and the verified JAR resource is the
fallback. A JVM loader selects the host OS and architecture,
extracts the selected resources into a versioned cache, verifies cached bytes
before reuse, marks POSIX helpers executable, and calls `System.load` on the
selected JNI library. The loader passes the resulting absolute resource
directory to Rust. The native backend checks these files against its own
release manifest before use. A failed check cannot select a managed cache
or a different helper directory. `current_exe()` must never be used as a helper path from the
JVM binding because it identifies `java`/`javaw`, not a Cageforge helper.

`Cageforge.verifyPackagedHelpers()` checks the selected resources and existing
cache entries without installing or repairing files. The Rust-managed helper
directory is separate. Use `Cageforge.helpers().directory(path)` and read
`status()` to inspect a set or `verify()` to require it. The `HelperStatus`
snapshot always includes `directory`. Its `verified` set is null if missing.
Invalid files raise an error. Close the snapshot to release the set.
For a managed directory, `CageforgeInitializationException` reports
`helper_unsafe_path` for unsafe permissions. Check `diagnostic.hint` and
`diagnostic.causes`. The first cause distinguishes an unexpected owner
(`owner_directory_owner_mismatch`) from excessive write access
(`owner_directory_excess_access`). These checks apply to the directory
selected by the application, independently of the JAR cache.
Choose `prepare()`, `download()` or `buildFromSource()` explicitly when
provisioning. Keep trusted manifests outside that directory.
Select a verified set with
`SandboxBuilder.helpers(set)` or the matching TOML loader. Close the set
after building the sandbox and any [Windows setup calls](#custom-windows-helpers).
Use `releaseUrl()`, `releaseManifest()` and `verifyReleaseFile` to inspect
the current release pins. A missing manifest is distinct from a verified
file. `hasEmbedded()` describes the JNI binary. JAR resources remain separate.
For a managed selection, `validate` checks the target and files.
`verifiedBytes(name)` and `checkDigest(name, digest)` check individual files.
An invalid selection fails. Removing a managed set leaves Windows setup alone.

The artifact is published as the Maven coordinate
`io.github.m62624:cageforge-java:<version>` with sources, Javadoc,
POM, module metadata, and Apache-2.0/LGPL-2.1-or-later license metadata.
Native variants are implementation resources of one versioned artifact rather
than separate consumer dependencies. Release CI builds every target, assembles
the single artifact, and verifies that all required resources are present.

Use Central Portal token credentials and PGP signing for publication.
The private Cargo package has `publish = false`.

The [shared adapter](0018-cageforge-facade.md#managed-applications) owns
profile serialization, request lifetimes and single-use grants. Cargo links
`cageforge-bindings-core` into the native library. It has no separate
distribution or runtime dependency.

## Configuration and public surface

The JVM API intentionally does not mirror every Rust model or expose native
backend structs. Detailed policy remains in the validated Cageforge TOML
format, including profile inheritance, filesystem rules, network rules,
environment transformations, explicit filesystem paths, commands, and
timeouts.

Java and Kotlin share [profile selection](0009-config-model.md#choosing-a-profile)
with Python. An omitted, null or empty name requires `default_profile`.
An explicit name takes precedence. For example, Java can validate a file
with `Cageforge.checkTomlFile(file, "reader")`. Kotlin can check the same
source with `Cageforge.checkToml(text, "reader", RuntimeContext(base))`.
An explicit context overrides the document directory. Without either,
only a profile that needs no base can use the current directory.
Validation and permission review do not start a session. The JVM rejects
limits outside the range of its public numeric types before launch.

`SandboxBuilder.linuxGui(LinuxGuiMode.AUTO)` allows a
[private display per command](0014-linux-backend-implementation.md#private-display-boundary).
Choose `WAYLAND` or `X11` to limit the client protocol. The default is
`DISABLED`. The host chooses this mode before launch. A display requires
offline or proxied networking without external IPC. `toToml()` writes an enabled mode to
`[profiles.default.platforms.linux.gui]`. Other platforms ignore this section
when loading TOML. An explicit enabled mode on a builder for another OS
raises `UnsupportedPlatformException` at `build()`.

`Cageforge`, `Session`, `PermissionRequest` and `PolicyReview` expose the
effective mode as `getLinuxGui()` in Java and `linuxGui` in Kotlin. Review
JSON includes the enabled mode and allowed protocols. `apply()` cannot change
the display. [Stored approvals](0022-permission-store-management.md#stable-identities)
bind the mode to the request.

The thin public surface covers every launch and security operation needed by a
host:

- `Cageforge.profileNames` and `Cageforge.checkToml` expose configuration
  inspection and validation through the Rust TOML resolver without launching
  a command;
- `Cageforge.fromToml` and `Cageforge.fromTomlFile` select a profile and
  create one reusable native runtime;
- `RuntimeContext.currentDirectory` sets the base for relative paths.
  By default, `fromTomlFile` uses the file's parent and `fromToml`
  requires explicit context for relative rules. The base grants no access.
  A command working directory never changes the policy base.
  See [system paths](0018-cageforge-facade.md#resolve-a-profile) for `minimalPath`.
- Use `sandbox.start().use { session -> ... }` in Kotlin or try-with-resources
  in Java. Call `session.command(argv).spawn()` for each command. Omit the arguments
  to run the profile command. Use `sandbox.oneShot()` for one independent launch.
- `SandboxProcess` exposes the process identifier, TOML-selected standard
  stream pipes, non-blocking status, bounded lifecycle operations, wait,
  asynchronous wait, termination and close.
- `WindowsSetup.status()` is read-only. `verify()` can recover interrupted
  updates. It reports a missing installation without creating one.
  Call `install()` or `uninstall()` explicitly. Both can request UAC.
  Creating a runtime never installs components.
  Use `WindowsSetup.isSupported()` to check for Windows. On other systems,
  setup operations throw `UnsupportedPlatformException` before native loading.

`WindowsSetup.status(backend, usesProxy)` defaults to `AUTO` and `false`.
It returns a `WindowsSetupStatus` snapshot. Use `state` for `MISSING`, `STALE`
or `READY`. Only a ready installation lists verified `installedBackends`.
A stale installation reports `staleReason` as `VERSION`, `OWNER`, `ACCOUNT_IDENTITY`
or [`LEGACY_ACL`](0016-windows-backend-implementation.md#upgrade-an-older-acl-installation).
Read `hint` before deciding to keep ACL or switch to MXC.

`selectedBackend` is the result of native selection. Set `usesProxy` only for
Proxy. ACL always sets `requiresSetup`. MXC sets it only for Proxy.
`installTarget` is `ACL` or `MXC` when the required component is missing.
It is `null` for stale state, an installed component or a mode that needs
no setup. Read `hint` for the next step if setup is stale. Selection and verification
errors throw `CageforgeWindowsSetupException`.

For [automatic cleanup](0016-windows-backend-implementation.md#automatic-acl-maintenance),
call `WindowsSetup.maintenance()` on an ACL or Both installation. This read
returns a `WindowsMaintenanceStatus` with the file `path`, `settings`,
`usesDefaults`, `issue`, `lastCleanupUnixSeconds` and `deferredRecords`.
Java uses getters such as `getSettings()`. A missing file uses built-in
values. If `issue` is present, cleanup pauses. Review the file before saving.
The last cleanup time is null until the first cleanup.

Each method on `WindowsMaintenanceSettings` returns a new copy. Use
`withEnabled`, `withCheckIntervalHours`, `withUnusedDays`, `withMaxDatabaseMib`,
`withTargetDatabaseMib` and `withIdleSeconds`. Pass the copy to
`WindowsSetup.updateMaintenance(settings)` to save it for all apps using
that installation. The result is the new snapshot. The native backend
checks the settings and revision together. A stale edit throws
`CageforgeWindowsSetupException` with code `windows_setup_maintenance_conflict`.
Read the latest snapshot and review the change before retrying.

Use `WindowsSetup.stats()` to list project IDs. Preview ACL cleanup with
`WindowsSetup.prune(id, true)` or `WindowsSetup.pruneAll(true)`.
Both return the restored and shared object counts. A preview changes no permissions.

Close the runtime and its sessions before uninstalling.
Closed sessions and consumed launch requests release their native resources
even if the application keeps the objects for review.

`WindowsSetup.uninstall()` removes all installed backends and returns a
`WindowsUninstallReport`. Java exposes `getRestored()` and `getUnresolved()`.
Kotlin exposes `restored` and `unresolved`. These count resolved and pending
records. A removal failure throws `CageforgeWindowsSetupException`.

`WindowsSetup.pruneRecovery()` retries [saved records](0016-windows-backend-implementation.md#saved-recovery-records)
even if setup is `MISSING`. It keeps any new installation. In Java use
`pruneRecovery(false, true)` to preview and `pruneRecovery(true, false)`
to discard. Kotlin accepts `discard` and `dryRun`, both false by default.
Discard permanently deletes the records without restoring permissions.

For stale state, `verify()` and initialization errors carry the same hint in
the message and the JSON report. Only a version mismatch suggests an explicit
update. For an owner or account mismatch, check the identities first.

`SandboxProcess.warnings` exposes the ordered preparation warnings for a
successful launch, each with a stable `code` and a human-readable `message`.

The binding must keep these invariants from the Rust facade:

1. TOML is parsed and resolved by `cageforge-config`; Java strings are not a
   second policy language.
2. Relative paths are resolved against the supplied absolute
   current directory with lexical parent traversal rejected. The optional
   minimal path must also be absolute. The runtime context is explicit and
   never inferred from filesystem discovery.
3. Profile policy and environment are composed through `PolicyCeiling` and
   `compose` before the backend receives a request; the resolved profile
   gateway limits are passed unchanged into the selected native backend.
4. Commands use argv values and do not implicitly invoke a shell.
5. The resolved command `StdioSpec` is preserved. JVM stream properties are
   present only for `pipe` streams; `inherit` and `null` remain native routing
   choices. With `stdin = "null"`, reads return EOF and `SandboxProcess.stdin`
   is null. Supplying argv preserves all three modes.
6. Native backend feature selection is exact per target OS. The binding does
   not enable or load another OS backend on the host.
7. Windows setup is explicit, verified, owner-scoped, and may require UAC.
   Constructing a runtime only verifies an existing setup; it does not install
   global Windows objects implicitly.
8. JNI handles are opaque, validated for zero/closed state, reclaimed exactly
   once, and never allow a Rust panic to cross the JNI boundary.
9. Native errors become the existing typed Java exceptions, with the safe
   human-readable report and optional versioned JSON from the Rust owner.
   `CageforgeException.getDiagnostic()` exposes the available code, category,
   stage, field, platform facts and nested causes.
   `CageforgeException.getDiagnosticJson()` exposes the complete report when
   supplied. All `CageforgeException` subclasses expose `getCode()` and
   `getCategory()`. Return the report values when present. Return `null`
   for an unavailable value. On macOS a program outside the allowed paths reports
   `macos_program_requires_read` and `policy_denied` through both interfaces.
   The report follows [Specification 0026](0026-structured-configuration-diagnostics.md).
   Rust model types and native backend internals do not cross the ABI.

For an unsupported [Windows pipe policy](0023-local-ipc-capability.md#windows-command-policy), `CageforgeLaunchException` carries the diagnostic code, category and hint.

Local IPC follows Specification 0023 without a Java-specific transport string:
the TOML profile carries platform overlays, and the binding exposes the same
validated endpoint values and structured unsupported-capability failures as the
Rust API. Linux and macOS use absolute Unix-socket paths. Resolving a Windows
TOML profile with `named_pipes` raises a configuration exception before launch.
A POSIX socket request on Windows fails before launch rather
than being converted to loopback networking.

The binding exports all security controls present in the Cageforge TOML and
native facade, including process-tree lifecycle, filesystem ownership and
path rules, network modes/domain/socket authorization, gateway bounds,
environment filtering, stdio routing, timeouts, workspace ceilings, and
platform-specific native enforcement. Cageforge does not currently expose a
portable RAM/CPU/process-count quota; memory and IPC namespace isolation are
native enforcement behavior, not configurable memory quotas.

## Commands, policy and review

Use `Cageforge.builder()` for a compact policy. The default network is offline.
Use `net(domain, DomainAccess.ALLOW)` or `DomainAccess.DENY` for a host,
IP or [CIDR prefix](0006-policy-model.md#cidr-network-rules). For example,
`192.168.0.0/24:443` permits one port with ALLOW. The same syntax applies
to `PolicyCeiling.builder()` and `session.request()`. A request must fit
all ceilings. A wildcard is valid only in static rules.
`Cageforge.templateToml("network-cidr")` includes an exception for one host.

Review `request.changes` for the exact additions and revocations, which
can split a subnet into smaller ranges. In `request.reviewJson`,
`network_request` preserves the original selectors and `dns_reopened`
identifies temporary CIDR denials that would no longer block DNS answers.
These fields are omitted when empty. Approval alone leaves access unchanged.
See the [Java](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.java)
and [Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.kt)
examples for a session that starts offline and reopens a subnet.
`offline()` clears earlier domains. A later `net` starts a new list.
The last `system` call selects either built-in or custom paths.
`currentDir` and `env` set command defaults. A working directory grants no
access and does not change how profile paths resolve.
Select the approval mode with `approval`.
The defaults disable approval, deny on timeout after 10 seconds and allow
session persistence. The mode decides when a request is needed.
`ApprovalPersistence` bounds how long a decision may be kept.
`PermissionScope` selects one allowed lifetime for the actual grant.
The approval window starts after the initial target fingerprints are read.
Time spent checking the request, waiting for the host and revalidating the
targets in `approve` counts toward that deadline. A grant expiry is an
independent Unix timestamp. Neither timer limits command execution or waits.

Use `PolicyCeiling.builder()` or select a trusted definition with
`PolicyCeiling.fromTomlFile(file, name)` or `fromToml(text, name, context)`.
Pass the result to `builder.ceiling(limits)`, `Cageforge.fromToml`,
`Cageforge.fromTomlFile` or `Cageforge.permissionRequest`. Close the
ceiling after the last construction. Combining `offline()` with domain
rules on a ceiling fails in either order. Omitting the filesystem leaves
it unconstrained by this owner. Calling `paths(emptyList(), Access.READ)`
alone sets a filesystem ceiling with no project paths.
Each sandbox keeps a snapshot. A profile cannot replace a host limit.
Repeated `ceiling` calls intersect the limits in order. Use `a.intersect(b)`
for a separately owned handle, then close it after building the sandboxes.
`PolicyCeiling.layers` and `workspaceRoots` are immutable snapshots that
survive close. A null root list leaves roots unconstrained. An empty list
excludes all of them. Consult each layer's `source` flags to distinguish an
omitted area from an explicit setting. A layer exposes path selectors,
network and IPC rules, removed variable names and filters. It carries no
grants, tokens or environment values.
The file parent is the default base for each file independently. The
compact ceiling builder accepts paths, system paths, temporary storage
and network limits. On Windows, set `windowsOsPipes()` explicitly where
OS pipe access is permitted. Proxy also needs `windowsOsSockets()` in
the policy and all applicable limits. These settings never install a backend.
Use `explain()` to inspect the resolved runtime. Serializing a profile
with an external ceiling fails to prevent loss of owner restrictions.

Use `Cageforge.checkTomlFile(file)` or `checkToml(text, …)` for profile
validation. Read `gateway` on a sandbox or session to inspect all ten
resolved gateway limits. Durations use whole milliseconds. A null
`relayByteLimit` means unlimited for a single HTTP exchange or tunnel.
Configure gateway settings in TOML. They stay fixed for the sandbox.
Validation and construction reject gateway values outside the positive
`Long` range and budgets outside JVM limits, including limits inherited
from an owner. The checks run before backend initialization.

Use `networkLimits(NetworkLimits(bytes, connections))` on the sandbox
builder for a shared proxy budget and on the ceiling builder for owner
maxima. The corresponding TOML table is `network_limits` on a profile or
ceiling. Each field accepts a positive `Long` (bytes) or `Int` (connections).
Null means unlimited. The budget grants no network access. Offline can
carry limits for later use. Direct traffic cannot enforce these limits.

Only a session request may replace the two fields. Compare
`request.current.networkLimits` and `request.proposed.networkLimits`
or inspect `PermissionChange.NetworkLimits`. The owner can cap each
field independently. A request above either maximum fails before approval.
Narrowing a permission set keeps reductions and drops increases.
After `apply()`, `session.networkLimits` reflects the approved budget.
`session.networkUsage` tracks total HTTP body and tunnel bytes in both
directions and active proxy connections. Changing limits preserves usage.
Existing commands remain subject to their own cap and the shared budget.

Use `command()` for the template, or `command(argv)` to replace its program
and arguments. An explicit list must have a nonempty program. Empty later
arguments retain their positions. To bypass the command template, call
`CommandRequest.of(argv)` and pass the resulting value to `command` on
a sandbox, OneShot or session. The defaults are the core environment, null
input, piped stdout and stderr, and the backend timeout. The request keeps
no native handle or approval. Setters return new descriptions. Each binding
creates an independent invocation and applies that owner's mandatory limits.

`environmentBase` selects the inherited variables. Use `envFilter` for
include or exclude rules. `CommandRequest.filters` and `overrides` show
the last edit for each pattern or variable in the shared Rust model's order.
An empty value sets the variable and a null value removes it. Review the
prepared command's `environmentBase`, `environmentFilters` and
`environmentOverrides` on `LaunchRequest`. The overrides include explicit
values but no inherited values. Keep these fields private.
A string or path that cannot cross the JVM boundary losslessly raises
`CageforgeEncodingException`. A native approval path encoding error retains
diagnostic code `approval_path_encoding`.
Set `currentDir`, `env`, `envRemove`, `stdin`, `stdout`, `stderr` and
`timeout` on the command. A positive duration must fit a signed 64-bit
count of whole milliseconds. Select `backendDefaultTimeout()` or
`disableTimeout()` explicitly to override a template limit.
Call `check()` to validate without execution or approval.

- `spawn()` returns a managed process. `status()` waits without capture and
  uses terminal defaults for unspecified streams. Explicit pipes are incompatible
  with `status()`. The operation never changes a signed request.
- `output()` closes input and reads both pipes concurrently. Check
  `stdoutTruncated` and `stderrTruncated` for the separate 1 MiB limits.
- `request()` snapshots the command for approval. Select compatible streams
  before requesting capture. `run(grant)` cannot rewrite signed settings.
- Use `request().path(path, Access.DENY)`, `net(domain, access)` or
  `offline()` for reductions. Review `current`, `proposed`, `additional`,
  `revoked`, `scopes`, `target`, `reason` and the separate command `argv`.
  `PolicyReview.permissions`, `route` and `networkLimits` include owner
  restrictions. `requestedNetworkMode`, `requestedDomainMode`,
  `requestedDomains` and `requestedLocalNetworkAccess` describe the request
  before those restrictions. Check `networkRoute` on the sandbox or session
  for the effective route. Review again after `narrow`. Keep arguments
  and environment out of logs.
- Use `withExpiry` before approving a launch. Its deadline and
  `LaunchGrant.expiresAt` are Unix seconds. Read the grant before consuming it.
  Call `session.apply(grant)` only for a reviewed session change. Already
  running commands and their future descendants keep their previous access.
  Their proxy traffic counts against the shared session budget.
- OneShot builders share one opportunity. The first execution attempt or
  approval request consumes it, including a failed attempt. A session command
  uses the policy in effect when the host prepares its launch or review.
  After `apply`, rebuild any pending request and obtain a new approval.
- Pass a diagnostic log path to any execution method. Results include
  warnings in launch order. A nonzero exit is a result. A native failure
  raises a typed exception with the available diagnostic report.

### Inspect and revoke approvals

`Cageforge.permissionRequest` accepts an optional external `ceiling`.
The request exposes `architecture`, `manifestDigest`, `configDigest` and
`grantId`. The default config digest uses LF for CRLF and CR, preserving
all other text. Host-supplied digests remain unchanged.

`PermissionGrant.approved` contains filesystem rules, network endpoints
and programs. Check `matches(request)` for identity and the approved
subset, then `isValidAt(unixSeconds)` for expiration. `issuedAt` uses
Unix seconds. `PermissionGrant`, `LaunchGrant` and `GrantSummary` expose
`scope` as a `PermissionScope`. Use `store.revoke(request.grantId)` with a
profile request or `LaunchRequest` to remove its
[saved decision](0022-permission-store-management.md#listing-and-revocation).

## Concurrency and lifecycle

Use `Cageforge.launchProcess` when a library requires `java.lang.Process`.
For an existing `SandboxProcess`, call `asJavaProcess()`. The adapter
controls the same child. Close it with try-with-resources or Kotlin `use`.
A timed wait can expire while the program still runs. Check the return
value before reading `exitValue()`.

Keep the loader lock limited to extraction and `System.load`. Acquire an
operation reference before calling JNI. Release the per-handle monitor for
the entire call. Closing a process excludes new calls, terminates its boundary
and drains outstanding calls before releasing the native handle. Independent
handles can progress concurrently. A failed stop keeps the process handle
available for cleanup. The native registry clones each active reference under
one lock and releases the lock before I/O, calls to Java or final cleanup.
Closed identifiers are never reassigned.

[SharedChild and ChildStreams](0011-backend-api-contract.md) own polling, termination and detached pipes.
`status()`, `Output.status` and all completed `SandboxProcess` waits use
`ProcessResult`. Exactly one outcome is present. A normal exit provides
`exitCode`, a native Unix signal provides `signal`, and confirmed termination
without native status sets `terminated`. Repeated waits preserve that outcome.
A null result from `tryWait()` or a timed wait means the process is still
running. The standard Java `Process` adapter returns -1 when a native exit
code is unavailable. Use the typed wait methods to distinguish outcomes.
Closing stdin sends EOF after any active write. Use `waitForAsync(Executor)`
and worker threads for blocking I/O on UI applications. Cancelling that
future terminates the associated boundary.

## Package verification

Check the assembled JAR against its public signature contract, including Java
overloads, generic types, nullability and enum names. Check the package-private
JNI descriptors against the Rust exports. Compile Java and Kotlin consumers
against the package and run each in its own JVM. Require native launch and
a typed rejection in both. Test concurrent calls, cancellation and closed
handles. Run the Linux consumers in the disposable VM and the other consumers
on their native runners.

Discover executable README blocks and standalone programs before compilation.
Use the same application, report and private files for approval and denial.
Record the source revision, artifact and fixture digests, target, selected
backend, operation IDs and observed outcomes separately for each language.
A missing report or a report from a different build fails verification.

## Publication

The public artifact uses the coordinate
`io.github.m62624:cageforge-java:<version>`. The release workflow reads the
following repository configuration from GitHub Actions:

- repository variable `MAVEN_CENTRAL_NAMESPACE` set to `io.github.m62624`;
- repository secret `MAVEN_CENTRAL_USERNAME` containing the `<username>` value
  from a Central Portal user token;
- repository secret `MAVEN_CENTRAL_PASSWORD` containing the `<password>` value
  from that token;
- repository secret `MAVEN_GPG_PRIVATE_KEY` containing the complete
  ASCII-armored private OpenPGP signing key; and
- repository secret `MAVEN_GPG_PASSPHRASE` containing the passphrase for that
  private key.

The Maven `settings.xml` example's `<id>${server}</id>` is only a local
repository alias and is not a GitHub secret. The public key corresponding to
`MAVEN_GPG_PRIVATE_KEY` must be published to a Central-supported OpenPGP
keyserver. The Gradle release job loads the private key in memory, creates the
detached publication signatures, uploads through the Central Portal OSSRH
Staging API using the token credentials, and promotes the completed deployment
with the namespace endpoint. The internal Cargo binding remains
`publish = false`; Cargo trusted publishing is independent of this JVM
publication path.

## Native helper distribution

Ship the same verified per-target executables as the release bundles.
Keep native resources inside the JAR and preserve the existing host resource
selection. The binding does not enable a second embedded payload.
See the [resource lifecycle](0027-native-helper-distribution.md).

### Custom Windows helpers

Without an explicit set, `WindowsSetup` uses the JAR pair. For a host build,
open `Cageforge.helpers().directory(dir).trustedManifestFile(pins).resolve()`.
Keep the trusted manifest separate from the two executables and their cache.

Pass the open `NativeHelpers` as the final argument to `install(backend, set)`,
`status(backend, usesProxy, set)`, `verify(set)`, `maintenance(set)`,
`updateMaintenance(settings, set)`, `stats(set)`, `prune(project, dryRun, set)`,
`pruneAll(dryRun, set)` or `uninstall(set)`. Kotlin can omit the usual default
arguments, for example `WindowsSetup.status(helpers = set)`. To launch commands
with this pair, select the same set on the sandbox builder or TOML loader.

Each setup call borrows the set, verifies both files and uses their digests
to check the protected copies. A different directory does not create another
installation. If a file has changed since selection, setup throws
`CageforgeWindowsSetupException`. A closed set raises
`CageforgeInitializationException`. Neither case falls back to the JAR pair.
If the protected installation needs an update, setup hints keep the explicit
selection. Repeat `WindowsSetup.install(target, set)` with the user's approval.
`pruneRecovery` only handles archived permissions and needs no selected pair.

## Session lifecycle

Use `session.request().path(path, Access.READ).build()` for a session change.
Pass the confirmed `SessionGrant` to `session.apply`. A running service and
its future children keep their original access. Restart the service from
the updated session when safe. A `LaunchGrant` applies to one invocation.
Pass it to `run` for bounded output or `spawn` for a process with streams.
The optional `reason` can contain at most 160 Unicode characters.

Use `isIdle()` for a snapshot. `waitIdle(Duration)` keeps the session open and
returns false on timeout. Use `close(Duration)` to reject new commands and
wait for completion. If the wait expires, active commands continue. Retry
the timed close or call `shutdown()` to stop this session's remaining trees.

The no-argument `close()` calls `shutdown()`. Java try-with-resources and
Kotlin `use` call this method on exit. If you need commands to finish first,
call the timed close inside the block. See [session lifetime](0018-cageforge-facade.md#session-lifetime).

For one process, `waitFor(Duration)` limits the wait. Use `kill()` to stop
the tree. A command timeout stops the tree even without a wait. After cleanup
the session can become idle. On the open child, `tryWait()` and `waitFor()`
still report the timeout as a `CageforgeProcessException`.

On Windows, inspect `WindowsSetup.stats()` and preview cleanup with
`WindowsSetup.prune(id, true)`. Use `prune(id)` or `pruneAll()` to apply.
