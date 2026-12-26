# Specification 0020: Cageforge JVM Binding

Use the [JVM binding](../crates/bindings/cageforge-java/README.md) from
Java 17 or Kotlin/JVM on desktop Linux, macOS and Windows. Check the
profile with `Cageforge.checkToml`. For preflight, build the final
`session.command(argv).request().build()` and review it before launch.
Use [typed approvals](0025-dynamic-permission-escalation.md#binding-contract)
with `PermissionApprover` and `PermissionScope`. A profile inspection alone
cannot approve an invocation. Close the child before closing the sandbox.

Use `Cageforge.builder()` for an inline policy. Use `templateToml` for a sample and `profileDescription` for its description.
Each path has an explicit access mode. The system list replaces the read-only defaults.
A session can keep one private temporary directory. Each OneShot gets a separate directory.
Resolve file, profile and inline policies through the same Rust validation.

- Build the JNI adapter with profile support. Keep Linux Bubblewrap in the JAR resource directory, with no second copy in the adapter.
- Validate handles and inputs at the JNI boundary. Map typed failures to stable exception categories.
- Retain every handle until its last active JNI call finishes.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-java/jvm/main/kotlin/ai/cageforge/Cageforge.kt`](../crates/bindings/cageforge-java/jvm/src/main/kotlin/ai/cageforge/Cageforge.kt) | Public entry point |
| [`cageforge-java/lib.rs`](../crates/bindings/cageforge-java/src/lib.rs) | JNI runtime and launch |
| [`cageforge-java/error.rs`](../crates/bindings/cageforge-java/src/error.rs) | Exception categories and typed causes |
| [`cageforge-java/grants.rs`](../crates/bindings/cageforge-java/src/grants.rs) | Grant and store handles |
| [`cageforge-java/process.rs`](../crates/bindings/cageforge-java/src/process.rs) | Child and stream calls |
| [`cageforge-java/setup.rs`](../crates/bindings/cageforge-java/src/setup.rs) | Windows setup |

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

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
directory to Rust. `current_exe()` must never be used as a helper path from the
JVM binding because it identifies `java`/`javaw`, not a Cageforge helper.

The artifact is published as the Maven coordinate
`io.github.m62624:cageforge-java:<version>` with sources, Javadoc,
POM, module metadata, and Apache-2.0/LGPL-2.1-or-later license metadata.
Native variants are implementation resources of one versioned artifact rather
than separate consumer dependencies. Release CI builds every target, assembles
the single artifact, and verifies that all required resources are present.

Use Central Portal token credentials and PGP signing for publication.
The private Cargo package has `publish = false`.

## Configuration and public surface

The JVM API intentionally does not mirror every Rust model or expose native
backend structs. Detailed policy remains in the validated Cageforge TOML
format, including profile inheritance, filesystem rules, network rules,
environment transformations, explicit filesystem paths, commands, and
timeouts.

The thin public surface covers every launch and security operation needed by a
host:

- `Cageforge.profileNames` and `Cageforge.checkToml` expose configuration
  inspection and validation through the Rust TOML resolver without launching
  a command;
- `Cageforge.fromToml` and `Cageforge.fromTomlFile` select a profile and
  create one reusable native runtime;
- `RuntimeContext` supplies the absolute current directory used to resolve
  relative paths and an optional absolute `minimalPath` used
  to resolve the TOML `runtime` filesystem selector. When omitted, the
  binding uses the platform default (`/usr` on Unix and the host Windows
  `System32` directory). This escape hatch is important for applications that
  provide a small self-contained runtime directory and for deterministic
  native tests; it is a path-resolution input, not a second policy language;
- `Cageforge.launch(argv)` passes an explicit, NUL-validated argv vector or
  launches the command declared by the profile;
- `SandboxProcess` exposes the process identifier, TOML-selected standard
  stream pipes, non-blocking status, bounded lifecycle operations, wait,
  asynchronous wait, termination, and close; and
  - `WindowsSetup.install`/`status`/`verify`/`uninstall` expose explicit
     owner-scoped setup lifecycle and read-back operations. `status()` is a
     read-only check. `verify()` can recover interrupted updates and reports
     a missing installation without creating one. Installation retains
     the native Windows `runas`/UAC behavior and does not silently provision the
     machine during runtime creation. `WindowsSetup.isSupported()` provides a
     family-level Windows check without requiring a list of Windows releases.
     The methods are linkable from every JVM target but fail with a typed
     `UnsupportedPlatformException` before native loading on non-Windows hosts.

`WindowsSetup.status(backend, usesProxy)` defaults to `AUTO` and `false`.
It returns a `WindowsSetupStatus` snapshot. Use `state` for `MISSING`, `STALE`
or `READY`. Only a ready installation lists verified `installedBackends`.
A stale installation reports `staleReason` as `VERSION`, `OWNER` or `ACCOUNT_IDENTITY`.

`selectedBackend` is the result of native selection. Set `usesProxy` only for
Proxy. ACL always sets `requiresSetup`. MXC sets it only for Proxy.
`installTarget` is `ACL` or `MXC` when the required component is missing.
It is `null` for stale state, an installed component or a mode that needs
no setup. Read `hint` for the next step if setup is stale. Selection and verification
errors throw `CageforgeWindowsSetupException`.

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
   `CageforgeException.getDiagnosticJson()` exposes the complete report when
   supplied. Legacy exception fields and categories remain stable. The report
   contract follows [Specification 0026](0026-structured-configuration-diagnostics.md);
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
handles can progress concurrently.

[SharedChild and ChildStreams](0011-backend-api-contract.md) own polling, termination and detached pipes.
After a successful explicit kill, `ProcessResult.exitCode` can be null.
Closing stdin sends EOF after any active write. Use `waitForAsync(Executor)`
and worker threads for blocking I/O on UI applications. Cancelling that
future terminates the associated boundary.

## Package verification

Build the JAR with the matching native resources. Test Java and Kotlin
consumers, concurrent calls, cancellation, closed handles and typed errors.
Run the Linux consumer in the disposable VM and the other consumers on their
native runners.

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

## Session lifecycle

Use `session.request().path(path, Access.READ).build()` for a session change.
Pass the confirmed `SessionGrant` to `session.extend`. A running service and
its future children keep their original access. Restart the service from
the updated session when safe. A `LaunchGrant` applies to one invocation.
Pass it to `run` for bounded output or `spawn` for a process with streams.
The optional `reason` can contain at most 160 Unicode characters.

Use `isIdle()` or `waitIdle(timeoutMillis)` to check for idle.
Timed close stops admission. A timeout allows another close or shutdown.


Use `start()` to get a closeable `Session`. Use `oneShot()` for one independent launch. Shutdown stops only this session. For Windows cleanup call `WindowsSetup.stats()`, then `prune(id, true)` to preview. Use `prune(id)` or `pruneAll()` to apply.
