> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge Java binding

`cageforge-java` exposes the Cageforge sandbox to Java and Kotlin/JVM desktop
applications on Linux, macOS, and Windows. It loads a TOML profile, supplies the
host paths that the profile leaves symbolic, launches a command, and manages
the complete descendant process boundary.

The binding uses the native Cageforge backend selected for the running
platform. The published [cageforge crate](https://crates.io/crates/cageforge)
is the project-level reference for the sandbox API. Platform-specific
configuration files and the meaning of `minimal` are covered in the shared
[configuration guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md).

For programs that need paths beyond `minimal`, see [additional file and runtime permissions](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#additional-files-and-runtime-directories).

## Install

The published Maven coordinate is:

```text
io.github.m62624:cageforge-java:<version>
```

For Gradle Kotlin DSL:

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.m62624:cageforge-java:<version>")
}
```

The same artifact is available to Java and Kotlin/JVM applications. Android
and Kotlin/Native are outside this binding's supported runtime targets.

## Quick start with the repository smoke profile

The repository already contains one runnable profile for each supported OS.
This example selects the profile for the current host and uses
`Cageforge.fromTomlFile` to run it. Run it from the repository root:

```kotlin
import ai.cageforge.Cageforge
import ai.cageforge.PermissionApprover
import ai.cageforge.RuntimeContext
import java.nio.file.Files
import java.nio.file.Path

val os = System.getProperty("os.name").lowercase()
val platform = when {
    os.contains("windows") -> "windows"
    os.contains("mac") -> "macos"
    else -> "linux"
}
val profile = Path.of(
    "crates", "cageforge-config", "examples", "runnable", platform, "smoke.toml",
).toAbsolutePath()

val config = Files.readString(profile)
val context = RuntimeContext(profile.parent)
Cageforge.checkToml(config, context = context)

val request = Cageforge.permissionRequest(config, context = context)
request.use { preflight ->
    PermissionApprover().approve(preflight).use { grant ->
        Cageforge.fromTomlFile(profile, context = context, grant = grant, request = preflight).use { sandbox ->
            sandbox.launch().use { process ->
                process.stdout?.bufferedReader()?.use { reader ->
                    print(reader.readText())
                }
                check(process.waitFor().exitCode == 0)
            }
        }
    }
}
```

The three profiles are [`linux/smoke.toml`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/linux/smoke.toml),
[`macos/smoke.toml`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/smoke.toml),
and [`windows/smoke.toml`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/smoke.toml).
They use the current Cageforge TOML schema, include `minimal` read access,
declare a workspace root, allow writes to `workspace-root`, and disable the
network. The Windows profile uses `cmd.exe`; the POSIX profiles use `/bin/echo`.

Profiles with `approval.mode = "preflight"` require a trusted
`PermissionGrant` before launch. The request is descriptive and the grant is
opaque; approval never changes permissions of an already-running process.
When `permissionRequest` is called with custom identity or digest arguments,
pass that same `PermissionRequest` to `fromToml` or `fromTomlFile`; the runtime
then authorizes the grant against the exact identity that was approved.

`PermissionRequest.localIpc` returns Unix socket paths as `LocalIpcEndpoint.UnixSocket` values. A Windows TOML profile containing
`named_pipes` raises `CageforgeConfigurationException` during resolution.
See [Windows named pipes](#windows-named-pipes) for the supported mode choices.

### Persistent grants and store paths

The permission store is host state rather than TOML policy. A Java host chooses
the absolute path and persists only an explicitly persistent grant:

```kotlin
import ai.cageforge.PermissionApprover
import ai.cageforge.PermissionStore

val store = PermissionStore.open(Path.of("/var/lib/my-tool/permissions.json"))
val request = Cageforge.permissionRequest(config, context = context)
val grant = PermissionApprover().approve(request, scope = "persistent")
store.put(grant, request)

val cached = store.get(request) ?: error("preflight approval is missing")
Cageforge.fromToml(config, context = context, grant = cached, request = request).use { runtime ->
    // launch only after the exact persisted grant has been authorized
}
store.close()
```

The store uses a versioned JSON document, a kernel file lock, atomic
replacement, Unix owner-only permissions, and a Windows owner-only DACL. A
missing record is not an approval. The CLI has the same behavior through
`--permission-store PATH`, which takes priority over its OS-native per-user
default.

Persistent grants can be inspected and revoked by stable ID:

```kotlin
val page = store.listPage(50, null)
for (summary in page.entries) println(summary.id)
val next = page.nextCursor?.let { store.listPage(50, it) }
val result = store.revoke(request.grantId)
```

`GrantPageCursor` is opaque and expires when the JSON store changes. The JVM
binding maps invalid IDs, invalid cursors, invalid page sizes, stale cursors,
lock, read, write, and format failures to stable `Cageforge*Exception` categories. The
native Rust store remains authoritative for all validation and persistence.

`Cageforge.fromToml` uses the named `default_profile` when no profile name is
provided. Pass `profileName` when an application needs another profile.
`Cageforge.fromTomlFile` reads a TOML file and, by default, uses that file's
parent directory as the current directory. `RuntimeContext()` otherwise uses
the JVM process directory and lets the native adapter provide the platform's
default minimal paths.

The `minimal` selector is symbolic. It does not contain a universal path in
TOML; the native adapter supplies paths such as `/usr` and `/bin` on Linux or
the system runtime directories on Windows. A path in `RuntimeContext` does not
grant access unless the selected profile contains the matching filesystem rule.
The macOS `runtime.executable_roots` overlay uses the same TOML and preflight
request in this binding; `map-executable` remains separate from `read`.

Profiles with `approval.mode = "on-demand"` may request additional access for
a new sandbox launch. `runtime.requestEscalation(filesystem, network, reason)`
returns a structured request; the trusted host approves it with
`PermissionApprover.approveEscalation`, and `runtime.launchEscalated` launches
the approved immutable policy. The existing process is never widened in place
and must be stopped by the host before relaunch. The same methods are
available for `preflight-and-on-demand`. Unsupported or unrestricted additions
raise `CageforgeEscalationException`.

## Process and error handling

`SandboxProcess` provides `tryWait`, `waitFor`, `waitForAsync`, `kill`, and
`close`, plus nullable `stdin`, `stdout`, and `stderr` streams. The standard
streams are captured by default. `waitForAsync()` uses the JVM common pool when
no executor is supplied; applications can pass a bounded executor of their own.
Cancelling the returned future terminates the process boundary.

For integrations that accept the standard Java process abstraction, use
`Cageforge.launchProcess` or adapt an existing launch with
`SandboxProcess.asJavaProcess()`. Both return `CageforgeProcess`, a
`java.lang.Process` subclass that is also `AutoCloseable`:

```java
Process process = runtime.launchProcess(argv);
try (InputStream stdout = process.getInputStream()) {
    String output = new String(stdout.readAllBytes(), StandardCharsets.UTF_8);
    if (!process.waitFor(30, TimeUnit.SECONDS)) {
        process.destroyForcibly();
        process.waitFor();
    }
    int exitCode = process.exitValue();
}
```

This `Process` is a Java API over the same Rust-owned native sandbox child;
it never starts a second process. `waitFor(timeout, unit)` delegates to the
native wait future without Java polling, `isAlive`, `exitValue`, and `pid` read
the native handle, and `destroy`/`destroyForcibly` terminate the complete
native boundary. `onExit()` completes from that native wait future. A profile
that does not pipe a standard stream returns Java's null stream for that
direction. Java `Process` has no representation for a signal-only exit, so
`exitValue()` uses `-1` for a completed native result without an integer exit
code.

Configuration, initialization, launch, process, stream, and Windows setup
failures use typed subclasses of `CageforgeException`, including
`CageforgeConfigurationException`, `CageforgeLaunchException`, and
`CageforgeProcessException`.

The common `CageforgeException` base exposes the optional complete versioned
report as `diagnosticJson` in Kotlin and `getDiagnosticJson()` in Java.
Existing exception classes and legacy fields remain available; the report is
null when the underlying operation did not supply one. Do not parse the
human-readable message to recover codes or native facts.

```kotlin
import ai.cageforge.Cageforge
import ai.cageforge.CageforgeConfigurationException

try {
    Cageforge.profileNames("default_profile = [")
} catch (error: CageforgeConfigurationException) {
    println(error.message)
    error.diagnosticJson?.let { println(it) }
}
```

On Windows, a Direct or proxy launch on a host without the required PSEC support throws `CageforgeLaunchException` with `code == "windows_psec_unavailable"` (`getCode()` in Java). Its `hint` explains that an offline command can use a profile with `network.mode = "disabled"`.

A closed process handle retains its existing exception class and includes
the shared process-access report; native stream I/O failures use the same
report schema without exposing stream data. Native owner-directory
verification failures expose a report through `CageforgeOwnerDirectoryException`
without requiring TOML or a sandbox launch. Missing grants and other host-side
preflight access failures also carry the shared report without inferring
an explicit owner denial. Runtime-input validation and composition failures
retain their owning domain report instead of a raw error string. Missing
native package resources use the same Rust report contract from packaged
metadata, including before the JNI library can be loaded.

Append live JSONL events to a host file with `runtime.launch(argv, diagnosticLog = path)` in Kotlin or
`runtime.launch(argv, path)` in Java. The same option is available on
`launchProcess` and `launchEscalated`.
A background writer drains a bounded queue. A `dropped` record reports overflow.
Each launch has its own run ID, and waiting for the child drains its journal.

Before launch, `Cageforge.traceSupportJson()` reports which file events the host can
observe. On Windows, `windows_file_audit_policy` and
`windows_handle_manipulation_audit_policy` each report the system success and
failure flags, or the Win32 error from querying that policy. For file access auditing and `windows_filtering_platform_connection_audit_policy`
for outbound denials, see [Windows diagnostic auditing](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-diagnostic-auditing).

## Windows setup and native resources

Windows provisioning is explicit because installation can require UAC. An
application can inspect and reconcile the owner-scoped setup before launching:

```kotlin
import ai.cageforge.WindowsSetup
import ai.cageforge.WindowsSetupState

if (WindowsSetup.isSupported()) {
    if (WindowsSetup.status() != WindowsSetupState.READY) {
        WindowsSetup.install()
    }
    WindowsSetup.verify()
}
```

`install()` is the only operation in this sequence that may request elevation.
Runtime creation does not silently install Windows components. On Linux, the
binding prefers a compatible system Bubblewrap and can use the bundled
Bubblewrap resource included in the Linux native bundle. macOS uses the
packaged native helper.

The JAR contains the JNI library and native resources for each supported OS and
architecture under:

```text
META-INF/native/<os>-<arch>/
```

The loader selects the matching directory at runtime, verifies its resources,
and extracts them to a process-owned cache directory. Applications do not need
to hard-code a Linux, macOS, or Windows path.

The Gradle project is under [`jvm/`](https://github.com/m62624/cageforge/tree/main/crates/bindings/cageforge-java/jvm). Its Java and Kotlin API uses the
same native policy contract as the Python binding while keeping each language's
normal naming and error conventions.

`OwnerDirectoryPolicy.EXCLUSIVE_ACCESS.verify(path)` checks a private control
directory through the native library. Use `EXCLUSIVE_WRITE` when other users
may read it. Pass an absolute local `Path`. A failed check throws
`CageforgeOwnerDirectoryException`.

## Windows named pipes

Native commands use strict IPC isolation by default. The Windows backend returns `windows_unsupported_capability` before starting a command when strict isolation is required. To allow a program and its descendants to use local pipes according to their sandbox token and each pipe's Windows permissions, the owner can select a dedicated profile:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Select this profile only for commands permitted to contact other local applications. A mandatory strict ceiling prevents this opt-in. Filesystem, network and process policies apply independently.
