> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Java and Kotlin

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

## Install

The JAR includes the native libraries and helpers for a desktop JVM.

Use JDK 17 or later. Add the [Maven Central package](https://central.sonatype.com/artifact/io.github.m62624/cageforge-java)
to your Gradle build. Set `cageforgeVersion` in `gradle.properties` to the
release that matches this guide. In `build.gradle.kts`, use the Kotlin DSL.

```kotlin
repositories {
    mavenCentral()
}

val cageforgeVersion: String by project

dependencies {
    implementation("io.github.m62624:cageforge-java:$cageforgeVersion")
}
```

## Prepare the search

On Windows, [check setup](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md#check-windows-setup) first.
Auto uses MXC when available. Use this profile only if you accept
Windows permissions for named pipes.

Save [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml)
in an empty directory. Create `job.log` beside it with these three lines.

```text
start
ready
done
```

Run either example from that directory. The first search uses the command in
`search.toml`. The second changes the arguments in the same session.
Both can read the whole directory and use the system search tool. Network access is off.

## Run a profile from Java

```java
import ai.cageforge.Cageforge;
import ai.cageforge.CageforgeProcess;
import ai.cageforge.WindowsSetup;
import java.nio.file.Path;
import java.util.List;

public class Search {
    public static void main(String[] args) throws Exception {
        var done = WindowsSetup.isSupported()
            ? List.of("C:\\Windows\\System32\\findstr.exe", "/n", "done", "job.log")
            : List.of("/usr/bin/grep", "-n", "done", "job.log");
        try (var sandbox = Cageforge.fromTomlFile(Path.of("search.toml"));
             var session = sandbox.start()) {
            printMatch(session.launchProcess());
            printMatch(session.launchProcess(done));
        }
    }

    static void printMatch(CageforgeProcess child) throws Exception {
        try (child) {
            child.getInputStream().transferTo(System.out);
            int code = child.waitFor();
            if (code != 0) throw new IllegalStateException("Search exited with " + code);
        }
    }
}
```

Expect `2:ready` and `3:done`. The numbers identify the lines. Both searches
exit with code 0. A nonzero code can mean no match. Check the error stream
before changing permissions. For large jobs, read both outputs concurrently.

## Set the path base in Kotlin

Use the same [test files](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md#prepare-the-search).
A file's parent sets the base for relative rules. For a TOML string, supply
an absolute base in `RuntimeContext`. The command's working directory and
arguments grant no access.

```kotlin
import ai.cageforge.Cageforge
import ai.cageforge.RuntimeContext
import ai.cageforge.WindowsSetup
import java.nio.file.Files
import java.nio.file.Path

fun main() {
    val context = RuntimeContext(Path.of("").toAbsolutePath())
    val policy = Files.readString(Path.of("search.toml"))
    Cageforge.checkToml(policy, context = context)
    val done = if (WindowsSetup.isSupported()) {
        listOf("C:\\Windows\\System32\\findstr.exe", "/n", "done", "job.log")
    } else {
        listOf("/usr/bin/grep", "-n", "done", "job.log")
    }
    Cageforge.fromToml(policy, context = context).use { sandbox ->
        sandbox.start().use { session ->
            for (argv in listOf(emptyList(), done)) {
                val result = session.command(argv).output()
                check(result.exitCode == 0)
                print(result.stdout.decodeToString())
            }
        }
    }
}
```

Expect `2:ready` and `3:done`. An empty list selects the profile command.
Use `sandbox.oneShot().launch()` for a single run with the original policy.
For repeated commands, reuse a session. [Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings)
can slow the first launch on large trees.

## Configure one command

Use `session.command(argv)` or `sandbox.oneShot().command(argv)`. Leave out
`argv` to run the profile command. Each list item is one argument. Use
`currentDir`, `env` and `envRemove` to change a single invocation.
Choose `StdioMode.PIPE`, `NULL` or `INHERIT` for each stream.

- Call `check()` to validate the command without launching it.
- Call `spawn()` to handle the streams yourself. Use `status()` to wait
  without capture or `output()` to close input and read both outputs.
  Check the truncation flags for the separate 1 MiB capture limits.
- Set `timeout(Duration.ofSeconds(10))` on the command to limit its lifetime.
  Durations must fit a positive signed 64-bit count of whole milliseconds.
  Omitting the timeout keeps the template setting. Use
  `backendDefaultTimeout()` or `disableTimeout()` for an explicit override.
- On a `SandboxProcess`, `waitFor(Duration)` returns `null` if the wait expires.
  `kill()` stops its tree. A command timeout stops the tree and raises
  `CageforgeProcessException` when you wait. [Cancelling an asynchronous wait](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle)
  with `waitForAsync` also terminates the tree.
  [Closing the child](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) stops any remaining processes in its sandbox.

A OneShot can supply several builders, but only the first execution or
approval request can use it. Create a new OneShot for each independent job.

## Approve access in Java or Kotlin

Open a session with [on-demand approval](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
The profile allows writes in its directory. On Windows it requires ACL.
Set `reports` to a separate directory the user can approve.
Import `Access`, `PermissionApprover` and `PermissionScope` from `ai.cageforge`.

```java
var host = new PermissionApprover();
try (var request = session.request().path(reports, Access.READ).build()) {
    if (confirm(request)) {
        try (var grant = host.approve(request, PermissionScope.SESSION)) {
            session.apply(grant);
        }
    }
}
```

`apply` keeps the session open. It does not wait for commands to finish.
A waiting script and any children it starts later keep the original rights.
To use new rights, stop the service when safe and start it again with
`session.launch(argv)`. Cageforge does not repeat failed work.

Use `session.isIdle()` for a snapshot. `waitIdle(Duration)` keeps accepting
commands and returns `false` on timeout. `close(Duration)` rejects new commands
and waits. On timeout, active commands continue. Retry `close(Duration)` or
call `shutdown()`. Java try-with-resources and Kotlin `use` call `close()`
without a timeout. This calls `shutdown()` to stop remaining commands.
See the [session example](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

The application supplies `confirm`. Compare `request.getCurrent()` and `request.getProposed()`, including the
network route. Display `getAdditional()`, `getRevoked()`, `getChanges()`
and `getScopes()` before asking for approval. In Kotlin, use the matching
properties. Call `narrow` to reduce a proposal, then review it again.
Keep [approval decisions](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) in the host.
For a command, check `request.getArgv()` separately. Keep both views out of logs.

To approve only one new command, use `session.command(argv).request()`
and `PermissionScope.LAUNCH`. Before requesting captured output, select
`stdin(StdioMode.NULL)`, `stdout(StdioMode.PIPE)` and `stderr(StdioMode.PIPE)`.
Pass the grant to `request.run(grant)` or use `request.spawn(grant)` to
manage the reviewed streams yourself. Set a decision deadline with
`request.withExpiry(epochSeconds)` before approval. A session change
cannot expire automatically.
For a command, `request.canRemember()` checks the executable identity.
The profile limits the scope. Read `grant.getScope()` before launch (`grant.scope` in Kotlin).

See the complete [Java](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.java)
and [Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.kt)
programs. Both accept the path to
[permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml).
They create and remove temporary directories with separate application, report
and private files. On Windows, prepare the selected backend before running them.

## Select paths

```java
var policy = Cageforge.builder()
    .system(SystemPaths.STANDARD)
    .path(Path.of("."), Access.READ_WRITE)
    .path(Path.of("secrets"), Access.DENY)
    .temp(Temp.PRIVATE)
    .description("Edit the project offline")
    .toToml();
System.out.println(Cageforge.profileDescription(policy));
```

Import `java.nio.file.Path` and the policy types from `ai.cageforge`.
Use `Cageforge.templateToml("read-only")` to inspect a sample.
Use `system(List.of(path))` to replace the standard system paths with absolute read-only paths.
Call `build()` to open the sandbox directly.
On Windows, use `windowsOsPipes()` if you accept OS pipe permissions.
Offline writes with sockets disabled require `windowsBackend(WindowsBackendMode.ACL)`.
Commands under the same session policy share a private directory.
After `apply`, new commands get a new directory. Each OneShot gets its own.
For a tool that requires the shared directory, use `path(Path.of("/tmp"), Access.READ_WRITE)` instead.
This exposes other files in that directory.

Use `net("example.org:443", DomainAccess.ALLOW)` or `DomainAccess.DENY` for a
domain rule. The default policy is offline.

- On Linux, use `cageforge-cli doctor` to check kernel support for
  [offline Unix socket grants](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets).
- On macOS, reading a file and [running it](https://github.com/m62624/cageforge/blob/main/specs/0024-macos-executable-runtime-roots.md#loading-programs) require separate permissions.
- On Windows, MXC writes need `windowsOsSockets()`. Proxy needs both
  `windowsOsPipes()` and `windowsOsSockets()` in the policy and applicable limits.
  Use ACL for Proxy with private temp. Check [backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).

Use `PolicyCeiling.builder()` or load a separate trusted policy with
`PolicyCeiling.fromTomlFile(file, name)`. Pass it to `builder.ceiling(limits)`
or the matching TOML loader. A limit alone grants no rights. Keep it open
until the sandbox has been created. The host chooses the limits and the
approval mode. Never let a plugin replace them.

## Check Windows setup

`WindowsSetup.status()` reads the installation state without changing it.
ACL requires at least Windows 10 or Windows Server 2016.
MXC requires build 26100.9278 or later on Windows 11 24H2.
Check the [minimum build for your Windows release](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements).

ACL always needs [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
MXC needs it only for Proxy. Pass the same backend as your profile.
ACL setup creates two local accounts. Windows requires administrator approval
to install, update or remove components. Call the Java example from an
installer only after the user approves installation. To inspect the
state only, use `status` as in the Kotlin example.

```java
import ai.cageforge.WindowsBackendMode;
import ai.cageforge.WindowsSetup;
import ai.cageforge.WindowsSetupStaleReason;
import ai.cageforge.WindowsSetupState;

class Installer {
    static void ensureSetup(WindowsBackendMode backend, boolean usesProxy) {
        var status = WindowsSetup.status(backend, usesProxy);
        System.out.println(status.getSelectedBackend());
        System.out.println(status.getInstalledBackends());
        if (status.getStaleReason() == WindowsSetupStaleReason.LEGACY_ACL) {
            System.out.println(status.getHint());
        }
        if (!status.getRequiresSetup()) return;
        if (status.getState() == WindowsSetupState.STALE) {
            throw new IllegalStateException(status.getHint());
        }
        if (status.getInstallTarget() != null) {
            WindowsSetup.install(status.getInstallTarget());
        }
    }
}
```

Use `Installer.ensureSetup(WindowsBackendMode.AUTO, false)` for Offline or Direct.
Use `true` for Proxy. In Kotlin, read the same fields as properties.

```kotlin
import ai.cageforge.WindowsBackendMode
import ai.cageforge.WindowsSetup

fun showSetup() {
    val status = WindowsSetup.status(WindowsBackendMode.AUTO, usesProxy = true)
    println(status.selectedBackend)
    println(status.installedBackends)
    status.hint?.let { println(it) }
}
```

For [older ACL installations](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`WindowsSetup.install()` keeps ACL. For MXC alone, wait for `WindowsSetup.uninstall()`
to succeed before you call `WindowsSetup.install(WindowsSetupTarget.MXC)`.

A ready installation can lack the selected backend. To prepare both, call
[`WindowsSetup.install(WindowsSetupTarget.BOTH)`](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection).
`WindowsSetup.verify()` can recover interrupted updates.
After a package upgrade, the protected helpers may still belong to the previous
release. If the setup check reports `helper_checksum_mismatch` with a
`WindowsSetup.install()` hint, stop active sandboxes and call that method
once with the user's approval. No prior uninstall is required.
To remove setup and its accounts, stop all sessions and call
`var report = WindowsSetup.uninstall();` before removing the package.
Offer to retry [saved permissions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#setup-removal)
only when `report.getUnresolved() > 0` (in Kotlin, `report.unresolved > 0`).
Call `WindowsSetup.pruneRecovery()` when the files are available again.
This keeps any new installation. Preview discarding the records with
`WindowsSetup.pruneRecovery(true, true)`. Only use `pruneRecovery(true, false)`
if the user accepts losing the records permanently. File permissions stay unchanged.

## Change Windows ACL cleanup

[Automatic cleanup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance)
covers every project and app that uses this Windows ACL installation.
It works with ACL or Both. The CLI is optional. This example prepares
a change without saving it.

```java
var current = WindowsSetup.maintenance();
if (current.getIssue() != null) throw new IllegalStateException(current.getIssue());
var settings = current.getSettings().withUnusedDays(14).withMaxDatabaseMib(1024);
System.out.println(settings.getUnusedDays() + " " + settings.getMaxDatabaseMib());
```

In Kotlin, use the same methods and read the properties directly.

```kotlin
val current = WindowsSetup.maintenance()
check(current.issue == null) { current.issue.orEmpty() }
val settings = current.settings.withUnusedDays(14).withMaxDatabaseMib(1024)
println("${settings.unusedDays} ${settings.maxDatabaseMib}")
```

Expect `14 1024`. Check `current.getPath()` (Kotlin `current.path`) and review
the changes. Call `WindowsSetup.updateMaintenance(settings)` to save them.
If another app changed the file, read the new settings before retrying.
Use `withEnabled(false)` to turn off automatic cleanup. You can still
preview manual cleanup with `WindowsSetup.pruneAll(true)`.

## Verify native helpers

The [JAR](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#native-bridge-and-distribution) selects the JNI library and helpers for your system and processor.
`Cageforge.verifyPackagedHelpers()` checks the selected resources and existing
cached copies without replacing files. `Cageforge.helpers()` manages a separate
directory. Its `status()` returns a verified set or null when missing.
Call `download()` or `buildFromSource()` only when provisioning that directory.
Pass the verified set to `builder.helpers(set)` and close it after construction.
Use `releaseManifest()` to inspect the package's trusted pins when available.
Keep manifests for a local build outside the directory they authenticate.
Removing a managed set leaves Windows setup unchanged.

## Diagnose a failed command

Catch `CageforgeConfigurationException` for profile errors.
Read `getCode()` and `getCategory()` on any `CageforgeException`. Each
returns `null` if the value is unavailable. Use `getDiagnostic()` for the
stage, field and nested causes. Use `getDiagnosticJson()` for the full report.
For example, mixing inherited and null streams on MXC returns
`windows_mxc_policy` in the `unsupported` category.
Use `launch(argv, path)` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace) in a file.
