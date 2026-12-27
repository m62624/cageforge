> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Java and Kotlin

Run a [Cageforge](https://github.com/m62624/cageforge) profile from Java or Kotlin on a desktop JVM.
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to inspect a profile before you use it in an application.

## Install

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

The JAR includes the native files for Linux, macOS and Windows.
Use `Cageforge.templateToml("read-only")` to inspect a sample profile.
Use `system(List.of(path))` to replace the default system files with absolute read-only paths.
On Linux, use `cageforge-cli doctor` to check Landlock support for [offline Unix socket grants](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets).
On Windows, set `windowsOsPipes` to accept OS pipe permissions.
MXC write access also needs `windowsOsSockets`.
Use the ACL profile for Proxy with private temp. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).

## Check Windows setup

`WindowsSetup.status()` reads the installation state without changing it.
Auto selects MXC when available.
ACL always needs [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
MXC needs it only for Proxy. Pass the same backend as your profile.
Call this example from an installer after the user approves installation.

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

## Run a profile from Java

Prepare [log.toml and job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
Run the application in that directory. On Windows, `log.toml` selects ACL.
Use `Installer.ensureSetup(WindowsBackendMode.ACL, false)` before launch.
`fromTomlFile` resolves relative paths against the file's parent. The profile grants read access.

```java
import ai.cageforge.Cageforge;
import java.nio.file.Path;

public class Search {
    public static void main(String[] args) throws Exception {
        try (var sandbox = Cageforge.fromTomlFile(Path.of("log.toml"));
             var session = sandbox.start();
             var child = session.launchProcess()) {
            child.getInputStream().transferTo(System.out);
            int code = child.waitFor();
            if (code != 0) throw new IllegalStateException("Search exited with " + code);
        }
    }
}
```

For one command, use `sandbox.oneShot().launch()`.
[Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
To repeat the search with the same permissions, call `session.launchProcess()` again in the same `Session`.
Closing the session stops its remaining commands.

Expect `2:error: missing input`. The program uses the Java `Process` API.
For large jobs, read both output streams concurrently.
If you use `SandboxProcess.waitForAsync`, [cancelling the future](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) terminates the process tree.

## Set the path base in Kotlin

For a TOML string with relative rules, pass an absolute base in `RuntimeContext`.
A file uses its own parent directory unless the host provides a context.
A command's working directory never changes these bases or grants access.
Check the same text that you pass to the runtime.

```kotlin
import ai.cageforge.Cageforge
import ai.cageforge.RuntimeContext
import java.nio.file.Files
import java.nio.file.Path

fun main() {
    val context = RuntimeContext(Path.of("").toAbsolutePath())
    val policy = Files.readString(Path.of("log.toml"))
    Cageforge.checkToml(policy, context = context)
    Cageforge.fromToml(policy, context = context).use { sandbox ->
        sandbox.oneShot().launch().use { child ->
            child.stdout?.transferTo(System.out)
            check(child.waitFor().exitCode == 0)
        }
    }
}
```

The two examples use the same search. Each launch gets its own sandbox.
Use `CageforgeConfigurationException` for profile errors.
Keep [approval decisions](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) in the host.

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
- `child.waitFor(Duration)` limits the wait. A command timeout stops the tree
  and raises `CageforgeProcessException` when you wait on a spawned child.
- Use `waitIdle(Duration)` to wait for a session without closing it.
  `close(Duration)` stops admission. On timeout, retry or call `shutdown()`.

A OneShot can supply several builders, but only the first execution or
approval request can use it. Create a new OneShot for each independent job.

## Approve access in Java or Kotlin

Open a session with [on-demand approval](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
Set `reports` to the directory the user can approve.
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

The application supplies `confirm`.
If a service reported access denied, a retry in that service still fails.
After `apply` succeeds, stop the service when safe and start it again with
`session.launch(argv)`. A child started by the old service keeps the old rights.
Compare `request.getCurrent()` and `request.getProposed()`, including the
network route. Display `getAdditional()`, `getRevoked()`, `getChanges()`
and `getScopes()` before asking for approval. In Kotlin, use the matching
properties. Call `narrow` to reduce a proposal, then review it again.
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
Call `build()` to open the sandbox directly.
On Windows, use `windowsOsPipes()` if you accept OS pipe permissions.
Offline writes with sockets disabled require `windowsBackend(WindowsBackendMode.ACL)`.
A session shares one private directory. OneShot gets a new directory.
For a tool that requires the shared directory, use `path(Path.of("/tmp"), Access.READ_WRITE)` instead.
This exposes other files in that directory.

Use `net("example.org:443", DomainAccess.ALLOW)` or `DomainAccess.DENY` for a
domain rule. The default policy is offline. On Windows, Proxy needs explicit
`windowsOsPipes()` and `windowsOsSockets()` in both the policy and applicable
limits. Prepare a compatible Windows installation separately.

Use `PolicyCeiling.builder()` or load a separate trusted policy with
`PolicyCeiling.fromTomlFile(file, name)`. Pass it to `builder.ceiling(limits)`
or the matching TOML loader. A limit alone grants no rights. Keep it open
until the sandbox has been created. The host chooses the limits and the
approval mode. Never let a plugin replace them.

## How it works

The [JAR](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#native-bridge-and-distribution) selects the JNI library and helpers for your system and processor.
`Cageforge.verifyPackagedHelpers()` checks the selected resources and existing
cached copies without replacing files. `Cageforge.helpers()` manages a separate
directory. Its `status()` returns a verified set or null when missing.
Call `download()` or `buildFromSource()` only when provisioning that directory.
Pass the verified set to `builder.helpers(set)` and close it after construction.
Use `releaseManifest()` to inspect the package's trusted pins when available.
Keep manifests for a local build outside the directory they authenticate.
Removing a managed set leaves Windows setup unchanged.

Read `getCode()` and `getCategory()` on any `CageforgeException`. Each
returns `null` if the value is unavailable. Use `getDiagnostic()` for the
stage, field and nested causes. Use `getDiagnosticJson()` for the full report.
For example, mixing inherited and null streams on MXC returns
`windows_mxc_policy` in the `unsupported` category.
Use `launch(argv, path)` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace) in a file.
[Closing the child](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) stops any remaining processes in its sandbox.
