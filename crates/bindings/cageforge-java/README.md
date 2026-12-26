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

Call `session.launchProcess()` again to reuse the policy. Closing the session stops its remaining commands.
For one command, use `sandbox.oneShot().launch()`.

Expect `2:error: missing input`. The program uses the Java `Process` API.
For large jobs, read both output streams concurrently.
If you use `SandboxProcess.waitForAsync`, [cancelling the future](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) terminates the process tree.

## Set the path base in Kotlin

Set the path base explicitly when you store the profile elsewhere.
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

## Approve access in Java or Kotlin

Open a session with [on-demand approval](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
Set `reports` to the directory the user can approve.
Import `Access`, `PermissionApprover` and `PermissionScope` from `ai.cageforge`.

```java
var host = new PermissionApprover();
try (var request = session.request().path(reports, Access.READ).build()) {
    if (confirm(request)) {
        try (var grant = host.approve(request, PermissionScope.SESSION)) {
            session.extend(grant);
        }
    }
}
```

The application supplies `confirm`.
If a service reported access denied, a retry in that service still fails.
After `extend` succeeds, stop the service when safe and start it again with
`session.launch(argv)`. A child started by the old service keeps the old rights.
Use `request.getReviewJson()` to show the current and proposed rights.
For a command, check `request.getArgv()` separately. Keep both views out of logs.

To approve only one new command, use `session.command(argv).request()`
and `PermissionScope.LAUNCH`. Pass the grant to `request.run(grant)`.
For a command, `request.canRemember()` checks the executable identity.
The profile limits the scope. Read `grant.getScope()` before launch (`grant.scope` in Kotlin).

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

## How it works

The [JAR](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#native-bridge-and-distribution) selects the JNI library and helpers for your system and processor.
Use `launch(argv, path)` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace) in a file.
[Closing the child](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) stops any remaining processes in its sandbox.
