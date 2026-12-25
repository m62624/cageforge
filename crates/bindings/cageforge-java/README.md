> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Java and Kotlin

Run a [Cageforge](https://github.com/m62624/cageforge) profile from Java or Kotlin on a desktop JVM.
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to inspect a profile before you use it in an application.

## Install

Use JDK 17 or later. Add the [Maven Central package](https://central.sonatype.com/artifact/io.github.m62624/cageforge-java)
to your Gradle build. For the Kotlin DSL, use these entries in `build.gradle.kts`.

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.m62624:cageforge-java:0.15.0")
}
```

The JAR includes the native files for Linux, macOS and Windows.
Use `Cageforge.fromPreset()` for the offline standard profile. Use `Cageforge.presetToml()` to inspect it.
Set `systemAccess` to select the runtime. Add absolute paths to `systemPaths` for read access.
On Windows, set `windowsOsPipes` to accept OS pipe permissions.
MXC write access also needs `windowsOsSockets`.
On Windows, `WindowsBackendMode.AUTO` selects MXC when available. ACL and the MXC proxy require [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) first.
A JVM installer can check `WindowsSetup.status()` and call `WindowsSetup.install()`
with the user's approval if the installation is missing.
`WindowsSetup.status()` leaves setup state unchanged. Use `WindowsSetup.verify()`
to require a ready installation and allow recovery from a protected backup.
After a package upgrade, the protected helpers may still belong to the previous
release. If the setup check reports `helper_checksum_mismatch` with a
`WindowsSetup.install()` hint, stop active sandboxes and call that method
once with the user's approval. No prior uninstall is required.

## Run a profile from Java

Prepare [log.toml and job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
Run the application in that directory.
`fromTomlFile` uses the directory that contains the file as the default workspace.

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

## Select the workspace in Kotlin

Set the working directory explicitly when you store the profile elsewhere.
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

## How it works

The [JAR](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#native-bridge-and-distribution) selects the JNI library and helpers for your system and processor.
Use `launch(argv, path)` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace) in a file.
[Closing the child](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#concurrency-and-lifecycle) stops any remaining processes in its sandbox.
