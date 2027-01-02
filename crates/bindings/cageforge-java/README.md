> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Java and Kotlin

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.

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

Use `Search.java` for Java or `SearchLog.kt` for Kotlin. Run either program
from the directory containing both files. The first search uses the profile
command. The second searches for `done` in the same session. Both can read
the whole directory and use the system search tool. Network access is off.
A command can also [run binaries in a readable directory](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution)
when the operating system permits it.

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
import ai.cageforge.CommandRequest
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
            val search = CommandRequest.of(done).currentDir(context.currentDirectory)
            for (command in listOf(session.command(), session.command(search))) {
                val result = command.output()
                check(result.status.exitCode == 0)
                print(result.stdout.decodeToString())
            }
        }
    }
}
```

Expect `2:ready` and `3:done`. Call `command()` to select the profile command.
The Java example changes only the program and arguments. Kotlin passes a
complete `CommandRequest` with its own working directory. For a single run
with the original policy, use `sandbox.oneShot().command().output()`.
For repeated commands, reuse a session. [Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings)
can slow the first launch on large trees.

## Start from a TOML example

In Java or Kotlin, `Cageforge.templateNames()` lists the [TOML examples](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples)
in the installed JAR. Use `Cageforge.templateToml("read-only")` to get a complete
document. Both calls work offline without starting a sandbox. Unknown example
names raise `CageforgeConfigurationException`.

Use `Cageforge.profileNames(text)` to list the profiles in a particular
document. For relative paths, pass a `RuntimeContext` to `checkToml` or
save the text beside your files and call `checkTomlFile`.

## Run a graphical application

On Linux, use `builder.linuxGui(LinuxGuiMode.AUTO)` to give each
command its own [private display](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux).
The command starts offline by default. For an application that uses the
proxy, add `builder.net("example.org:443", DomainAccess.ALLOW)`. A private
display cannot use direct networking or external Unix sockets.

Read the mode from the sandbox or session with `getLinuxGui()` in Java or
`linuxGui` in Kotlin. The host chooses it at build time. The default is
`DISABLED`.

For one TOML file across platforms, put the mode under
`[profiles.default.platforms.linux.gui]`. Windows and macOS ignore that
section. Enabling a Linux display explicitly on either system throws
`UnsupportedPlatformException` at `build()`.
[Compare display isolation and network modes](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#graphical-applications).

## Configure one command

Set defaults with `builder.currentDir(path)` and `builder.env(name, value)`.
The directory still needs a path rule. `session.command(argv)` replaces
the program and arguments while keeping those defaults. Use `currentDir`,
`env` or `envRemove` on the command to change this invocation.
Choose `StdioMode.PIPE`, `NULL` or `INHERIT` for each stream.
Windows MXC requires all three streams to inherit together. For a silent
`status()`, set all three to `StdioMode.NULL`.

Use `CommandRequest.of("git", "status")` for a command with its own settings.
It starts with the core environment, null input, piped output and the backend
timeout. Each setter returns a new description. Pass it to `session.command`
or `sandbox.oneShot().command` as often as needed. Each launch uses its own
sandbox permissions and requires its own approval when the policy calls for one.

For a [Windows batch file](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#cmd-and-batch-files),
use `CommandRequest.of("cmd.exe", "/d", "/c", script.toString())`.

- Call `check()` to validate the command without launching it.
- Call `spawn()` to handle the streams yourself. Use `status()` to wait
  without capture or `output()` to close input and read both outputs.
  Leave streams unset to use each operation's defaults. Explicit pipes
  require `spawn()` or compatible capture settings for `output()`.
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

Read `result.getStatus()` on captured output or use `result.status` in Kotlin.
A finished process has an exit code, a Unix signal or a confirmed termination
without a native status. Only the last case sets `terminated`.

A OneShot can supply several builders, but only the first execution or
approval request can use it. Create a new OneShot for each independent job.

## Approve access in Java or Kotlin

Open a session with [on-demand approval](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
The profile allows writes in its directory. On Windows it requires ACL.
For this Java snippet, pass the open `session` and an absolute `Path reports`
outside that directory. Your app supplies `boolean confirm(SessionRequest request)`.
Import `Access`, `PermissionApprover`, `PermissionScope` and `SessionRequest`
from `ai.cageforge`.

```java
var host = new PermissionApprover();
try (var request = session.request().path(reports, Access.READ).build()) {
    request.check();
    if (confirm(request)) {
        try (var grant = host.approve(request, PermissionScope.SESSION)) {
            session.apply(grant);
        }
    }
}
```

`approve` returns a grant. Only `session.apply(grant)` gives future commands
in this session access to `reports`. Other sessions keep their own rules.
`apply` keeps the session open and returns without waiting for commands to finish.
A command builder created earlier picks up the new policy at launch.
Rebuild and reapprove any pending request after a policy change.
A waiting script and any children it starts later keep the original rights.
To use new rights, stop the service when safe and start it again with
`session.launch(argv)`. Cageforge does not repeat failed work.

With on-demand approval you can request an unlisted destination even from
an offline session. If the initial profile explicitly denies it or the
owner's limits exclude it, `build()` fails before approval.
If you denied `api.example.org:443` with `apply`, [reopen it](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#changing-access)
with `session.request().net("api.example.org:443", DomainAccess.ALLOW).build()`.
Review the new request, approve it and apply the fresh grant.

Use `session.isIdle()` for a snapshot. `waitIdle(Duration)` keeps accepting
commands and returns `false` on timeout. `close(Duration)` rejects new commands
and waits. On timeout, active commands continue. Retry `close(Duration)` or
call `shutdown()`. Java try-with-resources and Kotlin `use` call `close()`
without a timeout. This calls `shutdown()` to stop remaining commands.
See the [session example](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

The [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes) determines when to ask. `ApprovalPersistence` limits how
long a decision may be kept. `PermissionScope` selects the lifetime of this
grant. The default ten-second approval window starts after Cageforge records
the request's targets. It includes checks, time spent asking the user and
the final identity check in `approve`. It does not limit process runtime.

In `confirm`, compare `request.getCurrent()` and `request.getProposed()`.
Use `getRoute()` and `getPermissions()` for effective access. An owner
can keep the session offline even when `getRequestedDomains()` lists a host.
Display `getAdditional()`, `getRevoked()`, `getChanges()`
and `getScopes()` before asking for approval. In Kotlin, use the matching
properties. Call `narrow` to reduce a proposal, then review it again.
Keep [approval decisions](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) in the host.
For a command, check `request.getArgv()`, `getEnvironmentBase()`,
`getEnvironmentFilters()` and `getEnvironmentOverrides()`. Arguments and
explicit values may contain secrets. Keep them out of logs.

To approve only one new command, use `session.command(argv).request()`
and `PermissionScope.LAUNCH`. Before requesting captured output, select
`stdin(StdioMode.NULL)`, `stdout(StdioMode.PIPE)` and `stderr(StdioMode.PIPE)`.
Pass the grant to `request.run(grant)` or use `request.spawn(grant)` to
manage the reviewed streams yourself. Set a decision deadline with
`request.withExpiry(epochSeconds)` before approval. A session change
cannot expire automatically.
For a command, `request.canRemember()` checks the executable identity.
Read `grant.getScope()` before launch (`grant.scope` in Kotlin). It returns a
`PermissionScope`. Use `store.revoke(request.getGrantId())` to revoke a
saved decision for this command.

See the complete [Java](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.java)
and [Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/examples/SessionPolicy.kt)
programs. In your application, run `ai.cageforge.examples.SessionPolicy`
or `ai.cageforge.examples.SessionPolicyKt` with the path to
[permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
as the first argument. On Windows, prepare the selected backend first.

Each program creates temporary logs, approves a single read, grants and
revokes session access, then removes the logs. The last line should be
`java-session-policy=ok` or `kotlin-session-policy=ok`. The private log
stays blocked throughout.

The same programs review a [CIDR rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
without connecting to the example network. Start with
`net("192.168.0.0/24:443", DomainAccess.ALLOW)` and exclude one host with
`net("192.168.0.42/32:443", DomainAccess.DENY)`.
On Windows without PSEC, `apply()` rejects the change and the example
prints `session-subnet=offline`. The session keeps its original rules.
See `Cageforge.templateToml("network-cidr")` and the prefix notation for
[IPv4](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1) and
[IPv6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).
The session starts offline with a /24 ceiling, opens a /28, closes it
and reopens it. A /16 request fails before approval.

## Select paths

This Java snippet lets a tool edit the current directory except for
`secrets`. It prepares a profile without running a command. On Windows it
selects ACL for offline writes and delegates named pipes to Windows.

```java
var builder = Cageforge.builder()
    .system(SystemPaths.STANDARD)
    .path(Path.of("."), Access.READ_WRITE)
    .path(Path.of("secrets"), Access.DENY)
    .temp(Temp.PRIVATE)
    .description("Edit the project offline");
if (WindowsSetup.isSupported()) {
    builder.windowsBackend(WindowsBackendMode.ACL).windowsOsPipes();
}
var policy = builder.toToml();
System.out.println(Cageforge.profileDescription(policy));
```

Import `java.nio.file.Path` and the policy types from `ai.cageforge`.
Expect `Edit the project offline`. Use `builder.build()` to open this sandbox
directly.
Use `system(List.of(path))` to replace the standard system paths with absolute read-only paths.

Commands under the same session policy share a private directory.
After `apply`, new commands get a new directory. Each OneShot gets its own.
For a tool that requires the shared directory, use `path(Path.of("/tmp"), Access.READ_WRITE)` instead.
This exposes other files in that directory.

Use `net("example.org:443", DomainAccess.ALLOW)` or `DomainAccess.DENY` for a
domain rule. The default policy is offline. `builder.offline()` clears earlier
rules. A later `net` starts a new list. Check `sandbox.getNetworkRoute()`
for the initial route and `session.getNetworkRoute()` for the current one.
For proxy timeouts and size limits, see `Cageforge.templateToml("gateway")`.
Read the resolved settings with `sandbox.getGateway()` or `session.gateway` in Kotlin.

To share 100 MiB and four concurrent proxy connections across commands,
set `builder.networkLimits(new NetworkLimits(104_857_600L, 4))`.
Read `session.getNetworkUsage()` for total bytes and active connections
in the [session budget](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#session-network-limits).
Change both limits through `session.request().networkLimits(limits)` and the
usual approval flow. A null field requests unlimited use of that resource.
`apply()` keeps the running total. Limits do not grant access to any host.

- On Linux, use `cageforge-cli doctor` to check kernel support for
  [offline Unix socket grants](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#linux-sockets).
- On Windows, MXC writes need `windowsOsSockets()`. Proxy needs both
  `windowsOsPipes()` and `windowsOsSockets()` in the policy and applicable limits.
  Both engines support private temp with Proxy and apply the same rules to
  child processes. Check [backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).

To [limit what the host can approve](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change),
use `PolicyCeiling.builder()` or load a separate trusted policy with
`PolicyCeiling.fromTomlFile(file, name)`. Pass it to `builder.ceiling(limits)`
or the matching TOML loader. A limit alone grants no rights. Keep it open
until the sandbox has been created. With multiple owners, call
`builder.ceiling(first).ceiling(second)` to enforce both limits. Use
`first.intersect(second)` to reuse the combination. Inspect `getLayers()`
or `layers` in Kotlin to see which rules came from each owner. A platform
override adds a separate layer. Match it by source name, such as
`owner.platforms.windows` for this example.
Omitting the filesystem leaves it unconstrained by that owner. A ceiling
with only `paths(List.of(), Access.READ)` allows no project paths.
The host chooses the limits and the approval mode. Never let a plugin replace them.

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
once with the user's approval. If you selected your own pair, pass it again
with `WindowsSetup.install(target, set)`. No prior uninstall is required.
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
directory. Its `status()` returns a closeable `HelperStatus`. Read
`getDirectory()` even if `getVerified()` is null because the set is missing.
If you get `helper_unsafe_path`, read `getDiagnostic().getHint()` on the
exception. On Windows, create the directory from a regular terminal so your
account owns it. Other users must not be able to change the helpers.
Call `download()` or `buildFromSource()` only when provisioning that directory.
For a local build, keep the trusted manifest outside the helper directory.
Use `Cageforge.helpers().directory(dir).trustedManifestFile(pins).resolve()`
to open the set and pass it to `builder.helpers(set)`.

On Windows, use the same set for setup and launch. For example, call
`WindowsSetup.status(WindowsBackendMode.ACL, false, set)` before
`WindowsSetup.install(WindowsSetupTarget.ACL, set)`. In Kotlin, you can
write `WindowsSetup.status(helpers = set)` to use automatic backend selection.
Pass the set to [later setup calls](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md#custom-windows-helpers),
including `WindowsSetup.uninstall(set)`. Close it after your last call.
Removing the source files leaves the Windows installation in place.

## Diagnose a failed command

Use `Cageforge.checkTomlFile(file)` to validate a profile without running it.
Catch `CageforgeConfigurationException` for profile errors. If the JVM cannot
represent a path or argument exactly, the binding raises `CageforgeEncodingException`.
Read `getCode()` and `getCategory()` on any `CageforgeException`. Each
returns `null` if the value is unavailable. Use `getDiagnostic()` for the
stage, field and nested causes. Use `getDiagnosticJson()` for the full report.
For example, mixing inherited and null streams on MXC returns
`windows_mxc_policy` in the `unsupported` category.
Use `launch(argv, path)` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace) in a file.
