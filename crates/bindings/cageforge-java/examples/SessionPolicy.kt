// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.examples

import ai.cageforge.Access
import ai.cageforge.Cageforge
import ai.cageforge.CageforgeConfigurationException
import ai.cageforge.CageforgeLaunchException
import ai.cageforge.CageforgePermissionException
import ai.cageforge.CommandRequest
import ai.cageforge.DomainAccess
import ai.cageforge.DomainRule
import ai.cageforge.FilesystemCapability
import ai.cageforge.FilesystemOperation
import ai.cageforge.NetworkRoute
import ai.cageforge.Output
import ai.cageforge.PermissionApprover
import ai.cageforge.PermissionChange
import ai.cageforge.PermissionMode
import ai.cageforge.PermissionScope
import ai.cageforge.PolicyCeiling
import ai.cageforge.RequestTarget
import ai.cageforge.RuntimeContext
import ai.cageforge.Session
import ai.cageforge.StdioMode
import ai.cageforge.WindowsSetup
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

/** Pass permission-ceiling.toml as a path or include it as a classpath resource. */
fun main(args: Array<String>) {
    val root = Files.createTempDirectory("cageforge kotlin ").toRealPath()
    val config = root.resolve("agent.toml")
    val app = root.resolve("app")
    val reports = root.resolve("reports")
    val secret = root.resolve("private")
    val dirs = listOf(app, reports, secret)
    try {
        if (args.isEmpty()) {
            checkNotNull(object {}.javaClass.getResourceAsStream("/permission-ceiling.toml")).use {
                Files.copy(it, config)
            }
        } else {
            Files.copy(Path.of(args.single()), config)
        }
        dirs.forEach {
            Files.createDirectory(it)
            Files.writeString(it.resolve("job.log"), "error ${it.fileName}\n")
        }
        val tool = if (WindowsSetup.isSupported()) "C:\\Windows\\System32\\findstr.exe" else "/usr/bin/grep"
        val argv = listOf(tool, "error", reports.resolve("job.log").toString())
        reviewPackage(root, app, config, argv)
        if (java.lang.Boolean.getBoolean("cageforge.examples.reviewOnly")) return
        reviewSubnet(RuntimeContext(root), listOf(tool))
        val host = PermissionApprover()
        val read = CommandRequest.of(argv).currentDir(app).timeout(Duration.ofSeconds(10))
        PolicyCeiling.fromTomlFile(config, "owner").use { limits ->
            Cageforge.fromTomlFile(config, profileName = "agent", ceiling = limits).use { sandbox ->
                sandbox.start().use { session ->
                    session.command().check()
                    session.command().output().expect("app")
                    session.command(read).output().expectDenial()
                    val privateArgs = listOf(tool, "error", secret.resolve("job.log").toString())
                    session.command(privateArgs).output().expectDenial()
                    session.request().path(reports, Access.READ).build().use {
                        check(it.additional.filesystem.isNotEmpty())
                        // The host declines and closes the request.
                    }
                    session.command(read).output().expectDenial()
                    // Approve one command. A later command must ask again.
                    session.command(read.env("LANG", "C").envRemove("RUST_LOG"))
                        .stdin(StdioMode.NULL).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                        .timeout(Duration.ofSeconds(10)).request().path(Path.of("reports"), Access.READ)
                        .build().use { request ->
                            request.check()
                            check(request.argv == argv && request.target == RequestTarget.COMMAND)
                            check(request.timeout == Duration.ofSeconds(10))
                            check(PermissionScope.LAUNCH in request.scopes)
                            check(request.revoked.filesystem.isEmpty())
                            check(request.changes == listOf(PermissionChange.Filesystem(reports, Access.DENY, Access.READ)))
                            host.approve(request, PermissionScope.LAUNCH).use { request.run(it).expect("reports") }
                        }
                    session.command(read).output().expectDenial()
                    val expiry = Instant.now().plusSeconds(120).epochSecond
                    session.command(read).stdin(StdioMode.PIPE).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                        .request().path(reports, Access.READ).build().use { proposed ->
                            proposed.withExpiry(expiry).use { request ->
                                host.approve(request, PermissionScope.LAUNCH).use { grant ->
                                    check(grant.expiresAt == expiry)
                                    request.spawn(grant).use { child ->
                                        checkNotNull(child.stdin).close()
                                        val bytes = checkNotNull(child.stdout).readAllBytes()
                                        check(checkNotNull(child.stderr).readAllBytes().isEmpty())
                                        check(child.waitFor().exitCode == 0)
                                        check(bytes.decodeToString().trim() == "error reports")
                                    }
                                }
                            }
                        }
                    session.command(read).output().expectDenial()
                    sandbox.oneShot().command(read).output().expectDenial()
                    // A new OneShot still starts with the original policy.
                    session.change(host, reports, Access.DENY, Access.READ)
                    session.command(read).output().expect("reports")
                    sandbox.oneShot().command(read).output().expectDenial()
                    session.change(host, reports, Access.READ, Access.DENY)
                    session.command(read).output().expectDenial()
                    session.command(privateArgs).output().expectDenial()
                    session.command().output().expect("app")
                    check(session.waitIdle(Duration.ofSeconds(10)))
                    session.close(Duration.ofSeconds(10))
                }
            }
        }
        println("kotlin-session-policy=ok")
    } finally {
        dirs.forEach {
            Files.deleteIfExists(it.resolve("job.log"))
            Files.deleteIfExists(it)
        }
        Files.deleteIfExists(config)
        Files.deleteIfExists(root)
    }
}

private fun reviewPackage(root: Path, app: Path, config: Path, argv: List<String>) {
    Cageforge.verifyPackagedHelpers()
    val manager = Cageforge.helpers().directory(root.resolve("absent-helpers"))
    manager.status().use { status ->
        check(status.directory == root.resolve("absent-helpers") && status.verified == null)
    }
    check(!manager.hasEmbedded())
    check(manager.releaseUrl().startsWith("https://") && manager.automatic() == null)
    val text = Files.readString(config)
    val context = RuntimeContext(root)
    PolicyCeiling.fromToml(text, "owner", context).use { limits ->
        Cageforge.checkToml(text, context = context, ceiling = limits)
        Cageforge.checkTomlFile(config, context = context, ceiling = limits)
        // Shared rules and platform-specific rules keep separate sources.
        val layers = limits.layers.associateBy { it.source.name }
        val layer = layers.getValue("owner")
        check(layer.source.filesystem && layer.source.network)
        if (WindowsSetup.isSupported()) {
            check(layers.getValue("owner.platforms.windows").source.localIpc)
        }
        check(layer.domains.single().domain == "github.com:443")
        check(layer.paths.any { it.path == app.toString() && it.access == Access.READ_WRITE })
    }
    val reports = root.resolve("reports")
    val preflight = Cageforge.builder().approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
    if (WindowsSetup.isSupported()) preflight.windowsOsPipes()
    preflight.build(context).use { preview ->
        preview.command(argv).currentDir(Path.of("app")).request().path(Path.of("reports"), Access.READ).build().use { request ->
            check(request.currentDir == app)
            check(request.additional.filesystem == listOf(FilesystemCapability(FilesystemOperation.READ, reports.toString())))
        }
    }
    val owner = PolicyCeiling.builder().net("example.org:443", DomainAccess.ALLOW)
    val profile = Cageforge.builder().path(app, Access.READ).approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
    if (WindowsSetup.isSupported()) {
        owner.windowsOsPipes().windowsOsSockets()
        profile.windowsOsPipes().windowsOsSockets()
    }
    val setup = owner.build(context).use { network ->
        PolicyCeiling.builder().path(app, Access.READ).build(context).use { files ->
            val layers = files.intersect(network).use { it.layers }
            check(layers.size == 2 && layers.first().source.filesystem && layers.last().source.network)
            profile.ceiling(files).ceiling(network).build(context)
        }
    }
    setup.use { sandbox ->
        val command = sandbox.command(argv).currentDir(app)
        try {
            command.timeout(Duration.ofNanos(1))
            error("Rounded sub-millisecond limit")
        } catch (_: CageforgeConfigurationException) {
            // The caller can supply a representable limit.
        }
        val proposed = command.timeout(Duration.ofMillis(1234)).request()
        command.disableTimeout()
        proposed.build().use { request ->
            check(request.argv == argv && request.timeout == Duration.ofMillis(1234))
            check(request.current == request.proposed)
            check(request.reason == null)
        }
        command.request().net("example.org:443", DomainAccess.ALLOW).build().use { request ->
            check(request.current.route == NetworkRoute.OFFLINE)
            check(request.proposed.route == NetworkRoute.PROXY)
            check(request.changes == listOf(PermissionChange.Domain("example.org:443", DomainAccess.DENY, DomainAccess.ALLOW)))
        }
        try {
            command.request().path(app, Access.READ_WRITE).build().use { error("Owner limit exceeded") }
        } catch (denied: CageforgePermissionException) {
            check(denied.code == "approval_ceiling_exceeded")
            check(denied.diagnostic?.stage == "authorize")
        }
    }
    println("kotlin-package-review=ok")
}

// Inspect future command policies without connecting to the example network.
private fun reviewSubnet(context: RuntimeContext, command: List<String>) {
    val subnet = "192.168.0.0/24:443"
    val exception = "192.168.0.42/32:443"
    val builder = Cageforge.builder().approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
    val owner = PolicyCeiling.builder().net(subnet, DomainAccess.ALLOW)
    if (WindowsSetup.isSupported()) {
        // MXC and ACL keep these subnet rules for child processes, even with temp(Temp.PRIVATE).
        builder.windowsOsPipes().windowsOsSockets()
        owner.windowsOsPipes().windowsOsSockets()
    }
    builder.net(subnet, DomainAccess.ALLOW).net(exception, DomainAccess.DENY).build(context).use { restricted ->
        restricted.command(command).request().build().use { review ->
            check(review.current.route == NetworkRoute.PROXY)
            val expected = listOf(DomainRule(subnet, DomainAccess.ALLOW), DomainRule(exception, DomainAccess.DENY))
            check(review.current.requestedDomains == expected)
        }
    }

    val host = PermissionApprover()
    val target = "192.168.0.16/28:443"
    val limited = owner.build(context).use { builder.offline().ceiling(it).build(context) }
    limited.use { sandbox ->
        sandbox.start().use { session ->
            check(session.networkRoute == NetworkRoute.OFFLINE)
            try {
                session.request().net("192.168.0.0/16:443", DomainAccess.ALLOW).build().use {
                    error("Exceeded the owner's subnet")
                }
            } catch (expected: CageforgePermissionException) {
                check(expected.code == "approval_ceiling_exceeded")
            }
            fun nextRules() = session.command(command).request().build().use { it.current.requestedDomains }
            for (access in listOf(DomainAccess.ALLOW, DomainAccess.DENY, DomainAccess.ALLOW)) {
                session.request().net(target, access).build().use { request ->
                    val delta = if (access == DomainAccess.ALLOW) request.additional else request.revoked
                    check(delta.network == listOf(target) && delta.filesystem.isEmpty())
                    val before = request.current.requestedDomains
                    val after = request.proposed.requestedDomains
                    host.approve(request, PermissionScope.SESSION).use { grant ->
                        // Only apply changes the next command's policy.
                        check(nextRules() == before)
                        try {
                            session.apply(grant)
                        } catch (failure: CageforgeLaunchException) {
                            // Windows without PSEC must leave the session offline.
                            if (!WindowsSetup.isSupported() || before.isNotEmpty() ||
                                failure.code != "windows_psec_unavailable"
                            ) throw failure
                            check(failure.category == "unsupported")
                            check(session.networkRoute == NetworkRoute.OFFLINE)
                            check(nextRules() == before)
                            println("session-subnet=offline")
                            return
                        }
                        check(nextRules() == after)
                    }
                }
            }
        }
    }
    println("session-subnet=ok")
}

private fun Session.change(host: PermissionApprover, path: Path, before: Access, after: Access) {
    request().path(path, after).build().use { request ->
        check(request.target == RequestTarget.FUTURE_COMMANDS)
        check(request.scopes == listOf(PermissionScope.SESSION))
        check(request.changes == listOf(PermissionChange.Filesystem(path, before, after)))
        val delta = if (after == Access.READ) request.additional else request.revoked
        check(delta.filesystem.any { it.operation == FilesystemOperation.READ })
        host.approve(request, PermissionScope.SESSION).use { apply(it) }
    }
}

private fun Output.expect(value: String) {
    check(exitCode == 0 && !stdoutTruncated && !stderrTruncated)
    check(stdout.decodeToString().trim() == "error $value")
}

private fun Output.expectDenial() {
    check(exitCode != null && exitCode != 0 && stdout.isEmpty())
}
