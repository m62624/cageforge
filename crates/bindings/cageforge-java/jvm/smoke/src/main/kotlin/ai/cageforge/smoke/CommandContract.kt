// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke

import ai.cageforge.Access
import ai.cageforge.Cageforge
import ai.cageforge.CageforgeConfigurationException
import ai.cageforge.CageforgeException
import ai.cageforge.CageforgeLaunchException
import ai.cageforge.CageforgeWindowsSetupException
import ai.cageforge.CommandRequest
import ai.cageforge.Diagnostic
import ai.cageforge.DomainAccess
import ai.cageforge.EnvironmentBase
import ai.cageforge.EnvironmentFilterAction
import ai.cageforge.GatewayConfig
import ai.cageforge.GrantId
import ai.cageforge.LinuxGuiMode
import ai.cageforge.NetworkLimits
import ai.cageforge.NetworkMode
import ai.cageforge.NetworkRoute
import ai.cageforge.NetworkUsage
import ai.cageforge.Output
import ai.cageforge.PermissionApprover
import ai.cageforge.PermissionChange
import ai.cageforge.PermissionMode
import ai.cageforge.PermissionScope
import ai.cageforge.PolicyCeiling
import ai.cageforge.RuntimeContext
import ai.cageforge.Session
import ai.cageforge.StdioMode
import ai.cageforge.WindowsSetup
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

private const val VARIABLE = "CAGEFORGE_FIXTURE_VAR"
private const val VERIFIED = "verified\r\n"
private const val LIMIT = 1_048_576

fun main(args: Array<String>) {
    checkGateway()
    if (args.isEmpty()) return
    val (profile, tool, reports, backend) = args
    if (WindowsSetup.isSupported() && backend == "acl" && System.getenv("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") == "1") {
        checkMaintenance()
    }
    val root = Path.of(profile).parent
    val source = checkNotNull(object {}.javaClass.getResourceAsStream("/permission-ceiling-shared.toml")).use {
        it.readAllBytes().decodeToString()
    }
    Cageforge.permissionRequest(source, "review", RuntimeContext(root)).use { review ->
        val app = root.resolve("app").toString()
        check(review.filesystem.filter { it.second == app }.map { it.first } == listOf("read"))
    }
    val limit = "[ceilings.owner.environment]\nremove = [\"$VARIABLE\"]"
    PolicyCeiling.fromToml(limit, "owner", RuntimeContext(root)).use { owner ->
        Cageforge.fromTomlFile(Path.of(profile), ceiling = owner).use { sandbox ->
            sandbox.start().use { session ->
                try {
                    session.command().check()
                    error("Owner accepted the template's forbidden assignment")
                } catch (denied: CageforgeConfigurationException) {
                    denied.checkedReport("composition_environment_override_denied")
                }
                session.command(listOf(tool, "env", VARIABLE)).envRemove(VARIABLE).output().expect(7, "")
            }
        }
    }
    Cageforge.fromTomlFile(Path.of(profile)).use { sandbox ->
        sandbox.start().use { session ->
            check(sandbox.gateway == RuntimeContract.SESSION_GATEWAY)
            check(session.gateway == RuntimeContract.SESSION_GATEWAY)
            session.checkNetworkLimits(sandbox)
            session.checkOptions(tool, backend == "mxc")
            session.checkSession(tool, Path.of(reports))
            check(session.networkLimits == NetworkLimits())
            session.closeRetry(tool)
        }
    }
    println("kotlin-runtime-contract=ok")
}

private fun checkMaintenance() {
    val original = WindowsSetup.maintenance()
    check(original.path.fileName.toString() == "maintenance.toml" && !original.usesDefaults && original.issue == null)
    check(original.settings.enabled && original.settings.unusedDays == 30L)
    val updated = WindowsSetup.updateMaintenance(original.settings.withUnusedDays(14).withMaxDatabaseMib(1024))
    check(updated.settings.unusedDays == 14L && updated.settings.maxDatabaseMib == 1024L)
    check(updated.settings.targetDatabaseMib == 384L && original.settings.unusedDays == 30L)
    try {
        WindowsSetup.updateMaintenance(original.settings.withEnabled(false))
        error("A stale settings update succeeded")
    } catch (failure: CageforgeWindowsSetupException) {
        failure.checkedReport("windows_setup_maintenance_conflict")
    }
    check(WindowsSetup.maintenance().settings.enabled)
    WindowsSetup.updateMaintenance(updated.settings.withUnusedDays(30).withMaxDatabaseMib(512))
}

private fun Session.checkNetworkLimits(sandbox: Cageforge) {
    check(linuxGui == LinuxGuiMode.DISABLED && linuxGui == sandbox.linuxGui)
    val initial = NetworkLimits(104_857_600, 4)
    val requested = initial.copy(bytes = 524_288_000)
    check(networkRoute == NetworkRoute.OFFLINE && networkRoute == sandbox.networkRoute)
    check(sandbox.networkLimits == initial && networkLimits == initial)
    for (limits in listOf(requested, NetworkLimits())) {
        val previous = networkLimits
        request().networkLimits(limits).build().use { change ->
            check(change.current.networkLimits == previous && change.proposed.networkLimits == limits)
            check(change.changes.single() == PermissionChange.NetworkLimits(previous, limits))
            PermissionApprover().approve(change, PermissionScope.SESSION).use { decision ->
                check(networkLimits == previous)
                apply(decision)
            }
        }
        check(networkLimits == limits && networkUsage == NetworkUsage(0, 0))
        check(gateway == sandbox.gateway && sandbox.networkLimits == initial)
    }
}

private fun checkSubnet(context: RuntimeContext) {
    val v6 = "[fd12:3456::/48]:8000-8099"
    val initial = "[fd12:3456::/49]:8000-8099"
    val allow = DomainAccess.ALLOW
    PolicyCeiling.builder().net(v6, allow).build(context).use { owner ->
        Cageforge.builder().approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
            .net(initial, allow).ceiling(owner).build(context).use { sandbox ->
                sandbox.command(listOf("client")).request().net("[FD12:3456:0::/48]:8000-8099", allow).build().use { request ->
                    check(request.additional.network == listOf("[fd12:3456:0:8000::/49]:8000-8099"))
                    check("\"network_request\"" in request.reviewJson)
                }
            }
    }
}

private fun checkReview(context: RuntimeContext) {
    val root = context.currentDirectory
    val host = "api.example.org:443"
    val builder = Cageforge.builder().path(root, Access.READ).approval(PermissionMode.PREFLIGHT)
        .currentDir(root).env(VARIABLE, "original").env(VARIABLE, "last")
        .net(host, DomainAccess.ALLOW).offline()
    builder.build(context).use { check(it.networkRoute == NetworkRoute.OFFLINE) }
    builder.net(host, DomainAccess.ALLOW).build(context).use { check(it.networkRoute == NetworkRoute.PROXY) }
    val profile = builder.toToml()
    PolicyCeiling.builder().paths(emptyList(), Access.READ).offline().build(context).use { owner ->
        check(owner.layers.single().source.filesystem)
        Cageforge.permissionRequest(profile, context = context, ceiling = owner).use { request ->
            check(request.filesystem.none { it.first == "read" && it.second == root.toString() })
            check(request.architecture.isNotEmpty() && request.manifestDigest.isNotEmpty())
            PermissionApprover().approve(request, PermissionScope.SESSION).use { grant ->
                val windows = profile.replace("\n", "\r\n")
                Cageforge.permissionRequest(windows, context = context, ceiling = owner).use { same ->
                    check(same.configDigest == request.configDigest && same.grantId == request.grantId)
                    check(grant.matches(same) && grant.scope == PermissionScope.SESSION && grant.isValidAt(grant.issuedAt))
                    check(grant.approved.network.isEmpty())
                }
            }
        }
    }
    PolicyCeiling.builder().offline().build(context).use { owner ->
        check(!owner.layers.single().source.filesystem)
        builder.ceiling(owner).build(context).use { sandbox ->
            sandbox.command(listOf("tool")).request().build().use { review ->
                check(review.current.route == NetworkRoute.OFFLINE && review.current.permissions.network.isEmpty())
                check(review.current.requestedNetworkMode == NetworkMode.ENABLED)
                check(review.current.requestedDomains.single().domain == host)
                check(review.currentDir == root && review.environmentBase == EnvironmentBase.CORE)
                check(review.environmentOverrides.single().value == "last" && review.environmentFilters.isEmpty())
                check(GrantId.fromHex(review.grantId.value) == review.grantId)
            }
            val command = CommandRequest.of("tool").envRemove(VARIABLE).env(VARIABLE, "")
            sandbox.command(command).request().build().use { review ->
                check(command.overrides.single().value == "" && review.environmentOverrides.single().value == "")
            }
        }
    }
}

private fun checkTemplateFiles(context: RuntimeContext) {
    val file = context.currentDirectory.resolve("example.toml")
    try {
        val names: List<String> = Cageforge.templateNames()
        check(names == ReviewContract.TEMPLATE_NAMES) { "Unexpected TOML catalog order $names" }
        for (name in names) {
            Files.writeString(file, Cageforge.templateToml(name))
            Cageforge.checkTomlFile(file, name)
        }
    } finally {
        Files.deleteIfExists(file)
    }
}

private fun checkProfiles(context: RuntimeContext) {
    val source = ReviewContract.fixture("toml")
    try {
        Cageforge.checkToml(source)
        error("A string with relative paths needs a host context")
    } catch (failure: CageforgeConfigurationException) {
        failure.checkedReport("config_missing_base")
    }
    for (expected in ReviewContract.profileCases()) {
        val name = expected.name()
        check(Cageforge.profileDescription(source, name) == expected.description())
        Cageforge.checkToml(source, name, context)
        Cageforge.fromToml(source, name, context).use { sandbox ->
            check(sandbox.networkLimits.connections == expected.connections())
            check(sandbox.gateway.dnsTimeout == Duration.ofMillis(expected.dnsTimeoutMs()))
            sandbox.command().request().build().use { command ->
                val app = context.currentDirectory.resolve("app")
                check(command.currentDir == app.resolve("command"))
                check(command.environmentOverrides.single().value == "fixture")
                check(command.filesystem.any { (op, path) -> op == "read" && Path.of(path) == app.resolve("readonly") })
                check(command.filesystem.any { (op, path) -> op == "deny" && path.startsWith("glob:") })
                check(command.filesystem.none { it.second == context.currentDirectory.toString() })
            }
        }
    }
}

private fun checkLinuxGui(context: RuntimeContext) {
    val linux = Cageforge.nativeTarget().startsWith("linux-")
    val example = checkNotNull(object {}.javaClass.getResourceAsStream("/linux-desktop.toml")).use {
        it.readAllBytes().decodeToString()
    }
    Cageforge.permissionRequest(example, null, context).use { request ->
        check(request.linuxGui == if (linux) LinuxGuiMode.AUTO else LinuxGuiMode.DISABLED)
    }
    if (linux) {
        val builder = Cageforge.builder().linuxGui(LinuxGuiMode.X11).net("example.org:443", DomainAccess.ALLOW)
        builder.build(context).use { sandbox ->
            Cageforge.fromToml(builder.toToml(), context = context).use { profile ->
                check(sandbox.networkRoute == NetworkRoute.PROXY && profile.networkRoute == sandbox.networkRoute)
                check(sandbox.linuxGui == LinuxGuiMode.X11 && profile.linuxGui == sandbox.linuxGui)
            }
        }
    }
    for (mode in LinuxGuiMode.entries) {
        val builder = Cageforge.builder().linuxGui(mode).approval(PermissionMode.PREFLIGHT)
        val expected = if (linux) mode else LinuxGuiMode.DISABLED
        Cageforge.fromToml(builder.toToml(), context = context).use { profile ->
            check(profile.linuxGui == expected)
        }
        if (!linux && mode != LinuxGuiMode.DISABLED) continue
        builder.build(context).use { sandbox ->
            check(sandbox.linuxGui == mode)
            sandbox.command(listOf("tool")).request().build().use { request ->
                check(request.current.linuxGui == mode && request.proposed.linuxGui == mode)
                check(request.reviewJson.contains("\"linux_gui\"") == (mode != LinuxGuiMode.DISABLED))
            }
        }
    }
}

private fun checkGateway() {
    val root = Files.createTempDirectory("gateway ").toRealPath()
    val file = root.resolve("gateway.toml")
    try {
        val source = checkNotNull(object {}.javaClass.getResourceAsStream("/network-gateway.toml")).use {
            it.readAllBytes().decodeToString()
        } + "\n[profiles.gateway-base.approval]\nmode = \"preflight\"\n[profiles.gateway-base.network_limits]\nconnections = 3\n"
        val context = RuntimeContext(root)
        checkTemplateFiles(context)
        checkLinuxGui(context)
        checkProfiles(context)
        checkReview(context)
        checkSubnet(context)
        val owner = """
            [ceilings.trusted.environment]
            inherit = "core"
            filters = { "SECRET*" = "exclude" }
            remove = ["PRIVATE_VAR"]
        """.trimIndent()
        val layer = PolicyCeiling.fromToml(owner, "trusted", context).use { it.layers.single() }
        check(layer.source.environment && !layer.source.filesystem && !layer.source.network)
        check(layer.source.name == "trusted" && layer.source.baseDirectory == root)
        check(layer.environmentBase == EnvironmentBase.CORE)
        check(layer.environmentFilters.single().pattern == "SECRET*")
        check(layer.environmentFilters.single().action == EnvironmentFilterAction.EXCLUDE)
        check(layer.removedVariables == listOf("PRIVATE_VAR") && "PRIVATE_VAR" !in layer.toString())
        Files.writeString(file, source)
        for (name in listOf("gateway-base", "restricted-network", null)) {
            val expected = "\"dns_timeout_ms\":" + if (name == "gateway-base") "1200" else "750"
            val base = name == "gateway-base"
            val limits = GatewayConfig(
                Duration.ofMillis(1500), Duration.ofMillis(if (base) 1200 else 750),
                Duration.ofMillis(2500), Duration.ofSeconds(4), Duration.ofSeconds(30),
                32, 16, 8, 16_384, if (base) 1_048_576L else null,
            )
            Cageforge.checkTomlFile(file, name)
            for (disk in listOf(false, true)) {
                val gateway = if (disk) Cageforge.fromTomlFile(file, name) else Cageforge.fromToml(source, name, context)
                gateway.use {
                    check(it.gateway == limits && it.networkLimits == NetworkLimits(connections = 3))
                    val explanation = it.explain()
                    check(expected + "," in explanation || expected + "}" in explanation)
                }
            }
        }
        val invalid = source.replace("dns_timeout_ms = 750", "dns_timeout_ms = 0")
        Files.writeString(file, invalid)
        for (disk in listOf(false, true)) {
            try {
                val gateway = if (disk) Cageforge.fromTomlFile(file) else Cageforge.fromToml(invalid, context = context)
                gateway.use { error("Zero DNS timeout accepted") }
            } catch (failure: CageforgeConfigurationException) {
                val report = checkNotNull(failure.diagnostic)
                check(failure.category == "configuration" && failure.code == "invalid_value")
                check(failure.code == report.code && failure.category == report.category)
                check(failure.profile == "restricted-network" && failure.field == "network.gateway.dns_timeout_ms")
                check(report.stage == "config_resolve")
            }
        }
        println("kotlin-gateway-timeout=ok")
    } finally {
        Files.deleteIfExists(file)
        Files.delete(root)
    }
}

private fun CageforgeException.checkedReport(expectedCode: String): Diagnostic {
    val report = checkNotNull(diagnostic)
    check(report.code == expectedCode && code == report.code && category == report.category) {
        "Expected $expectedCode, exception returned $code / $category, report $diagnosticJson"
    }
    return report
}

private fun Session.checkOptions(tool: String, mxc: Boolean) {
    val args = listOf("", "two words", "a\"b", "c\\d", "строка")
    val app = Path.of(tool).parent
    val invocation = CommandRequest.of(listOf(tool, "argv") + args).currentDir(app).disableTimeout().backendDefaultTimeout()
    command(invocation).check()
    command(invocation).output().expect(0, args.joinToString("\u0000", postfix = "\u0000"))
    val env = listOf(tool, "env", VARIABLE)
    val independent = CommandRequest.of(env).currentDir(app).environmentBase(EnvironmentBase.CORE)
        .envFilter("SECRET_*", EnvironmentFilterAction.EXCLUDE)
    command(independent.env(VARIABLE, "override")).output().expect(0, "override")
    command(independent).output().expect(7, "")
    check(command(independent).status().exitCode == 7)
    try {
        command(independent.stdout(StdioMode.NULL)).output()
        error("Explicit null stream was ignored")
    } catch (e: CageforgeConfigurationException) {
        e.checkedReport("command_incompatible_streams")
    }
    command(env).env(VARIABLE, "").output().expect(0, "")
    command(env).envRemove(VARIABLE).output().expect(7, "")
    command(env).output().expect(0, "profile")
    val status = command(env).envRemove(VARIABLE).stdout(StdioMode.NULL)
    if (mxc) {
        try {
            status.status()
            error("MXC accepted mixed inherited and null streams")
        } catch (failure: CageforgeLaunchException) {
            val report = failure.checkedReport("windows_mxc_policy")
            check(report.category == "unsupported" && report.stage == "prepare")
        }
        status.stdin(StdioMode.NULL).stderr(StdioMode.NULL)
    }
    check(status.status().exitCode == 7)
    for (n in listOf(LIMIT, LIMIT + 1)) {
        val result = command(listOf(tool, "streams", n.toString())).output()
        check(result.exitCode == 0)
        check(result.stdoutTruncated == (n > LIMIT) && result.stderrTruncated == (n > LIMIT))
        check(result.stdout.contentEquals(ByteArray(LIMIT) { 0xff.toByte() }))
        check(result.stderr.contentEquals(ByteArray(LIMIT) { 0xfe.toByte() }))
    }
    try {
        command(listOf(tool, "sleep", "30")).timeout(Duration.ofMillis(300)).output()
        error("Missing timeout")
    } catch (failure: CageforgeLaunchException) {
        val report = failure.checkedReport(Cageforge.nativeTarget().substringBefore('-') + "_process_timed_out")
        check(report.category == "timeout" && report.stage == "wait")
    }
    if (WindowsSetup.isSupported()) {
        check(isIdle()) { "Timed-out command still registered in the session" }
    }
}

private fun Session.checkSession(tool: String, reports: Path) {
    val path = reports.resolve("job.log").toString()
    val read = CommandRequest.of(tool, "read", path).currentDir(Path.of(tool).parent)
    command().output().expect(0, "application")
    command(read).output().expect(7, "")
    command(read).request().path(reports, Access.READ).build().use { review ->
        review.check()
        PermissionApprover().approve(review, PermissionScope.LAUNCH).use { review.run(it).expect(0, VERIFIED) }
    }
    command(read).output().expect(7, "")
    for (access in listOf(Access.READ, Access.DENY)) {
        val grant = access == Access.READ
        command(listOf(tool, "read-after-stdin", path))
            .stdin(StdioMode.PIPE).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
            .timeout(Duration.ofSeconds(60)).spawn().use { old ->
                val output = checkNotNull(old.stdout)
                check(output.read() == 'R'.code && !isIdle())
                check(gateway == RuntimeContract.SESSION_GATEWAY)
                val deferred = command(read)
                request().path(reports, access).build().use { change ->
                    PermissionApprover().approve(change, PermissionScope.SESSION).use { apply(it) }
                }
                check(gateway == RuntimeContract.SESSION_GATEWAY)
                deferred.output().expect(if (grant) 0 else 7, if (grant) VERIFIED else "")
                check(gateway == RuntimeContract.SESSION_GATEWAY)
                checkNotNull(old.stdin).use { it.write(1) }
                val expected = if (grant) "" else VERIFIED
                check(output.readAllBytes().contentEquals(expected.encodeToByteArray()))
                check(checkNotNull(old.stderr).readAllBytes().isEmpty())
                check(old.waitFor().exitCode == if (grant) 7 else 0)
            }
        if (grant) command().currentDir(reports).output().expect(0, VERIFIED)
        command().output().expect(0, "application")
    }
    check(waitIdle(Duration.ofSeconds(10)))
}

private fun Output.expect(code: Int, bytes: String) {
    check(exitCode == code && status.signal == null && !terminated)
    check(stdout.contentEquals(bytes.encodeToByteArray()))
    check(stderr.isEmpty() && !stdoutTruncated && !stderrTruncated)
}

private fun Session.closeRetry(tool: String) {
    val saved = command()
    val delay = Duration.ofMillis(1)
    command(listOf(tool, "sleep", "30")).spawn().use { child ->
        check(!waitIdle(delay))
        try {
            close(delay)
            error("Closed an active session")
        } catch (failure: CageforgeLaunchException) {
            failure.checkedReport("session_close_timeout")
        }
        check(child.waitFor(delay) == null)
        try {
            saved.spawn().use { error("Admission reopened") }
        } catch (failure: CageforgeLaunchException) {
            failure.checkedReport("session_closed")
        }
        val waiting = child.waitForAsync()
        shutdown()
        val result = checkNotNull(child.waitFor(Duration.ofSeconds(30)))
        check(result == child.tryWait() && result == child.waitFor() && result == waiting.join())
        check(listOf(result.terminated, result.signal != null, result.exitCode != null).count { it } == 1)
    }
    close(Duration.ofSeconds(30))
    close(Duration.ofSeconds(30))
}
