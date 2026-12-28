// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke

import ai.cageforge.Access
import ai.cageforge.Cageforge
import ai.cageforge.CageforgeConfigurationException
import ai.cageforge.CageforgeException
import ai.cageforge.CageforgeLaunchException
import ai.cageforge.CageforgeWindowsSetupException
import ai.cageforge.Diagnostic
import ai.cageforge.Output
import ai.cageforge.PermissionApprover
import ai.cageforge.PermissionScope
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
    Cageforge.fromTomlFile(Path.of(profile)).use { sandbox ->
        sandbox.start().use { session ->
            session.checkOptions(tool, backend == "mxc")
            session.checkSession(tool, Path.of(reports))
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

private fun checkGateway() {
    val root = Files.createTempDirectory("gateway ").toRealPath()
    val file = root.resolve("gateway.toml")
    try {
        val source = checkNotNull(object {}.javaClass.getResourceAsStream("/network-gateway.toml")).use {
            it.readAllBytes().decodeToString()
        } + "\n[profiles.gateway-base.approval]\nmode = \"preflight\"\n"
        val context = RuntimeContext(root)
        Files.writeString(file, source)
        for (name in listOf("gateway-base", "restricted-network", null)) {
            val expected = "\"dns_timeout_ms\":" + if (name == "gateway-base") "1200" else "750"
            for (disk in listOf(false, true)) {
                val gateway = if (disk) Cageforge.fromTomlFile(file, name) else Cageforge.fromToml(source, name, context)
                gateway.use {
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
    command(listOf(tool, "argv") + args).output().expect(0, args.joinToString("\u0000", postfix = "\u0000"))
    val env = listOf(tool, "env", VARIABLE)
    command(env).env(VARIABLE, "override").output().expect(0, "override")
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
    val read = listOf(tool, "read", path)
    command().output().expect(0, "application")
    command(read).output().expect(7, "")
    for (access in listOf(Access.READ, Access.DENY)) {
        val grant = access == Access.READ
        command(listOf(tool, "read-after-stdin", path))
            .stdin(StdioMode.PIPE).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
            .timeout(Duration.ofSeconds(60)).spawn().use { old ->
                val output = checkNotNull(old.stdout)
                check(output.read() == 'R'.code && !isIdle())
                request().path(reports, access).build().use { change ->
                    PermissionApprover().approve(change, PermissionScope.SESSION).use { apply(it) }
                }
                command(read).output().expect(if (grant) 0 else 7, if (grant) VERIFIED else "")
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
    check(exitCode == code && stdout.contentEquals(bytes.encodeToByteArray()))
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
        child.kill()
        checkNotNull(child.waitFor(Duration.ofSeconds(30)))
    }
    close(Duration.ofSeconds(30))
    close(Duration.ofSeconds(30))
}
