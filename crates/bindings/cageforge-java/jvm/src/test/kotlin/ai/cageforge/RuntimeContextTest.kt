// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class RuntimeContextTest {
    @Test
    fun linuxGuiIsAnOwnerOption() {
        val builder = Cageforge.builder()
        assertEquals(builder, builder.linuxGui(LinuxGuiMode.WAYLAND))
        if (!Cageforge.nativeTarget().startsWith("linux-")) {
            assertFailsWith<UnsupportedPlatformException> { builder.build() }
        }
    }

    @Test
    fun keepsAbsoluteRuntimeDirectory() {
        val runtimeDirectory = Path.of(System.getProperty("java.io.tmpdir"), "workspace")
        val minimalDirectory = runtimeDirectory.resolve("minimal")
        val context = RuntimeContext(runtimeDirectory, minimalDirectory)
        assertEquals(runtimeDirectory, context.currentDirectory)
        assertEquals(minimalDirectory, context.minimalPath)
    }

    @Test
    fun rejectsRelativeRuntimeDirectory() {
        assertFailsWith<IllegalArgumentException> { RuntimeContext(Path.of("relative")) }
    }

    @Test
    fun configurationExceptionKeepsStructuredDiagnosticFields() {
        val error =
            CageforgeConfigurationException(
                "invalid configuration",
                "invalid_value",
                "/tmp/tool.toml",
                "broken",
                "macos",
                "command.program",
                12,
                3,
            )
        assertEquals("invalid_value", error.code)
        assertEquals("/tmp/tool.toml", error.configPath)
        assertEquals("broken", error.profile)
        assertEquals("macos", error.platform)
        assertEquals("command.program", error.field)
        assertEquals(12, error.line)
        assertEquals(3, error.column)
    }

    @Test
    fun launchExceptionKeepsNativeSourceFields() {
        val error =
            CageforgeLaunchException(
                "native launch failed",
                "macos_program_requires_read",
                "/tmp/tool.toml",
                "tool",
                "macos",
                "command.program",
                8,
                1,
                "/opt/tool/bin/runner --worker one",
            )
        assertEquals("macos_program_requires_read", error.code)
        assertEquals("/tmp/tool.toml", error.configPath)
        assertEquals("tool", error.profile)
        assertEquals("macos", error.platform)
        assertEquals("command.program", error.field)
        assertEquals(8, error.line)
        assertEquals(1, error.column)
        assertEquals("/opt/tool/bin/runner --worker one", error.command)
    }

    @Test
    fun windowsMaintenanceUsesImmutableSettingsAndCheckedFields() {
        val path = Path.of(System.getProperty("java.io.tmpdir"), "maintenance.toml")
        val fields = arrayOf(path.toString(), "true", "", "", "0", "opaque", "true", "24", "30", "512", "384", "60")
        val status = WindowsMaintenanceSettings.decode(fields)
        assertEquals(path, status.path)
        assertEquals(true, status.usesDefaults)
        assertEquals(null, status.issue)
        assertEquals(null, status.lastCleanupUnixSeconds)
        assertEquals(0L, status.deferredRecords)
        val original = status.settings
        val copy =
            original.withEnabled(false).withCheckIntervalHours(12).withUnusedDays(14)
                .withMaxDatabaseMib(1024).withTargetDatabaseMib(768).withIdleSeconds(90)
        assertEquals(true, original.enabled)
        assertEquals(30L, original.unusedDays)
        assertEquals(false, copy.enabled)
        assertEquals(12L, copy.checkIntervalHours)
        assertEquals(14L, copy.unusedDays)
        assertEquals(1024L, copy.maxDatabaseMib)
        assertEquals(768L, copy.targetDatabaseMib)
        assertEquals(90L, copy.idleSeconds)
        if (!WindowsSetup.isSupported()) {
            assertFailsWith<UnsupportedPlatformException> { WindowsSetup.updateMaintenance(copy) }
            assertFailsWith<UnsupportedPlatformException> { WindowsSetup.updateMaintenance(copy, helpers = null) }
        }
        fields[1] = "false"
        fields[2] = "Invalid setting"
        fields[3] = "1700000000"
        fields[4] = "42"
        val paused = WindowsMaintenanceSettings.decode(fields)
        assertEquals("Invalid setting", paused.issue)
        assertEquals(1_700_000_000L, paused.lastCleanupUnixSeconds)
        assertEquals(42L, paused.deferredRecords)
        for ((index, invalid) in listOf(0 to "relative", 1 to "yes", 3 to "-1", 4 to "x", 6 to "1", 7 to "4294967296")) {
            val bad = fields.copyOf().apply { this[index] = invalid }
            assertFailsWith<CageforgeWindowsSetupException> { WindowsMaintenanceSettings.decode(bad) }
        }
        assertFailsWith<CageforgeWindowsSetupException> { WindowsMaintenanceSettings.decode(emptyArray()) }
    }

    @Test
    fun windowsSetupIsTypedAndNonDestructiveOnNonWindows() {
        if (WindowsSetup.isSupported()) return
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.install() }
        WindowsSetupTarget.entries.forEach { target ->
            assertFailsWith<UnsupportedPlatformException> { WindowsSetup.install(target) }
        }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.status() }
        WindowsBackendMode.entries.forEach { backend ->
            assertFailsWith<UnsupportedPlatformException> { WindowsSetup.status(backend, usesProxy = true) }
        }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.verify() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.maintenance() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.stats() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.prune("project") }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.pruneAll() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.uninstall() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.pruneRecovery() }
        assertFailsWith<UnsupportedPlatformException> { WindowsSetup.pruneRecovery(discard = true, dryRun = true) }
    }
}
