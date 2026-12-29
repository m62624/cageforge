// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path

/**
 * Read-only snapshot for the current user's Windows ACL installation.
 *
 * [path] locates maintenance.toml. [usesDefaults] indicates a missing file.
 * If [issue] reports invalid settings, automatic cleanup pauses and [settings]
 * supplies built-in values for repair. [lastCleanupUnixSeconds] is null until
 * the first cleanup. [deferredRecords] counts records left for a later cleanup.
 */
class WindowsMaintenanceStatus internal constructor(
    val path: Path,
    val settings: WindowsMaintenanceSettings,
    val usesDefaults: Boolean,
    val issue: String?,
    val lastCleanupUnixSeconds: Long?,
    val deferredRecords: Long,
)

/**
 * Immutable settings shared by every application using this Windows ACL installation.
 * Start with [WindowsSetup.maintenance]. Each with-method returns a new copy.
 */
class WindowsMaintenanceSettings private constructor(
    private val revision: String,
    val enabled: Boolean,
    val checkIntervalHours: Long,
    val unusedDays: Long,
    val maxDatabaseMib: Long,
    val targetDatabaseMib: Long,
    val idleSeconds: Long,
) {
    /** Toggle automatic cleanup. Manual prune remains available. */
    fun withEnabled(enabled: Boolean): WindowsMaintenanceSettings = copy(enabled = enabled)

    /** Set the interval between checks in hours. */
    fun withCheckIntervalHours(hours: Long): WindowsMaintenanceSettings = copy(checkIntervalHours = hours)

    /** Set how many days to retain unused permissions. */
    fun withUnusedDays(days: Long): WindowsMaintenanceSettings = copy(unusedDays = days)

    /** Start size-based cleanup above this many MiB. */
    fun withMaxDatabaseMib(mib: Long): WindowsMaintenanceSettings = copy(maxDatabaseMib = mib)

    /** Set the cleanup goal in MiB. Choose a value below [maxDatabaseMib]. */
    fun withTargetDatabaseMib(mib: Long): WindowsMaintenanceSettings = copy(targetDatabaseMib = mib)

    /** Prefer cleanup after this many quiet seconds. */
    fun withIdleSeconds(seconds: Long): WindowsMaintenanceSettings = copy(idleSeconds = seconds)

    private fun copy(
        enabled: Boolean = this.enabled,
        checkIntervalHours: Long = this.checkIntervalHours,
        unusedDays: Long = this.unusedDays,
        maxDatabaseMib: Long = this.maxDatabaseMib,
        targetDatabaseMib: Long = this.targetDatabaseMib,
        idleSeconds: Long = this.idleSeconds,
    ) = WindowsMaintenanceSettings(revision, enabled, checkIntervalHours, unusedDays, maxDatabaseMib, targetDatabaseMib, idleSeconds)

    @JvmSynthetic
    internal fun update(
        directory: String?,
        helpers: Long,
    ): WindowsMaintenanceStatus =
        decode(
            NativeBridge.nativeWindowsUpdateMaintenance(
                directory,
                helpers,
                revision,
                enabled,
                checkIntervalHours,
                unusedDays,
                maxDatabaseMib,
                targetDatabaseMib,
                idleSeconds,
            ),
        )

    internal companion object {
        @JvmSynthetic
        fun decode(raw: Array<String>): WindowsMaintenanceStatus =
            try {
                require(raw.size == 12)
                val path = Path.of(raw[0])
                require(path.isAbsolute)
                WindowsMaintenanceStatus(
                    path = path,
                    usesDefaults = raw[1].toBooleanStrict(),
                    issue = raw[2].ifEmpty { null },
                    lastCleanupUnixSeconds = raw[3].takeIf { it.isNotEmpty() }?.toLong()?.also { require(it >= 0) },
                    deferredRecords = raw[4].toLong().also { require(it >= 0) },
                    settings =
                        WindowsMaintenanceSettings(
                            revision = raw[5],
                            enabled = raw[6].toBooleanStrict(),
                            checkIntervalHours = raw[7].toUInt().toLong(),
                            unusedDays = raw[8].toUInt().toLong(),
                            maxDatabaseMib = raw[9].toUInt().toLong(),
                            targetDatabaseMib = raw[10].toUInt().toLong(),
                            idleSeconds = raw[11].toUInt().toLong(),
                        ),
                )
            } catch (_: IllegalArgumentException) {
                throw CageforgeWindowsSetupException("Invalid Windows maintenance status")
            }
    }
}
