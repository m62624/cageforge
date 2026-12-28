// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.util.Locale

/** See [Windows setup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection). */
enum class WindowsSetupTarget {
    AUTO,

    /** Prepare MXC Proxy without creating local users. */
    MXC,

    /** Create two local accounts. Large projects can start more slowly than with MXC. */
    ACL,

    /** Prepare both backends with the same two ACL accounts. */
    BOTH,
}

/** Explicit Windows provisioning operations. Installation may display UAC. */
object WindowsSetup {
    /** Returns whether the current JVM belongs to the Windows OS family. */
    @JvmStatic
    fun isSupported(): Boolean =
        System.getProperty("os.name")
            .lowercase(Locale.ROOT)
            .contains("windows")

    /** Add components without removing an installed backend. Auto prefers MXC. */
    @JvmStatic
    @JvmOverloads
    fun install(backend: WindowsSetupTarget = WindowsSetupTarget.AUTO) {
        requireWindows()
        NativeBridge.nativeWindowsInstall(NativeLoader.load().toString(), backend.name)
    }

    /**
     * Check setup without installing or repairing it.
     * Set [usesProxy] for Proxy. Offline and Direct use the default.
     */
    @JvmStatic
    @JvmOverloads
    fun status(
        backend: WindowsBackendMode = WindowsBackendMode.AUTO,
        usesProxy: Boolean = false,
    ): WindowsSetupStatus {
        requireWindows()
        val raw = NativeBridge.nativeWindowsSetupStatus(NativeLoader.load().toString(), backend.name.lowercase(), usesProxy)
        if (raw.size !in 6..8) throw CageforgeWindowsSetupException("Invalid Windows setup status")
        return try {
            WindowsSetupStatus(
                state = WindowsSetupState.valueOf(raw[0].uppercase()),
                staleReason = raw[1].takeIf { it.isNotEmpty() }?.let { WindowsSetupStaleReason.valueOf(it.uppercase()) },
                selectedBackend = WindowsBackendMode.valueOf(raw[2].uppercase()),
                requiresSetup = raw[3].toBooleanStrict(),
                installTarget = raw[4].takeIf { it.isNotEmpty() }?.let { WindowsSetupTarget.valueOf(it.uppercase()) },
                hint = raw[5].ifEmpty { null },
                installedBackends = raw.drop(6).map { WindowsBackendMode.valueOf(it.uppercase()) }.toSet(),
            )
        } catch (_: IllegalArgumentException) {
            throw CageforgeWindowsSetupException("Invalid Windows setup status")
        }
    }

    /**
     * Requires a ready setup and allows recovery of interrupted state updates.
     * Throws a typed native error on failure.
     */
    @JvmStatic
    fun verify() {
        requireWindows()
        NativeBridge.nativeWindowsVerify(NativeLoader.load().toString())
    }

    /**
     * Read this installation's [automatic ACL cleanup settings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance).
     * Check [WindowsMaintenanceStatus.issue] before editing.
     */
    @JvmStatic
    fun maintenance(): WindowsMaintenanceStatus {
        requireWindows()
        return WindowsMaintenanceSettings.decode(NativeBridge.nativeWindowsMaintenance(NativeLoader.load().toString()))
    }

    /**
     * Atomically update ACL cleanup for all projects in this installation.
     * Pass a copy of the settings from [maintenance]. If another application
     * changed the file, read the new settings and review them before retrying.
     */
    @JvmStatic
    fun updateMaintenance(settings: WindowsMaintenanceSettings): WindowsMaintenanceStatus {
        requireWindows()
        return settings.update(NativeLoader.load().toString())
    }

    /** Read the persistent project list without changing permissions. */
    @JvmStatic
    fun stats(): WindowsSetupStats {
        requireWindows()
        val raw = NativeBridge.nativeWindowsStats(NativeLoader.load().toString())
        val projects = raw.drop(3).chunked(3).map { WindowsProject(it[0], it[1], it[2].toLong()) }
        return WindowsSetupStats(raw[0].toLong(), raw[1].toLong(), raw[2].toBooleanStrict(), projects)
    }

    /** Restore permissions for one project. Use dryRun to preview the changes. */
    @JvmStatic
    @JvmOverloads
    fun prune(
        project: String,
        dryRun: Boolean = false,
    ): WindowsPruneReport = cleanup(project, dryRun)

    /** Restore all projects and keep the installation. */
    @JvmStatic
    @JvmOverloads
    fun pruneAll(dryRun: Boolean = false): WindowsPruneReport = cleanup(null, dryRun)

    private fun cleanup(
        project: String?,
        dryRun: Boolean,
    ): WindowsPruneReport {
        requireWindows()
        val raw = NativeBridge.nativeWindowsPrune(NativeLoader.load().toString(), project, project == null, dryRun)
        return WindowsPruneReport(raw[0].toLong(), raw[1].toLong())
    }

    /**
     * Remove Windows setup, including any ACL accounts. Stop all sandboxes first.
     * A repeat call retries saved permissions, even after setup is gone.
     */
    @JvmStatic
    fun uninstall(): WindowsUninstallReport {
        requireWindows()
        return recoveryReport(NativeBridge.nativeWindowsUninstall(NativeLoader.load().toString()))
    }

    /** Retry saved permissions from past installations without removing the current setup. */
    @JvmStatic
    fun pruneRecovery(): WindowsUninstallReport = pruneRecovery(discard = false, dryRun = false)

    /**
     * Set [dryRun] to count saved records without changes.
     * Set [discard] to permanently forget them without restoring permissions.
     */
    @JvmStatic
    fun pruneRecovery(
        discard: Boolean,
        dryRun: Boolean,
    ): WindowsUninstallReport {
        requireWindows()
        return recoveryReport(NativeBridge.nativeWindowsPruneRecovery(NativeLoader.load().toString(), discard, dryRun))
    }

    private fun recoveryReport(raw: Array<String>): WindowsUninstallReport {
        val restored = raw.getOrNull(0)?.toLongOrNull()
        val unresolved = raw.getOrNull(1)?.toLongOrNull()
        if (raw.size != 2 || restored == null || restored < 0 || unresolved == null || unresolved < 0) {
            throw CageforgeWindowsSetupException("Invalid Windows uninstall report")
        }
        return WindowsUninstallReport(restored, unresolved)
    }

    private fun requireWindows() {
        if (!isSupported()) {
            throw UnsupportedPlatformException("Windows setup is available only on Windows")
        }
    }
}

/** Read-back state of the owner-scoped Windows Cageforge setup. */
enum class WindowsSetupState {
    MISSING,
    STALE,
    READY,
}

/** Why this installation is not ready. */
enum class WindowsSetupStaleReason {
    VERSION,
    OWNER,
    ACCOUNT_IDENTITY,

    /** Install keeps ACL. Check [WindowsSetupStatus.hint] before switching to MXC. */
    LEGACY_ACL,
}

/**
 * [selectedBackend] resolves AUTO. Only a ready setup lists [installedBackends].
 * [hint] gives the next step for stale setup. It is null for missing and ready setup.
 * [requiresSetup] is true for ACL and MXC Proxy, even when setup is ready.
 * [installTarget] names a missing component. It is null for stale state or when no installation is needed.
 */
data class WindowsSetupStatus(
    val state: WindowsSetupState,
    val staleReason: WindowsSetupStaleReason?,
    val hint: String?,
    val installedBackends: Set<WindowsBackendMode>,
    val selectedBackend: WindowsBackendMode,
    val requiresSetup: Boolean,
    val installTarget: WindowsSetupTarget?,
)

/** Registered project and number of distinct policies. */
data class WindowsProject(val id: String, val root: String, val profiles: Long)

/** Protected journal size and ownership information. */
data class WindowsSetupStats(val databaseBytes: Long, val objects: Long, val unassigned: Boolean, val projects: List<WindowsProject>)

/** Planned or verified changes to managed objects. */
data class WindowsPruneReport(val restored: Long, val shared: Long)

/**
 * [restored] counts records resolved or explicitly discarded. A preview returns zero.
 * [unresolved] counts records still saved. Call [WindowsSetup.pruneRecovery] when the originals are available.
 */
data class WindowsUninstallReport(val restored: Long, val unresolved: Long)
