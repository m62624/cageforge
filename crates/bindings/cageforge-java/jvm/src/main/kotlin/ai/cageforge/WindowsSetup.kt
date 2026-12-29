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

/**
 * Install and manage the current user's Windows setup. Installation may display UAC.
 *
 * By default Cageforge uses the helper pair shipped with the JAR. Pass the same
 * verified [NativeHelpers] to install, inspect, use and remove a custom pair.
 * Each call borrows the set until it returns. A failed check never falls back.
 */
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
    fun install(backend: WindowsSetupTarget = WindowsSetupTarget.AUTO) = install(backend, null)

    /** Install the selected pair. Keep using its pins for subsequent setup and launch calls. */
    @JvmStatic
    fun install(
        backend: WindowsSetupTarget = WindowsSetupTarget.AUTO,
        helpers: NativeHelpers?,
    ) = withSetup(helpers) { directory, set ->
        NativeBridge.nativeWindowsInstall(directory, set, backend.name)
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
    ): WindowsSetupStatus = status(backend, usesProxy, null)

    /** Inspect the same installation with the selected pair's hashes. */
    @JvmStatic
    fun status(
        backend: WindowsBackendMode = WindowsBackendMode.AUTO,
        usesProxy: Boolean = false,
        helpers: NativeHelpers?,
    ): WindowsSetupStatus {
        val raw =
            withSetup(helpers) { directory, set ->
                NativeBridge.nativeWindowsSetupStatus(directory, set, backend.name.lowercase(), usesProxy)
            }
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
    @JvmOverloads
    fun verify(helpers: NativeHelpers? = null) = withSetup(helpers, NativeBridge::nativeWindowsVerify)

    /**
     * Read this installation's [automatic ACL cleanup settings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance).
     * Check [WindowsMaintenanceStatus.issue] before editing.
     */
    @JvmStatic
    @JvmOverloads
    fun maintenance(helpers: NativeHelpers? = null): WindowsMaintenanceStatus =
        WindowsMaintenanceSettings.decode(withSetup(helpers, NativeBridge::nativeWindowsMaintenance))

    /**
     * Atomically update ACL cleanup for all projects in this installation.
     * Pass a copy of the settings from [maintenance]. If another application
     * changed the file, read the new settings and review them before retrying.
     */
    @JvmStatic
    @JvmOverloads
    fun updateMaintenance(
        settings: WindowsMaintenanceSettings,
        helpers: NativeHelpers? = null,
    ): WindowsMaintenanceStatus = withSetup(helpers, settings::update)

    /** Read the persistent project list without changing permissions. */
    @JvmStatic
    @JvmOverloads
    fun stats(helpers: NativeHelpers? = null): WindowsSetupStats {
        val raw = withSetup(helpers, NativeBridge::nativeWindowsStats)
        val projects = raw.drop(3).chunked(3).map { WindowsProject(it[0], it[1], it[2].toLong()) }
        return WindowsSetupStats(raw[0].toLong(), raw[1].toLong(), raw[2].toBooleanStrict(), projects)
    }

    /** Restore permissions for one project. Use dryRun to preview the changes. */
    @JvmStatic
    @JvmOverloads
    fun prune(
        project: String,
        dryRun: Boolean = false,
    ): WindowsPruneReport = prune(project, dryRun, null)

    /** Restore one project's permissions using the selected helper pair. */
    @JvmStatic
    fun prune(
        project: String,
        dryRun: Boolean = false,
        helpers: NativeHelpers?,
    ): WindowsPruneReport = cleanup(project, dryRun, helpers)

    /** Restore all projects and keep the installation. */
    @JvmStatic
    @JvmOverloads
    fun pruneAll(dryRun: Boolean = false): WindowsPruneReport = pruneAll(dryRun, null)

    /** Restore all projects' permissions using the selected helper pair. */
    @JvmStatic
    fun pruneAll(
        dryRun: Boolean = false,
        helpers: NativeHelpers?,
    ): WindowsPruneReport = cleanup(null, dryRun, helpers)

    private fun cleanup(
        project: String?,
        dryRun: Boolean,
        helpers: NativeHelpers?,
    ): WindowsPruneReport {
        val raw =
            withSetup(helpers) { directory, set ->
                NativeBridge.nativeWindowsPrune(directory, set, project, project == null, dryRun)
            }
        return WindowsPruneReport(raw[0].toLong(), raw[1].toLong())
    }

    /**
     * Remove Windows setup, including any ACL accounts. Stop all sandboxes first.
     * A repeat call retries saved permissions, even after setup is gone.
     */
    @JvmStatic
    @JvmOverloads
    fun uninstall(helpers: NativeHelpers? = null): WindowsUninstallReport =
        recoveryReport(withSetup(helpers, NativeBridge::nativeWindowsUninstall))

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
        NativeLoader.load()
        return recoveryReport(NativeBridge.nativeWindowsPruneRecovery(discard, dryRun))
    }

    private fun recoveryReport(raw: Array<String>): WindowsUninstallReport {
        val restored = raw.getOrNull(0)?.toLongOrNull()
        val unresolved = raw.getOrNull(1)?.toLongOrNull()
        if (raw.size != 2 || restored == null || restored < 0 || unresolved == null || unresolved < 0) {
            throw CageforgeWindowsSetupException("Invalid Windows uninstall report")
        }
        return WindowsUninstallReport(restored, unresolved)
    }

    private fun <T> withSetup(
        helpers: NativeHelpers?,
        operation: (String?, Long) -> T,
    ): T {
        requireWindows()
        if (helpers == null) return operation(NativeLoader.load().nativePath(), 0L)
        return helpers.useNative { set -> operation(null, set) }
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
