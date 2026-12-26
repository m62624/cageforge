// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path

/** Access to one file or directory. DENY also covers descendants. */
enum class Access {
    READ,
    READ_WRITE,
    DENY,
}

/** Select read-only system tools. A custom list replaces the entire set. */
enum class SystemPaths {
    STANDARD,
    MINIMAL,
}

/** PRIVATE sets TEMP, TMP and TMPDIR for a session or one standalone command. */
enum class Temp {
    DISABLED,
    PRIVATE,
}

/** Build one offline profile. Use TOML for network access or multiple profiles. */
class SandboxBuilder {
    private val rules = mutableListOf<Pair<Path, Access>>()
    private var selected: SystemPaths? = SystemPaths.STANDARD
    private var custom: List<Path>? = null
    private var storage = Temp.DISABLED
    private var text: String? = null
    private var backend = WindowsBackendMode.AUTO
    private var pipes = false
    private var sockets = false

    /** Add one rule. A path is always a single value. */
    fun path(
        path: Path,
        access: Access,
    ) = apply { rules.add(path to access) }

    /** Apply the same access to each path. */
    fun paths(
        paths: Iterable<Path>,
        access: Access,
    ) = apply { paths.forEach { path(it, access) } }

    fun system(set: SystemPaths) =
        apply {
            selected = set
            custom = null
        }

    fun system(paths: Iterable<Path>) =
        apply {
            selected = null
            custom = paths.toList()
        }

    /** Use PRIVATE for isolated files. Granting a shared directory exposes its contents. */
    fun temp(mode: Temp) = apply { storage = mode }

    fun description(value: String) = apply { text = value }

    fun windowsBackend(mode: WindowsBackendMode) = apply { backend = mode }

    fun windowsOsPipes() = apply { pipes = true }

    fun windowsOsSockets() = apply { sockets = true }

    /** Serialize a validated document with one default profile. */
    fun toToml(): String {
        NativeLoader.load()
        return NativeBridge.nativeConfigToml(
            rules.map { it.first.toString() }.toTypedArray(),
            rules.map { it.second.name.lowercase().replace('_', '-') }.toTypedArray(),
            selected?.name?.lowercase(),
            custom?.map { it.toString() }?.toTypedArray(),
            storage.name.lowercase(),
            text,
            backend.name.lowercase(),
            pipes,
            sockets,
        )
    }

    @JvmOverloads
    fun build(context: RuntimeContext = RuntimeContext()): Cageforge = Cageforge.fromToml(toToml(), context = context)
}
