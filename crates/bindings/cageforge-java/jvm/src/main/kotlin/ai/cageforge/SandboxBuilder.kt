// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path
import java.time.Duration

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

/**
 * PRIVATE sets TEMP, TMP and TMPDIR for one session policy or standalone command.
 * After [Session.apply], new commands use a new directory.
 */
enum class Temp {
    DISABLED,
    PRIVATE,
}

enum class DomainAccess {
    ALLOW,
    DENY,
}

enum class PermissionMode {
    DISABLED,
    PREFLIGHT,
    ON_DEMAND,
    PREFLIGHT_AND_ON_DEMAND,
}

enum class ApprovalPersistence {
    LAUNCH,
    SESSION,
    PERSISTENT,
}

@JvmSynthetic
internal fun Enum<*>.wireName(): String = name.lowercase().replace('_', '-')

/** Build a profile. The default policy starts offline with approval disabled. */
class SandboxBuilder {
    private val rules = mutableListOf<Pair<Path, Access>>()
    private var selected: SystemPaths? = SystemPaths.STANDARD
    private var custom: List<Path>? = null
    private var storage = Temp.DISABLED
    private var text: String? = null
    private var backend = WindowsBackendMode.AUTO
    private var pipes = false
    private var sockets = false

    private val domains = mutableListOf<String>()
    private var disabled = false
    private var mode = PermissionMode.DISABLED
    private var deadline = 10_000L
    private var persistence = ApprovalPersistence.SESSION
    private var limits: PolicyCeiling? = null

    private var selectedHelpers: NativeHelpers? = null

    fun helpers(helpers: NativeHelpers) = apply { selectedHelpers = helpers }

    fun ceiling(limits: PolicyCeiling) =
        apply {
            if (this.limits != null) throw CageforgeConfigurationException("A host ceiling is already set")
            this.limits = limits
        }

    fun net(
        domain: String,
        access: DomainAccess,
    ) = apply {
        domains.add(access.wireName())
        domains.add(domain)
    }

    fun offline() = apply { disabled = true }

    /** A missed approval always denies access. A process timeout is set separately on Command. */
    @JvmOverloads
    fun approval(
        mode: PermissionMode,
        timeout: Duration = Duration.ofSeconds(10),
        persistence: ApprovalPersistence = ApprovalPersistence.SESSION,
    ) = apply {
        deadline = timeout.exactMillis()
        this.mode = mode
        this.persistence = persistence
    }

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
        if (limits != null) throw CageforgeConfigurationException("An external ceiling requires build()")
        return profile()
    }

    private fun profile(): String {
        NativeLoader.load()
        return NativeBridge.nativeConfigToml(
            rules.map { it.first.nativePath() }.toTypedArray(),
            rules.map { it.second.wireName() }.toTypedArray(),
            selected?.name?.lowercase(),
            custom?.map { it.nativePath() }?.toTypedArray(),
            storage.name.lowercase(),
            text,
            backend.name.lowercase(),
            pipes,
            sockets,
            domains.toTypedArray(),
            disabled,
            mode.wireName(),
            deadline,
            persistence.wireName(),
        )
    }

    @JvmOverloads
    fun build(context: RuntimeContext = RuntimeContext()): Cageforge =
        Cageforge.fromToml(profile(), context = context, ceiling = limits, helpers = selectedHelpers)
}
