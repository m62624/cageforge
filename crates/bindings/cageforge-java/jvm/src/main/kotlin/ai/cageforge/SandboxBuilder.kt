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

/**
 * PREFLIGHT requires command approval. ON_DEMAND requires approval for
 * permission changes. PREFLIGHT_AND_ON_DEMAND enables both checks.
 */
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
    private var directory: Path? = null
    private val environment = mutableListOf<String>()
    private var storage = Temp.DISABLED
    private var text: String? = null
    private var display = LinuxGuiMode.DISABLED
    private var backend = WindowsBackendMode.AUTO
    private var pipes = false
    private var sockets = false

    private val domains = mutableListOf<String>()
    private var disabled = false
    private var budget: NetworkLimits? = null
    private var mode = PermissionMode.DISABLED
    private var deadline = 10_000L
    private var persistence = ApprovalPersistence.SESSION
    private val limits = mutableListOf<PolicyCeiling>()

    private var selectedHelpers: NativeHelpers? = null

    fun helpers(helpers: NativeHelpers) = apply { selectedHelpers = helpers }

    /** Keep each ceiling open until build. The sandbox must satisfy all of them. */
    fun ceiling(limits: PolicyCeiling) = apply { this.limits.add(limits) }

    /**
     * Allow or deny a host, IP or CIDR with an optional port or range, such as `192.168.0.0/24:443`.
     * A CIDR allow covers IP literals only. A CIDR deny also checks DNS answers.
     * An explicit DENY here blocks future approval. To let the session
     * request a host later, leave it off the allowlist and use [PermissionMode.ON_DEMAND].
     */
    fun net(
        domain: String,
        access: DomainAccess,
    ) = apply {
        disabled = false
        domains.add(access.wireName())
        domains.add(domain)
    }

    /** Clear earlier domain rules. A subsequent net call starts a new list. */
    fun offline() =
        apply {
            domains.clear()
            disabled = true
        }

    /** Set the default working directory without rebasing path rules or adding permissions. */
    fun currentDir(path: Path) = apply { directory = path }

    /** Set a default variable for commands that use the sandbox settings. */
    fun env(
        name: String,
        value: String,
    ) = apply {
        environment.add(name)
        environment.add(value)
    }

    /** Limit aggregate proxy traffic and concurrent connections in each session. */
    fun networkLimits(limits: NetworkLimits) = apply { budget = limits }

    /**
     * [mode] selects when to ask. [persistence] caps the scope of a decision.
     * [timeout] starts once the request targets are recorded and includes review
     * and revalidation at approval. A missed deadline denies access. Set the
     * process timeout separately on [Command].
     */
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

    /** Set access for one path. A DENY here cannot be lifted by [Session.apply]. */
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

    /**
     * Give each Linux command its own private display. Disabled by default.
     * Keep the command offline or allow destinations through the proxy.
     * An explicit request on another OS raises [UnsupportedPlatformException] at [build].
     */
    fun linuxGui(mode: LinuxGuiMode) = apply { display = mode }

    fun windowsBackend(mode: WindowsBackendMode) = apply { backend = mode }

    fun windowsOsPipes() = apply { pipes = true }

    fun windowsOsSockets() = apply { sockets = true }

    /** Serialize a validated document with one default profile. */
    fun toToml(): String {
        if (limits.isNotEmpty()) throw CageforgeConfigurationException("An external ceiling requires build()")
        return profile()
    }

    private fun profile(): String {
        NativeLoader.load()
        return NativeBridge.nativeConfigToml(
            rules.map { it.first.nativePath() }.toTypedArray(),
            rules.map { it.second.wireName() }.toTypedArray(),
            selected?.name?.lowercase(),
            custom?.map { it.nativePath() }?.toTypedArray(),
            directory?.nativePath(),
            environment.toTypedArray(),
            storage.name.lowercase(),
            text,
            display.name.lowercase(),
            backend.name.lowercase(),
            pipes,
            sockets,
            domains.toTypedArray(),
            disabled,
            budget?.wireValue(),
            mode.wireName(),
            deadline,
            persistence.wireName(),
        )
    }

    @JvmOverloads
    fun build(context: RuntimeContext = RuntimeContext()): Cageforge {
        if (display != LinuxGuiMode.DISABLED && !NativeLoader.targetId().startsWith("linux-")) {
            throw UnsupportedPlatformException("Private displays are available only on Linux.")
        }

        fun open(ceiling: PolicyCeiling?) = Cageforge.fromToml(profile(), context = context, ceiling = ceiling, helpers = selectedHelpers)
        if (limits.size < 2) return open(limits.singleOrNull())
        return PolicyCeiling.intersection(limits).use(::open)
    }
}
