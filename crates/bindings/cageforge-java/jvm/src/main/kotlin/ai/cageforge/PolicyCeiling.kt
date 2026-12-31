// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.lang.ref.Cleaner
import java.nio.file.Path

/**
 * An independent upper bound from a trusted source. Reuse it for multiple sandboxes.
 * Each sandbox retains its own snapshot when this handle closes.
 */
class PolicyCeiling private constructor(id: Long) : AutoCloseable {
    private val native =
        NativeHandle(id, NativeBridge::nativeFreeAccess) {
            CageforgeConfigurationException("The policy ceiling is closed")
        }
    private val cleanup = cleaner.register(this, Runnable(native::close))

    @JvmSynthetic
    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)

    /** Each source remains visible in declaration order. The snapshot survives close. */
    val layers: List<CeilingLayer>
        get() = useNative { NativeBridge.nativeCeilingLayers(it).ceilingLayers() }

    /** Maximum session budget permitted by all owners together. */
    val networkLimits: NetworkLimits
        get() = useNative { NativeBridge.nativeCeilingNetworkLimits(it).iterator().readNetworkLimits() }

    /** Null means no root limit. An empty list excludes every workspace root. */
    val workspaceRoots: List<Path>?
        get() = useNative { id -> NativeBridge.nativeCeilingRoots(id)?.let { java.util.List.copyOf(it.map(Path::of)) } }

    /** Keep the restrictions of both owners in a separately owned ceiling. */
    fun intersect(other: PolicyCeiling): PolicyCeiling = intersection(listOf(this, other))

    override fun close() = cleanup.clean()

    companion object {
        private val cleaner = Cleaner.create()

        @JvmSynthetic
        internal fun intersection(sources: List<PolicyCeiling>): PolicyCeiling =
            NativeHandle.useAll(sources.map { it.native }) { ids ->
                fromHandle(NativeBridge.nativeIntersectCeilings(ids))
            }

        @JvmStatic
        fun builder(): PolicyCeilingBuilder = PolicyCeilingBuilder()

        /** Resolve one definition. Relative rules need an explicit context. */
        @JvmStatic
        @JvmOverloads
        fun fromToml(
            toml: String,
            name: String,
            context: RuntimeContext? = null,
        ): PolicyCeiling {
            NativeLoader.load()
            return fromHandle(NativeBridge.nativeReadCeiling(toml, false, name, context?.currentDirectory?.nativePath()))
        }

        /** Resolve against this file's directory, independently of the profile. */
        @JvmStatic
        @JvmOverloads
        fun fromTomlFile(
            file: Path,
            name: String,
            context: RuntimeContext? = null,
        ): PolicyCeiling {
            NativeLoader.load()
            return fromHandle(
                NativeBridge.nativeReadCeiling(file.toAbsolutePath().nativePath(), true, name, context?.currentDirectory?.nativePath()),
            )
        }

        @JvmSynthetic
        internal fun fromHandle(id: Long): PolicyCeiling =
            try {
                PolicyCeiling(id)
            } catch (error: Throwable) {
                NativeBridge.nativeFreeAccess(id)
                throw error
            }
    }
}

@JvmSynthetic
internal fun <T> PolicyCeiling?.withHandle(block: (Long) -> T): T = if (this == null) block(0L) else useNative(block)

/** Declare maximum permissions. Omitted sections impose no additional limit. */
class PolicyCeilingBuilder {
    private var filesystem: MutableList<String>? = null
    private val domains = mutableListOf<String>()
    private var disabled = false
    private var budget: NetworkLimits? = null
    private var selected: SystemPaths? = null
    private var custom: List<Path>? = null
    private var storage: Temp? = null
    private var pipes = false
    private var sockets = false

    fun path(
        path: Path,
        access: Access,
    ) = apply {
        val text = path.nativePath()
        val rules = filesystem ?: mutableListOf<String>().also { filesystem = it }
        rules.add(access.wireName())
        rules.add(text)
    }

    /** An empty list still limits the filesystem to the selected system paths. */
    fun paths(
        paths: Iterable<Path>,
        access: Access,
    ) = apply {
        if (filesystem == null) filesystem = mutableListOf()
        paths.forEach { path(it, access) }
    }

    /**
     * Limit network access to a host, IP or CIDR with an optional port or range.
     * For example, `[fd12:3456::/48]:8000-8099` includes both boundary ports.
     * A matching deny takes precedence over any allow.
     */
    fun net(
        domain: String,
        access: DomainAccess,
    ) = apply {
        domains.add(access.wireName())
        domains.add(domain)
    }

    fun offline() = apply { disabled = true }

    /** Set the maximum proxy budget that the host can approve. A null field adds no limit. */
    fun networkLimits(limits: NetworkLimits) = apply { budget = limits }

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

    fun temp(mode: Temp) = apply { storage = mode }

    fun windowsOsPipes() = apply { pipes = true }

    fun windowsOsSockets() = apply { sockets = true }

    @JvmOverloads
    fun build(context: RuntimeContext = RuntimeContext()): PolicyCeiling {
        NativeLoader.load()
        return PolicyCeiling.fromHandle(
            NativeBridge.nativeBuildCeiling(
                filesystem?.toTypedArray(),
                domains.toTypedArray(),
                disabled,
                budget?.wireValue(),
                selected?.wireName(),
                custom?.map { it.nativePath() }?.toTypedArray(),
                storage?.wireName(),
                pipes,
                sockets,
                context.currentDirectory.nativePath(),
            ),
        )
    }
}
