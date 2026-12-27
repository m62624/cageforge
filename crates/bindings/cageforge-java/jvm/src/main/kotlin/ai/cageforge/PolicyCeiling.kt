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

    override fun close() = cleanup.clean()

    companion object {
        private val cleaner = Cleaner.create()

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
            return PolicyCeiling(NativeBridge.nativeReadCeiling(toml, false, name, context?.currentDirectory?.nativePath()))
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
            return PolicyCeiling(
                NativeBridge.nativeReadCeiling(file.toAbsolutePath().nativePath(), true, name, context?.currentDirectory?.nativePath()),
            )
        }

        @JvmSynthetic
        internal fun fromHandle(id: Long): PolicyCeiling = PolicyCeiling(id)
    }
}

@JvmSynthetic
internal fun <T> PolicyCeiling?.withHandle(block: (Long) -> T): T = if (this == null) block(0L) else useNative(block)

/** Declare maximum permissions. Omitted sections impose no additional limit. */
class PolicyCeilingBuilder {
    private val filesystem = mutableListOf<String>()
    private val domains = mutableListOf<String>()
    private var disabled = false
    private var selected: SystemPaths? = null
    private var custom: List<Path>? = null
    private var storage: Temp? = null
    private var pipes = false
    private var sockets = false

    fun path(
        path: Path,
        access: Access,
    ) = apply {
        filesystem.add(access.wireName())
        filesystem.add(path.nativePath())
    }

    fun paths(
        paths: Iterable<Path>,
        access: Access,
    ) = apply { paths.forEach { path(it, access) } }

    fun net(
        domain: String,
        access: DomainAccess,
    ) = apply {
        domains.add(access.wireName())
        domains.add(domain)
    }

    fun offline() = apply { disabled = true }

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
                filesystem.toTypedArray(),
                domains.toTypedArray(),
                disabled,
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
