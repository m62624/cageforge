// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path

/** The flags distinguish omitted areas from explicit settings, including an explicit deny. */
class CeilingSource internal constructor(
    val name: String?,
    val baseDirectory: Path?,
    val filesystem: Boolean,
    val network: Boolean,
    val localIpc: Boolean,
    val environment: Boolean,
)

/** A path may be absent for a selector such as private temporary storage. */
class CeilingPath internal constructor(val kind: String, val path: String?, val access: Access)

class UnixSocketRule internal constructor(val path: Path, val access: DomainAccess)

enum class FilesystemMode {
    RESTRICTED,
    UNRESTRICTED,
    EXTERNAL,
}

enum class UnixSocketMode {
    ENABLED,
    DISABLED,
    RESTRICTED,
}

enum class WindowsNamedPipeMode {
    STRICT,
    OS_POLICY,
}

/**
 * An immutable view of one owner's declaration. Consult [source] before
 * interpreting a normalized default. Custom system roots appear in [paths].
 * This view contains variable names and filters only, never their values.
 */
class CeilingLayer private constructor(
    val source: CeilingSource,
    val system: SystemPaths?,
    val temp: Temp?,
    val filesystemMode: FilesystemMode,
    val globScanMaxDepth: Long?,
    val paths: List<CeilingPath>,
    val protectedRelativePaths: List<Path>,
    val networkMode: NetworkMode,
    val domainMode: DomainMode,
    val localNetworkAccess: LocalNetworkAccess,
    val networkLimits: NetworkLimits,
    val domains: List<DomainRule>,
    val unixSocketMode: UnixSocketMode,
    val windowsNamedPipeMode: WindowsNamedPipeMode,
    val unixSockets: List<UnixSocketRule>,
    val environmentBase: EnvironmentBase,
    val environmentFilters: List<EnvironmentFilter>,
    val removedVariables: List<String>,
) {
    internal companion object {
        /** Read the ordered sections emitted by the Rust adapter. */
        @JvmSynthetic
        fun read(fields: Iterator<String>): CeilingLayer {
            fun next() = fields.next()

            fun optional() = next().takeIf { it.isNotEmpty() }

            fun path() = optional()?.let { Path.of(it) }

            fun <T> list(item: () -> T): List<T> = java.util.List.copyOf(List(next().toInt()) { item() })

            return CeilingLayer(
                CeilingSource(
                    optional(),
                    path(),
                    next().toBooleanStrict(),
                    next().toBooleanStrict(),
                    next().toBooleanStrict(),
                    next().toBooleanStrict(),
                ),
                optional()?.wireEnum<SystemPaths>(),
                optional()?.wireEnum<Temp>(),
                next().wireEnum(),
                optional()?.toLong(),
                list { CeilingPath(next(), optional(), next().wireEnum()) },
                list { Path.of(next()) },
                next().wireEnum(),
                next().wireEnum(),
                next().wireEnum(),
                fields.readNetworkLimits(),
                list { DomainRule(next(), next().wireEnum()) },
                next().wireEnum(),
                next().wireEnum(),
                list { UnixSocketRule(Path.of(next()), next().wireEnum()) },
                next().wireEnum(),
                list { EnvironmentFilter(next(), next().wireEnum()) },
                list { next() },
            )
        }
    }
}

@JvmSynthetic
internal fun Array<String>.ceilingLayers(): List<CeilingLayer> {
    val fields = iterator()
    val result = mutableListOf<CeilingLayer>()
    while (fields.hasNext()) result += CeilingLayer.read(fields)
    return java.util.List.copyOf(result)
}
