// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path

/** Immutable snapshots. Only the original native request carries approval authority. */
data class PermissionSet(
    val filesystem: List<FilesystemCapability>,
    val network: List<String>,
)

data class FilesystemCapability(val operation: FilesystemOperation, val path: String)

enum class FilesystemOperation {
    READ,
    WRITE,
    DENY,
    MAP_EXECUTABLE,
}

enum class RequestTarget {
    COMMAND,
    FUTURE_COMMANDS,
}

enum class NetworkMode {
    DISABLED,
    ENABLED,
    EXTERNAL,
}

/** The route the common resolver selects for IP traffic. */
enum class NetworkRoute {
    OFFLINE,
    PROXY,
    DIRECT,
    EXTERNAL,
}

enum class LocalNetworkAccess {
    ALLOW,
    DENY,
}

enum class DomainMode {
    DISABLED,
    ENABLED,
    RESTRICTED,
}

data class DomainRule(val domain: String, val access: DomainAccess)

data class PolicyReview
    @JvmOverloads
    constructor(
        val permissions: PermissionSet,
        val networkMode: NetworkMode,
        val domainMode: DomainMode,
        val route: NetworkRoute,
        val localNetworkAccess: LocalNetworkAccess,
        val domains: List<DomainRule>,
        val networkLimits: NetworkLimits = NetworkLimits(),
    )

/** A change to one resource. Offline covers IP networking as a whole. */
sealed interface PermissionChange {
    data class Filesystem(val path: Path, val before: Access, val after: Access) : PermissionChange

    data class Domain(val domain: String, val before: DomainAccess, val after: DomainAccess) : PermissionChange

    data class NetworkLimits(val before: ai.cageforge.NetworkLimits, val after: ai.cageforge.NetworkLimits) : PermissionChange

    data object Offline : PermissionChange
}

enum class TimeoutMode {
    BACKEND_DEFAULT,
    DISABLED,
    LIMIT,
}

internal inline fun <reified E : Enum<E>> String.wireEnum(): E = enumValueOf(uppercase().replace('-', '_'))

@JvmSynthetic
internal fun List<String>.permissionSet(): PermissionSet {
    val files = mutableListOf<FilesystemCapability>()
    val endpoints = mutableListOf<String>()
    chunked(2).forEach { (operation, target) ->
        if (operation == "network") {
            endpoints.add(target)
        } else {
            files.add(FilesystemCapability(operation.wireEnum(), target))
        }
    }
    return PermissionSet(files.toList(), endpoints.toList())
}

@JvmSynthetic
internal fun List<String>.changes(): List<PermissionChange> {
    val fields = iterator()
    return buildList {
        while (fields.hasNext()) {
            add(
                when (fields.next()) {
                    "path" -> PermissionChange.Filesystem(Path.of(fields.next()), fields.next().wireEnum(), fields.next().wireEnum())
                    "domain" -> PermissionChange.Domain(fields.next(), fields.next().wireEnum(), fields.next().wireEnum())
                    "offline" -> PermissionChange.Offline
                    "network-limits" -> PermissionChange.NetworkLimits(fields.readNetworkLimits(), fields.readNetworkLimits())
                    else -> throw CageforgePermissionException("Unknown permission change")
                },
            )
        }
    }
}
