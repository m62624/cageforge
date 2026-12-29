// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

/**
 * Session-wide proxy limits. Each field is positive or null for unlimited.
 * A change replaces both fields. Use [copy] to keep the other limit.
 * Neither field grants access to a destination.
 */
data class NetworkLimits(val bytes: Long? = null, val connections: Int? = null) {
    init {
        if (bytes != null && bytes <= 0) throw CageforgeConfigurationException("Network bytes must be positive")
        if (connections != null && connections <= 0) throw CageforgeConfigurationException("Network connections must be positive")
    }

    // The absence of an array means no change. Two zeroes explicitly remove both limits.
    @JvmSynthetic
    internal fun wireValue(): LongArray = longArrayOf(bytes ?: 0L, connections?.toLong() ?: 0L)
}

/** Total payload bytes admitted in both directions and active proxy connections. */
data class NetworkUsage(val bytes: Long, val connections: Int)

@JvmSynthetic
internal fun Iterator<String>.readNetworkLimits(): NetworkLimits =
    NetworkLimits(next().takeIf { it.isNotEmpty() }?.toLong(), next().takeIf { it.isNotEmpty() }?.toInt())
