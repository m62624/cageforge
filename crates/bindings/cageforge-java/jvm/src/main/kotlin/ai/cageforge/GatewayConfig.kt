// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.time.Duration

/** Read-only proxy settings after inheritance. A null relayByteLimit means unlimited. */
data class GatewayConfig(
    val handshakeTimeout: Duration,
    val dnsTimeout: Duration,
    val connectTimeout: Duration,
    val responseHeaderTimeout: Duration,
    val relayIdleTimeout: Duration,
    val maxConcurrentConnections: Long,
    val maxRequestsPerConnection: Long,
    val maxResolvedAddresses: Long,
    val httpHeaderBytes: Long,
    val relayByteLimit: Long?,
) {
    internal companion object {
        @JvmSynthetic
        fun fromFields(fields: Array<String>) =
            GatewayConfig(
                Duration.ofMillis(fields[0].toLong()),
                Duration.ofMillis(fields[1].toLong()),
                Duration.ofMillis(fields[2].toLong()),
                Duration.ofMillis(fields[3].toLong()),
                Duration.ofMillis(fields[4].toLong()),
                fields[5].toLong(),
                fields[6].toLong(),
                fields[7].toLong(),
                fields[8].toLong(),
                fields[9].takeIf { it.isNotEmpty() }?.toLong(),
            )
    }
}
