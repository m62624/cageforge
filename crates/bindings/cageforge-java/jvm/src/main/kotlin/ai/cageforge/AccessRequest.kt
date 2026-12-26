// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.lang.ref.Cleaner
import java.nio.file.Path

/** The host selects a lifetime for each explicit decision. */
enum class PermissionScope {
    LAUNCH,
    SESSION,
    PERSISTENT,
}

/** Build one request. Each path denotes exactly one file or directory. */
class RequestBuilder<T> internal constructor(
    private val runtime: Cageforge,
    private val argv: Array<String>?,
    private val wrap: (Long) -> T,
) {
    private val paths = mutableListOf<String>()
    private val domains = mutableListOf<String>()
    private var text: String? = null

    fun request(): RequestBuilder<T> = this

    fun path(
        path: Path,
        access: Access,
    ): RequestBuilder<T> = path(path.toString(), access)

    fun path(
        path: String,
        access: Access,
    ): RequestBuilder<T> =
        apply {
            paths.add(access.name.lowercase().replace('_', '-'))
            paths.add(path)
        }

    fun paths(
        values: Iterable<String>,
        access: Access,
    ): RequestBuilder<T> =
        apply {
            values.forEach { path(it, access) }
        }

    fun net(domain: String): RequestBuilder<T> = apply { domains.add(domain) }

    /** Optional text for review. Omit it or pass null if no explanation is required. */
    fun reason(value: String?): RequestBuilder<T> = apply { text = value }

    fun build(): T =
        runtime.useNative {
            wrap(NativeBridge.nativeAccessRequest(it, argv, paths.toTypedArray(), domains.toTypedArray(), text))
        }
}

private val cleaner = Cleaner.create()

/** Immutable native request or grant. Closing a handle releases the host reference. */
sealed class AccessHandle protected constructor(id: Long) : AutoCloseable {
    private val native =
        NativeHandle(id, NativeBridge::nativeFreeAccess) {
            CageforgePermissionException("The permission handle is closed")
        }
    private val cleanup = cleaner.register(this, Runnable(native::close))

    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)

    override fun close() = cleanup.clean()
}

/** Only the matching session can apply this grant. */
class SessionGrant private constructor(id: Long) : AccessHandle(id) {
    internal companion object {
        @JvmSynthetic
        fun fromHandle(id: Long): SessionGrant = SessionGrant(id)
    }
}

/** Only the reviewed launch can consume this grant. */
class LaunchGrant private constructor(id: Long) : AccessHandle(id) {
    /** Read the scope before launch. Values are launch, session and persistent. */
    val scope: String get() = useNative(NativeBridge::nativeLaunchScope)

    internal companion object {
        @JvmSynthetic
        fun fromHandle(id: Long): LaunchGrant = LaunchGrant(id)
    }
}

/** Values are read from the native request that the host will approve. */
sealed class AccessRequest<T> protected constructor(
    id: Long,
    private val wrap: (Long) -> T,
) : AccessHandle(id) {
    /** Base and proposed access for host review. Inspect launch arguments separately. */
    val reviewJson: String get() = fields(4).single()
    val reason: String? get() = fields(0).singleOrNull()
    val filesystem: List<Pair<String, String>> get() = fields(1).chunked(2).map { it[0] to it[1] }
    val network: List<String> get() = fields(2)

    protected fun fields(code: Int): List<String> = useNative { NativeBridge.nativeAccessFields(it, code).toList() }

    fun narrow(
        filesystem: List<Pair<String, String>>,
        network: List<String>,
    ): T =
        useNative {
            val values = filesystem.flatMap { pair -> listOf(pair.first, pair.second) }
            wrap(NativeBridge.nativeNarrow(it, values.toTypedArray(), network.toTypedArray()))
        }

    /** Limit a launch decision to a Unix timestamp in seconds. Session changes reject expiry. */
    fun withExpiry(expiresAt: Long): T = useNative { wrap(NativeBridge.nativeWithExpiry(it, expiresAt)) }
}

/** Approve this request for one session. Existing processes keep their original rights. */
class SessionRequest internal constructor(id: Long) : AccessRequest<SessionRequest>(id, ::SessionRequest)

/** Capture at most 1 MiB per stream. */
class Output(
    val exitCode: Int?,
    val stdout: ByteArray,
    val stderr: ByteArray,
    val stdoutTruncated: Boolean,
    val stderrTruncated: Boolean,
)

/** A grant for this invocation does not change the session policy. */
class LaunchRequest internal constructor(id: Long) : AccessRequest<LaunchRequest>(id, ::LaunchRequest) {
    val argv: List<String> get() = fields(3)

    /** True if Cageforge verified the executable. The profile still limits the scope. */
    fun canRemember(): Boolean = useNative(NativeBridge::nativeCanRemember)

    fun run(grant: LaunchGrant): Output = useNative { request -> grant.useNative { NativeBridge.nativeRun(request, it) } }

    @JvmOverloads
    fun spawn(
        grant: LaunchGrant,
        diagnosticLog: Path? = null,
    ): SandboxProcess =
        useNative { request ->
            grant.useNative { id ->
                SandboxProcess.fromHandle(NativeBridge.nativeSpawn(request, id, diagnosticLog?.toAbsolutePath()?.toString()))
            }
        }
}
