// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.lang.ref.Cleaner
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean

/** The host selects a lifetime for each explicit decision. */
enum class PermissionScope {
    LAUNCH,
    SESSION,
    PERSISTENT,
}

/** Build one request. Each path denotes exactly one file or directory. */
class RequestBuilder<T> private constructor(
    private val runtime: Cageforge,
    private val command: NativeBridge.Options?,
    private val oneShot: AtomicBoolean?,
    private val wrap: (Long) -> T,
) {
    internal companion object {
        @JvmSynthetic
        fun launch(
            runtime: Cageforge,
            options: NativeBridge.Options,
            used: AtomicBoolean?,
        ): RequestBuilder<LaunchRequest> = RequestBuilder(runtime, options, used, LaunchRequest::fromHandle)

        @JvmSynthetic
        fun session(runtime: Cageforge): RequestBuilder<SessionRequest> = RequestBuilder(runtime, null, null, SessionRequest::fromHandle)
    }

    private val paths = mutableListOf<String>()
    private val domains = mutableListOf<String>()
    private var text: String? = null

    private var disabled = false
    private var budget: NetworkLimits? = null

    fun path(
        path: Path,
        access: Access,
    ): RequestBuilder<T> = path(path.nativePath(), access)

    fun path(
        path: String,
        access: Access,
    ): RequestBuilder<T> =
        apply {
            paths.add(access.wireName())
            paths.add(path)
        }

    fun paths(
        values: Iterable<String>,
        access: Access,
    ): RequestBuilder<T> =
        apply {
            values.forEach { path(it, access) }
        }

    @JvmName("paths")
    fun paths(
        values: Collection<Path>,
        access: Access,
    ): RequestBuilder<T> = apply { values.forEach { path(it, access) } }

    /**
     * Request a host, IP or CIDR, such as `192.168.0.16/28:443`. A port or range is optional.
     * The whole expansion must fit the ceiling. Wildcards are invalid.
     * With on-demand approval, an offline session can request a destination.
     * To reverse a session deny, request `DomainAccess.ALLOW` for the same
     * destination, obtain a new grant and call [Session.apply].
     */
    fun net(
        domain: String,
        access: DomainAccess,
    ): RequestBuilder<T> =
        apply {
            domains.add(access.wireName())
            domains.add(domain)
        }

    /** Close IP access. A later allow opens only the newly approved destination. */
    fun offline(): RequestBuilder<T> = apply { disabled = true }

    /**
     * Request a new total budget for this session. Previous usage still counts.
     * [build] rejects this on a command request or when an owner limit would be exceeded.
     */
    fun networkLimits(limits: NetworkLimits): RequestBuilder<T> = apply { budget = limits }

    /** Optional text for review. Omit it or pass null if no explanation is required. */
    fun reason(value: String?): RequestBuilder<T> = apply { text = value }

    /**
     * Prepare the request for review. This fails before approval if the requested
     * access violates an explicit deny in the initial policy or an owner limit.
     */
    fun build(): T {
        oneShot?.consumeOnce()
        return runtime.useNative {
            wrap(
                NativeBridge.nativeAccessRequest(
                    it,
                    command,
                    paths.toTypedArray(),
                    domains.toTypedArray(),
                    disabled,
                    budget?.wireValue(),
                    text,
                ),
            )
        }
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

    @JvmSynthetic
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
    /** Read the selected lifetime before launch. */
    val scope: PermissionScope get() = useNative(NativeBridge::nativeLaunchScope).wireEnum()

    /** Unix seconds, or null when no decision deadline applies. Read before launch. */
    val expiresAt: Long? get() = useNative(NativeBridge::nativeLaunchExpiry).takeIf { it >= 0 }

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
    /**
     * Base and proposed access for host review. Inspect launch arguments separately.
     * For network changes, compare `network_request` with the effective changes.
     * `dns_reopened` lists temporary CIDR denials lifted for DNS answers, if any.
     */
    val reviewJson: String get() = fields(4).single()
    val reason: String? get() = fields(0).singleOrNull()
    val filesystem: List<Pair<String, String>> get() = fields(1).chunked(2).map { it[0] to it[1] }
    val network: List<String> get() = fields(2)

    val scopes: List<PermissionScope> get() = fields(5).map { it.wireEnum() }
    val target: RequestTarget get() = fields(6).single().wireEnum()
    val additional: PermissionSet get() = fields(7).permissionSet()
    val revoked: PermissionSet get() = fields(8).permissionSet()
    val current: PolicyReview get() = policy(9, 10)
    val proposed: PolicyReview get() = policy(11, 12)
    val changes: List<PermissionChange> get() = fields(13).changes()

    private fun policy(
        capabilities: Int,
        settings: Int,
    ): PolicyReview {
        val values = fields(settings)
        return PolicyReview(
            fields(capabilities).permissionSet(),
            values[0].wireEnum(),
            values[1].wireEnum(),
            values[2].wireEnum(),
            values[3].wireEnum(),
            values.drop(7).chunked(2).map { (domain, access) -> DomainRule(domain, access.wireEnum()) },
            values.listIterator(4).readNetworkLimits(),
            values[6].wireEnum(),
        )
    }

    /** Check this proposal without granting it or launching a process. */
    fun check() = useNative(NativeBridge::nativeCheckRequest)

    protected fun fields(code: Int): List<String> = useNative { NativeBridge.nativeAccessFields(it, code).toList() }

    /**
     * Remove additions before approval. For session limits, keep only reductions.
     * Inspect the fresh request before proceeding.
     */
    fun narrow(subset: PermissionSet): T =
        narrow(
            subset.filesystem.map { it.operation.wireName() to it.path },
            subset.network,
        )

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
class SessionRequest private constructor(id: Long) : AccessRequest<SessionRequest>(id, ::SessionRequest) {
    internal companion object {
        @JvmSynthetic
        fun fromHandle(id: Long): SessionRequest = SessionRequest(id)
    }
}

/** Capture at most 1 MiB per stream. */
class Output(
    val status: ProcessResult,
    val stdout: ByteArray,
    val stderr: ByteArray,
    val stdoutTruncated: Boolean,
    val stderrTruncated: Boolean,
) {
    val exitCode: Int? get() = status.exitCode
    val signal: Int? get() = status.signal
    val terminated: Boolean get() = status.terminated
    val warnings: List<LaunchWarning> get() = status.warnings
}

/** A grant for this invocation does not change the session policy. */
class LaunchRequest private constructor(id: Long) : AccessRequest<LaunchRequest>(id, ::LaunchRequest) {
    /** Revoke the stored decision for this exact invocation using [PermissionStore.revoke]. */
    val grantId: GrantId get() = GrantId.fromHex(fields(16).single())
    val argv: List<String> get() = fields(3)
    val currentDir: Path? get() = fields(14).singleOrNull()?.let { Path.of(it) }

    /** Review the prepared command's environment rules. Inherited values stay private. */
    val environmentBase: EnvironmentBase get() = fields(17).single().wireEnum()
    val environmentFilters: List<EnvironmentFilter> get() = fields(18).environmentFilters()

    /** Includes explicit values, which can contain secrets. Keep them out of logs. */
    val environmentOverrides: List<EnvironmentOverride> get() = fields(19).environmentOverrides()
    val stdin: StdioMode get() = fields(15)[0].wireEnum()
    val stdout: StdioMode get() = fields(15)[1].wireEnum()
    val stderr: StdioMode get() = fields(15)[2].wireEnum()
    val timeoutMode: TimeoutMode get() = fields(15)[3].wireEnum()
    val timeout: Duration? get() = fields(15).getOrNull(4)?.let { Duration.ofMillis(it.toLong()) }

    internal companion object {
        @JvmSynthetic
        fun fromHandle(id: Long): LaunchRequest = LaunchRequest(id)
    }

    /** True if Cageforge verified the executable. The profile still limits the scope. */
    fun canRemember(): Boolean = useNative(NativeBridge::nativeCanRemember)

    @JvmOverloads
    fun run(
        grant: LaunchGrant,
        diagnosticLog: Path? = null,
    ): Output =
        useNative { request ->
            grant.useNative { NativeBridge.nativeRun(request, it, diagnosticLog?.toAbsolutePath()?.nativePath()) }
        }

    @JvmOverloads
    fun spawn(
        grant: LaunchGrant,
        diagnosticLog: Path? = null,
    ): SandboxProcess =
        useNative { request ->
            grant.useNative { id ->
                SandboxProcess.fromHandle(NativeBridge.nativeSpawn(request, id, diagnosticLog?.toAbsolutePath()?.nativePath()))
            }
        }
}
