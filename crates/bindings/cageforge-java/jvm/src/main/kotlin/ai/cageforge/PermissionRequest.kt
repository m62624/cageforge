package ai.cageforge

/** Structured preflight request emitted by the shared Rust permission layer. */
class PermissionRequest private constructor(
    handle: Long,
    val json: String,
    val toolId: String,
    val toolVersion: String,
    val platform: String,
    val linuxGui: LinuxGuiMode,
    val architecture: String,
    val manifestDigest: String,
    val configDigest: String,
    val digest: String,
    val grantId: GrantId,
    filesystemValues: Array<String>,
    val network: List<String>,
) : AutoCloseable {
    internal companion object {
        @JvmSynthetic
        fun fromHandle(handle: Long): PermissionRequest {
            try {
                return PermissionRequest(
                    handle = handle,
                    json = NativeBridge.nativePermissionRequestJson(handle),
                    toolId = NativeBridge.nativePermissionRequestToolId(handle),
                    toolVersion = NativeBridge.nativePermissionRequestToolVersion(handle),
                    platform = NativeBridge.nativePermissionRequestPlatform(handle),
                    linuxGui = NativeBridge.nativePermissionRequestLinuxGui(handle).wireEnum(),
                    architecture = NativeBridge.nativePermissionRequestArchitecture(handle),
                    manifestDigest = NativeBridge.nativePermissionRequestManifestDigest(handle),
                    configDigest = NativeBridge.nativePermissionRequestConfigDigest(handle),
                    digest = NativeBridge.nativePermissionRequestDigest(handle),
                    grantId = GrantId.fromHex(NativeBridge.nativePermissionRequestGrantId(handle)),
                    filesystemValues = NativeBridge.nativePermissionRequestFilesystem(handle),
                    network = NativeBridge.nativePermissionRequestNetwork(handle).toList(),
                )
            } catch (error: Throwable) {
                NativeBridge.nativeClosePermissionRequest(handle)
                throw error
            }
        }
    }

    private val native =
        NativeHandle(
            handle,
            NativeBridge::nativeClosePermissionRequest,
            { CageforgePermissionException("Cageforge permission request is closed") },
        )

    /** Requested filesystem capabilities as `(operation, path)` pairs. Operations include `read`, `write`, and `deny`. */
    val filesystem: List<Pair<String, String>> =
        filesystemValues.toList().chunked(2).map { values ->
            require(values.size == 2) { "Cageforge returned malformed filesystem capabilities" }
            values[0] to values[1]
        }

    /** Returns typed local-IPC endpoint declarations. */
    val localIpc: List<LocalIpcEndpoint> =
        network.mapNotNull { value ->
            when {
                value.startsWith("unix:") -> LocalIpcEndpoint.UnixSocket(value.removePrefix("unix:"))
                else -> null
            }
        }

    override fun close() {
        native.close()
    }

    @JvmSynthetic
    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)
}

/** Opaque JVM handle to a trusted permission grant. */
class PermissionGrant private constructor(
    handle: Long,
    val requestDigest: String,
    val scope: PermissionScope,
    val issuedAt: Long,
    val approved: PermissionSet,
    val expiresAt: Long?,
) : AutoCloseable {
    internal companion object {
        @JvmSynthetic
        fun fromHandle(grant: Long): PermissionGrant {
            return try {
                PermissionGrant(
                    handle = grant,
                    requestDigest = NativeBridge.nativePermissionGrantRequestDigest(grant),
                    scope = NativeBridge.nativePermissionGrantScope(grant).wireEnum(),
                    issuedAt = NativeBridge.nativePermissionGrantIssuedAt(grant),
                    approved = NativeBridge.nativePermissionGrantApproved(grant).toList().permissionSet(),
                    expiresAt = NativeBridge.nativePermissionGrantExpiresAt(grant).takeUnless { it < 0 },
                )
            } catch (error: Throwable) {
                NativeBridge.nativeClosePermissionGrant(grant)
                throw error
            }
        }
    }

    private val native =
        NativeHandle(
            handle,
            NativeBridge::nativeClosePermissionGrant,
            { CageforgePermissionException("Cageforge permission grant is closed") },
        )

    /** Match the complete request identity and approved subset. Check expiration separately. */
    fun matches(request: PermissionRequest): Boolean =
        native.use { grant ->
            request.useNative { target -> NativeBridge.nativePermissionGrantMatches(grant, target) }
        }

    /** Check the timestamp in Unix seconds. Execution still revalidates the reviewed context. */
    fun isValidAt(unixSeconds: Long): Boolean = native.use { NativeBridge.nativeGrantValidAt(it, unixSeconds) }

    override fun close() {
        native.close()
    }

    @JvmSynthetic
    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)
}
