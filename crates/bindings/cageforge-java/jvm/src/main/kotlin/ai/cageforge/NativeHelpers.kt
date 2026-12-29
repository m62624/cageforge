// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path

enum class HelperSource {
    EMBEDDED,
    DOWNLOADED,
    BUILT,
    CUSTOM,
}

data class HelperFile(val name: String, val sha256: String)

/**
 * Verified files selected by the host. Pass the same set to [WindowsSetup] and
 * [SandboxBuilder.helpers]. Close it after building the sandboxes and completing setup calls.
 */
class NativeHelpers private constructor(id: Long, fields: Array<String>) : AutoCloseable {
    private val native =
        NativeHandle(id, NativeBridge::nativeCloseHelpers) {
            CageforgeInitializationException("Native helpers are closed")
        }
    val directory: Path = Path.of(fields[0])
    val version: String = fields[1]
    val target: String = fields[2]
    val source: HelperSource = fields[3].wireEnum()
    val files: List<HelperFile> = fields.drop(4).chunked(2).map { (name, digest) -> HelperFile(name, digest) }

    fun verify() = native.use(NativeBridge::nativeVerifyHelpers)

    fun verifiedBytes(name: String): ByteArray = native.use { NativeBridge.nativeVerifiedHelperBytes(it, name) }

    fun checkDigest(
        name: String,
        digest: String,
    ) = native.use { NativeBridge.nativeCheckHelperDigest(it, name, digest) }

    /** Keep these pins outside the writable cache if another process must trust a local build. */
    fun manifest(): ByteArray = native.use(NativeBridge::nativeHelperManifest)

    @JvmSynthetic
    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)

    override fun close() = native.close()

    internal companion object {
        @JvmSynthetic
        fun fromHandle(id: Long): NativeHelpers =
            try {
                NativeHelpers(id, NativeBridge.nativeHelperInfo(id))
            } catch (failure: Throwable) {
                NativeBridge.nativeCloseHelpers(id)
                throw failure
            }
    }
}

/** Close this snapshot when finished with the optional verified set. */
class HelperStatus internal constructor(val directory: Path, val verified: NativeHelpers?) : AutoCloseable {
    override fun close() {
        verified?.close()
    }
}

/** Explicit operations for the managed helper directory. Ordinary launches use JAR resources. */
class HelperManager {
    private var path: Path? = null
    private var workspace: Path? = null
    private var replace = false
    private var manifest: ByteArray? = null
    private var manifestFile: Path? = null

    fun directory(directory: Path) = apply { path = directory }

    fun source(source: Path) = apply { workspace = source }

    fun replace() = apply { replace = true }

    fun trustedManifest(bytes: ByteArray) =
        apply {
            manifest = bytes.copyOf()
            manifestFile = null
        }

    fun trustedManifestFile(file: Path) =
        apply {
            manifest = null
            manifestFile = file
        }

    /** Read the archive location and release pins without downloading files. */
    fun releaseUrl(): String {
        NativeLoader.load()
        return NativeBridge.nativeReleaseUrl()
    }

    fun releaseManifest(): ByteArray? {
        NativeLoader.load()
        return NativeBridge.nativeReleaseManifest()
    }

    fun verifyReleaseFile(
        name: String,
        sha256: String,
    ) {
        NativeLoader.load()
        NativeBridge.nativeCheckHelperDigest(0, name, sha256)
    }

    fun validate(helpers: NativeHelpers) = helpers.useNative(NativeBridge::nativeValidateHelpers)

    /** The JAR packages independent resources instead of duplicating them in the JNI binary. */
    fun hasEmbedded(): Boolean {
        NativeLoader.load()
        return NativeBridge.nativeHasEmbedded()
    }

    fun automatic(): NativeHelpers? = invoke("automatic").takeIf { it != 0L }?.let(NativeHelpers::fromHandle)

    fun embedded(): NativeHelpers = NativeHelpers.fromHandle(invoke("embedded"))

    /** Inspect the managed location without creating it. Invalid files raise an initialization exception. */
    fun status(): HelperStatus {
        val missing = arrayOfNulls<String>(1)
        val id = invoke("status", missing)
        if (id == 0L) return HelperStatus(Path.of(checkNotNull(missing.single())), null)
        val helpers = NativeHelpers.fromHandle(id)
        return HelperStatus(helpers.directory, helpers)
    }

    fun resolve(): NativeHelpers = NativeHelpers.fromHandle(invoke("resolve"))

    fun verify() = resolve().use { it.verify() }

    fun prepare(): NativeHelpers = NativeHelpers.fromHandle(invoke("prepare"))

    /** Fetch the pinned release only on explicit request. */
    fun download(): NativeHelpers = NativeHelpers.fromHandle(invoke("download"))

    /** Run Cargo on explicitly trusted source. */
    fun buildFromSource(): NativeHelpers = NativeHelpers.fromHandle(invoke("build"))

    /** Remove only the verified managed set. Windows setup has its own lifetime. */
    fun remove() {
        invoke("remove")
    }

    private fun invoke(
        operation: String,
        missingDirectory: Array<String?>? = null,
    ): Long {
        NativeLoader.load()
        return NativeBridge.nativeManageHelpers(
            operation,
            path?.nativePath(),
            workspace?.nativePath(),
            replace,
            manifest,
            manifestFile?.nativePath(),
            missingDirectory,
        )
    }
}
