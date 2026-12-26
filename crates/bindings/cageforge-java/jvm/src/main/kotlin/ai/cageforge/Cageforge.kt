// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.nio.file.Files
import java.nio.file.Path

/**
 * AUTO selects MXC when available. A rejected policy stops the launch.
 * See [Windows backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
 */
enum class WindowsBackendMode {
    AUTO,

    /** Use exact paths. The proxy requires setup and serves only the command process. */
    MXC,

    /** Use two installed accounts and support globs. Large projects can start more slowly than with MXC. */
    ACL,
}

/** JVM facade over one reusable native Cageforge backend and resolved profile. */
class Cageforge private constructor(
    handle: Long,
    private val nativeDirectory: Path,
) : Closeable {
    private val native =
        NativeHandle(
            handle,
            NativeBridge::nativeCloseRuntime,
            { CageforgeException("Cageforge runtime is closed") },
        )

    /**
     * Launches the profile command or the supplied argv with the same stream modes.
     * With `stdin = "null"` in `command.stdio`, the child reads EOF and
     * [SandboxProcess.stdin] is null. Use `stdin = "pipe"` to send input.
     */
    @JvmOverloads
    fun launch(
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): SandboxProcess =
        native.use { handle ->
            val process = NativeBridge.nativeLaunch(handle, argv.toTypedArray(), diagnosticLog?.toAbsolutePath()?.toString())
            if (process == 0L) throw CageforgeException("Cageforge returned an invalid process handle")
            SandboxProcess.fromHandle(process)
        }

    /** Launches a native sandbox child through the standard Java `Process` API. */
    @JvmOverloads
    fun launchProcess(
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): CageforgeProcess = launch(argv, diagnosticLog).asJavaProcess()

    /** Review the exact command before approval. */
    @JvmOverloads
    fun command(argv: List<String> = emptyList()): RequestBuilder<LaunchRequest> =
        RequestBuilder(this, argv.toTypedArray(), ::LaunchRequest)

    internal fun <T> useNative(block: (Long) -> T): T = native.use(block)

    /** Prepare an independent group of commands. */
    fun start(): Session =
        native.use { handle ->
            val id = NativeBridge.nativeStartSession(handle)
            try {
                Session(Cageforge(id, nativeDirectory))
            } catch (error: Throwable) {
                NativeBridge.nativeCloseRuntime(id)
                throw error
            }
        }

    /** Use the resolved policy for a single process tree. */
    fun oneShot(): OneShot = OneShot(this)

    internal fun stopSession() = native.use(NativeBridge::nativeShutdownSession)

    /** Releases the native backend. Active processes must be closed first. */
    override fun close() = native.close()

    companion object {
        /** Returns JSON describing the collectors available in the native library. */
        @JvmStatic
        fun traceSupportJson(): String {
            NativeLoader.load()
            return NativeBridge.nativeTraceSupportJson()
        }

        /** Start an offline policy with no project access. */
        @JvmStatic
        fun builder(): SandboxBuilder = SandboxBuilder()

        /** Read a template without starting a sandbox. */
        @JvmStatic
        fun templateToml(name: String): String {
            NativeLoader.load()
            return NativeBridge.nativeTemplateToml(name)
        }

        /** Read one profile description. Omit the name to select default_profile. */
        @JvmStatic
        @JvmOverloads
        fun profileDescription(
            toml: String,
            profileName: String? = null,
        ): String? {
            NativeLoader.load()
            return NativeBridge.nativeProfileDescription(toml, profileName)
        }

        /** Returns validated profile names in deterministic lexical order. */
        @JvmStatic
        fun profileNames(toml: String): List<String> {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            NativeLoader.load()
            return NativeBridge.nativeProfileNames(toml).toList()
        }

        /** Checks TOML parsing, profile resolution, and policy composition. */
        @JvmStatic
        @JvmOverloads
        fun checkToml(
            toml: String,
            profileName: String? = null,
            context: RuntimeContext = RuntimeContext(),
        ) {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            NativeLoader.load()
            NativeBridge.nativeCheckToml(
                toml,
                profileName,
                context.currentDirectory.toString(),
                context.minimalPath?.toString(),
            )
        }

        /** Returns the shared typed preflight request for a TOML profile. */
        @JvmStatic
        @JvmOverloads
        fun permissionRequest(
            toml: String,
            profileName: String? = null,
            context: RuntimeContext = RuntimeContext(),
            toolId: String = "cageforge-java",
            toolVersion: String? = null,
            manifestDigest: String? = null,
            configDigest: String? = null,
        ): PermissionRequest {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            val handle =
                NativeBridge.nativePermissionRequest(
                    toml,
                    profileName,
                    context.currentDirectory.toString(),
                    context.minimalPath?.toString(),
                    toolId,
                    toolVersion,
                    manifestDigest,
                    configDigest,
                )
            if (handle == 0L) throw CageforgeException("Cageforge permission request failed")
            try {
                return PermissionRequest(
                    handle = handle,
                    json = NativeBridge.nativePermissionRequestJson(handle),
                    toolId = NativeBridge.nativePermissionRequestToolId(handle),
                    toolVersion = NativeBridge.nativePermissionRequestToolVersion(handle),
                    platform = NativeBridge.nativePermissionRequestPlatform(handle),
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

        /** Creates a runtime from TOML and the selected profile. */
        @JvmStatic
        @JvmOverloads
        fun fromToml(
            toml: String,
            profileName: String? = null,
            context: RuntimeContext = RuntimeContext(),
        ): Cageforge {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            val directory = NativeLoader.load()

            val handle =
                NativeBridge.nativeCreate(
                    toml,
                    profileName,
                    context.currentDirectory.toString(),
                    directory.toString(),
                    context.minimalPath?.toString(),
                )
            if (handle == 0L) throw CageforgeException("Cageforge runtime creation failed")
            return Cageforge(handle, directory)
        }

        /** Returns the native resource target selected by this JVM. */
        @JvmStatic
        fun nativeTarget(): String = NativeLoader.targetId()

        /** Creates a runtime by reading a TOML file through the JVM. */
        @JvmStatic
        @JvmOverloads
        fun fromTomlFile(
            file: Path,
            profileName: String? = null,
            context: RuntimeContext = RuntimeContext(file.toAbsolutePath().parent ?: Path.of(".")),
        ): Cageforge {
            try {
                return fromToml(Files.readString(file), profileName, context)
            } catch (error: CageforgeConfigurationException) {
                if (error.configPath != null) throw error
                throw CageforgeConfigurationException(
                    error.message ?: "configuration error",
                    error.code,
                    file.toAbsolutePath().toString(),
                    error.profile,
                    error.platform,
                    error.field,
                    error.line,
                    error.column,
                    error.command,
                )
            }
        }
    }
}
