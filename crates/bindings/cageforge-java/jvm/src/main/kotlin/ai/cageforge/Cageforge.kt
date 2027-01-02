// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.nio.file.Path

/** Private display protocols for Linux commands running offline or through the proxy. */
enum class LinuxGuiMode {
    /** Keep ordinary launches without a private display. */
    DISABLED,

    /** Offer the available private protocols. The client chooses one. */
    AUTO,

    /** Require a private Wayland display. */
    WAYLAND,

    /** Require a private X11 display. */
    X11,
}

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
        argv: List<String>? = null,
        diagnosticLog: Path? = null,
    ): SandboxProcess = (if (argv == null) command() else command(argv)).spawn(diagnosticLog)

    /** The resolved private display mode. Disabled outside Linux. */
    val linuxGui: LinuxGuiMode get() = native.use { NativeBridge.nativeLinuxGui(it).wireEnum() }

    /** The effective route after applying all owner limits. */
    val networkRoute: NetworkRoute get() = native.use { NativeBridge.nativeNetworkRoute(it).wireEnum() }

    /** The resolved gateway settings. A limit alone never enables network access. */
    val gateway: GatewayConfig get() = native.use { GatewayConfig.fromFields(NativeBridge.nativeGateway(it)) }

    /** Effective proxy budget for each new session after applying all owner limits. */
    val networkLimits: NetworkLimits get() = native.use { NativeBridge.nativeNetworkLimits(it).iterator().readNetworkLimits() }

    /** Describe the resolved sandbox without launching a process. */
    fun explain(): String = native.use(NativeBridge::nativeExplain)

    /** Launches a native sandbox child through the standard Java `Process` API. */
    @JvmOverloads
    fun launchProcess(
        argv: List<String>? = null,
        diagnosticLog: Path? = null,
    ): CageforgeProcess = launch(argv, diagnosticLog).asJavaProcess()

    /** Replace the profile program and arguments while keeping its other command settings. */
    fun command(argv: List<String>): Command = Command(this, argv)

    /** Bind the profile's command template. */
    fun command(): Command = Command(this)

    /** Bind a complete command independently of the profile template. */
    fun command(request: CommandRequest): Command = Command(this, request)

    @JvmSynthetic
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

    @JvmSynthetic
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

        /** Select a separate host-managed helper set. */
        @JvmStatic
        fun helpers(): HelperManager = HelperManager()

        /** Check packaged native resources without extracting them. */
        @JvmStatic
        fun verifyPackagedHelpers() = NativeLoader.verifyPackaged()

        /** Start an offline policy with no project access. */
        @JvmStatic
        fun builder(): SandboxBuilder = SandboxBuilder()

        /**
         * Lists the bundled TOML examples in catalog order without starting a sandbox.
         * Pass any name in the immutable list to [templateToml] to read the example.
         */
        @JvmStatic
        fun templateNames(): List<String> {
            NativeLoader.load()
            return java.util.List.copyOf(NativeBridge.nativeTemplateNames().asList())
        }

        /**
         * Returns a complete TOML example without starting a sandbox.
         * The default profile has the same name as the example.
         * Use [checkToml] with a [RuntimeContext] to resolve relative paths.
         *
         * @param name A case-sensitive name from [templateNames].
         * @throws CageforgeConfigurationException if the example name is unknown.
         */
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
            context: RuntimeContext? = null,
            ceiling: PolicyCeiling? = null,
        ) {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            checkSource(toml, false, profileName, context, ceiling)
        }

        /** Resolve the file against its parent unless the caller supplies a context. */
        @JvmStatic
        @JvmOverloads
        fun checkTomlFile(
            file: Path,
            profileName: String? = null,
            context: RuntimeContext? = null,
            ceiling: PolicyCeiling? = null,
        ) = checkSource(file.toAbsolutePath().nativePath(), true, profileName, context, ceiling)

        private fun checkSource(
            source: String,
            file: Boolean,
            profileName: String?,
            context: RuntimeContext?,
            ceiling: PolicyCeiling?,
        ) {
            NativeLoader.load()
            ceiling.withHandle { limits ->
                NativeBridge.nativeCheckToml(
                    source,
                    file,
                    profileName,
                    context?.currentDirectory?.nativePath(),
                    context?.minimalPath?.nativePath(),
                    limits,
                )
            }
        }

        /** Returns the shared typed preflight request for a TOML profile. */
        @JvmStatic
        @JvmOverloads
        fun permissionRequest(
            toml: String,
            profileName: String? = null,
            context: RuntimeContext? = null,
            toolId: String = "cageforge-java",
            toolVersion: String? = null,
            manifestDigest: String? = null,
            configDigest: String? = null,
            ceiling: PolicyCeiling? = null,
        ): PermissionRequest {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            NativeLoader.load()
            val handle =
                ceiling.withHandle { limit ->
                    NativeBridge.nativePermissionRequest(
                        toml,
                        profileName,
                        context?.currentDirectory?.nativePath(),
                        context?.minimalPath?.nativePath(),
                        toolId,
                        toolVersion,
                        manifestDigest,
                        configDigest,
                        limit,
                    )
                }
            if (handle == 0L) throw CageforgeException("Cageforge permission request failed")
            return PermissionRequest.fromHandle(handle)
        }

        /** Creates a runtime from TOML and the selected profile. */
        @JvmStatic
        @JvmOverloads
        fun fromToml(
            toml: String,
            profileName: String? = null,
            context: RuntimeContext? = null,
            ceiling: PolicyCeiling? = null,
            helpers: NativeHelpers? = null,
        ): Cageforge {
            require(toml.isNotEmpty()) { "TOML must not be empty" }
            return create(toml, false, profileName, context, ceiling, helpers)
        }

        private fun create(
            source: String,
            file: Boolean,
            profileName: String?,
            context: RuntimeContext?,
            ceiling: PolicyCeiling?,
            helpers: NativeHelpers?,
        ): Cageforge {
            val directory = NativeLoader.load()
            val handle =
                ceiling.withHandle { limits ->
                    fun open(set: Long) =
                        NativeBridge.nativeCreate(
                            source,
                            file,
                            profileName,
                            context?.currentDirectory?.nativePath(),
                            directory.nativePath(),
                            context?.minimalPath?.nativePath(),
                            limits,
                            set,
                        )
                    if (helpers == null) open(0L) else helpers.useNative(::open)
                }
            return try {
                Cageforge(handle, directory)
            } catch (error: Throwable) {
                NativeBridge.nativeCloseRuntime(handle)
                throw error
            }
        }

        /** Returns the native resource target selected by this JVM. */
        @JvmStatic
        fun nativeTarget(): String = NativeLoader.targetId()

        /** Resolve relative rules against the file parent unless a host context overrides it. */
        @JvmStatic
        @JvmOverloads
        fun fromTomlFile(
            file: Path,
            profileName: String? = null,
            context: RuntimeContext? = null,
            ceiling: PolicyCeiling? = null,
            helpers: NativeHelpers? = null,
        ): Cageforge = create(file.toAbsolutePath().nativePath(), true, profileName, context, ceiling, helpers)
    }
}
