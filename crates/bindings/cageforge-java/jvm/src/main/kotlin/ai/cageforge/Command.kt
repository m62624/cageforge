// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean

/** Select a stream independently. Only PIPE gives the host a stream handle. */
enum class StdioMode {
    INHERIT,
    NULL,
    PIPE,
}

/**
 * Configure one invocation. Empty argv selects the profile command.
 * The builder copies argv and snapshots its settings at request time.
 * Configure it on one thread before handing the request to another thread.
 */
class Command private constructor(
    private val runtime: Cageforge,
    argv: List<String>,
    private val oneShot: AtomicBoolean? = null,
) {
    internal companion object {
        @JvmSynthetic
        operator fun invoke(
            runtime: Cageforge,
            argv: List<String>,
            oneShot: AtomicBoolean? = null,
        ): Command = Command(runtime, argv, oneShot)
    }

    private val arguments = argv.toTypedArray()
    private val environment = mutableListOf<Pair<String, String?>>()
    private var directory: Path? = null
    private var input: StdioMode? = null
    private var output: StdioMode? = null
    private var error: StdioMode? = null
    private var timeoutMode: String? = null
    private var milliseconds = 0L

    /** Set the working directory without adding filesystem access. */
    fun currentDir(path: Path) = apply { directory = path }

    /** Set a variable for this command. An empty value is distinct from removal. */
    fun env(
        name: String,
        value: String,
    ) = apply { environment.add(name to value) }

    fun envRemove(name: String) = apply { environment.add(name to null) }

    fun stdin(mode: StdioMode) = apply { input = mode }

    fun stdout(mode: StdioMode) = apply { output = mode }

    fun stderr(mode: StdioMode) = apply { error = mode }

    /** Limit process lifetime to a positive, exact number of milliseconds. */
    fun timeout(duration: Duration) =
        apply {
            milliseconds = duration.exactMillis()
            timeoutMode = "limit"
        }

    fun backendDefaultTimeout() =
        apply {
            timeoutMode = "backend-default"
            milliseconds = 0L
        }

    fun disableTimeout() =
        apply {
            timeoutMode = "disabled"
            milliseconds = 0L
        }

    private fun snapshot() =
        NativeBridge.Options(
            arguments,
            directory?.nativePath(),
            environment.map { it.first }.toTypedArray(),
            environment.map { it.second }.toTypedArray(),
            input?.name,
            output?.name,
            error?.name,
            timeoutMode,
            milliseconds,
        )

    /** Prepare without launching or consuming approval. */
    fun check() = runtime.useNative { NativeBridge.nativeCheckCommand(it, snapshot()) }

    /** Review this exact invocation. Changes to this builder do not affect the request. */
    fun request(): RequestBuilder<LaunchRequest> = RequestBuilder.launch(runtime, snapshot(), oneShot)

    /** Start the command and let the host manage its pipes. */
    @JvmOverloads
    fun spawn(diagnosticLog: Path? = null): SandboxProcess =
        execute { handle, options ->
            SandboxProcess.fromHandle(NativeBridge.nativeLaunch(handle, options, diagnosticLog?.toAbsolutePath()?.nativePath()))
        }

    /** Read both outputs up to 1 MiB each and close input. */
    @JvmOverloads
    fun output(diagnosticLog: Path? = null): Output =
        execute { handle, options -> NativeBridge.nativeOutput(handle, options, diagnosticLog?.toAbsolutePath()?.nativePath()) }

    /** Wait for exit without capturing output. */
    @JvmOverloads
    fun status(diagnosticLog: Path? = null): ProcessResult =
        execute { handle, options -> NativeBridge.nativeStatus(handle, options, diagnosticLog?.toAbsolutePath()?.nativePath()) }

    private fun <T> execute(block: (Long, NativeBridge.Options) -> T): T {
        oneShot?.consumeOnce()
        return runtime.useNative { block(it, snapshot()) }
    }
}

@JvmSynthetic
internal fun AtomicBoolean.consumeOnce() {
    if (!compareAndSet(false, true)) throw CageforgeLaunchException("One-shot already used")
}

@JvmSynthetic
internal fun Duration.exactMillis(allowZero: Boolean = false): Long {
    if (isNegative || (!allowZero && isZero) || nano % 1_000_000 != 0) {
        throw CageforgeConfigurationException("Expected an exact duration in whole milliseconds within range")
    }
    return try {
        toMillis()
    } catch (_: ArithmeticException) {
        throw CageforgeConfigurationException("Duration exceeds signed 64-bit milliseconds")
    }
}

// UnixPath can hold bytes that String cannot represent. Never substitute a replacement character.
@JvmSynthetic
internal fun Path.nativePath(): String {
    val text = toString()
    if (Path.of(text) != this) throw CageforgeConfigurationException("Cannot represent native path as a JVM string")
    return text
}
