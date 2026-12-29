// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.Path
import java.time.Duration

/** Variables available for filtering, subject to mandatory owner limits. */
enum class EnvironmentBase {
    ALL,
    CORE,
    NONE,
}

enum class EnvironmentFilterAction {
    INCLUDE,
    EXCLUDE,
}

data class EnvironmentFilter(val pattern: String, val action: EnvironmentFilterAction)

/** A null value removes the variable. A blank value is an assignment. */
class EnvironmentOverride internal constructor(val name: String, val value: String?)

/**
 * An immutable command description with no session, grant or native handle.
 * Each setter returns a new description. Pass it to [Session.command] to
 * bind a fresh invocation to that session's policy. No profile argument,
 * working directory or environment variable is added to this description.
 */
class CommandRequest private constructor(private val fields: Fields) {
    private data class Fields(
        val argv: List<String>,
        val workingDirectory: Path? = null,
        val base: EnvironmentBase = EnvironmentBase.CORE,
        val filters: List<EnvironmentFilter> = emptyList(),
        val overrides: List<EnvironmentOverride> = emptyList(),
        val stdin: StdioMode? = null,
        val stdout: StdioMode? = null,
        val stderr: StdioMode? = null,
        val timeoutMode: TimeoutMode = TimeoutMode.BACKEND_DEFAULT,
        val timeout: Duration? = null,
    )

    val argv: List<String> get() = fields.argv
    val workingDirectory: Path? get() = fields.workingDirectory
    val base: EnvironmentBase get() = fields.base

    /** Last edit for each case-insensitive pattern, in the native model's order. */
    val filters: List<EnvironmentFilter> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        if (fields.filters.isEmpty()) return@lazy emptyList()
        NativeLoader.load()
        NativeBridge.nativeEnvironmentFilters(fields.filters.flatMap { listOf(it.pattern, it.action.name) }.toTypedArray())
            .toList().environmentFilters()
    }

    /** Last edit for each variable name. Explicit values can contain secrets. */
    val overrides: List<EnvironmentOverride> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        if (fields.overrides.isEmpty()) return@lazy emptyList()
        NativeLoader.load()
        NativeBridge.nativeEnvironmentOverrides(
            fields.overrides.map { it.name }.toTypedArray(),
            fields.overrides.map { it.value }.toTypedArray(),
        ).toList().environmentOverrides()
    }

    val stdin: StdioMode get() = fields.stdin ?: StdioMode.NULL
    val stdout: StdioMode get() = fields.stdout ?: StdioMode.PIPE
    val stderr: StdioMode get() = fields.stderr ?: StdioMode.PIPE
    val timeoutMode: TimeoutMode get() = fields.timeoutMode
    val timeout: Duration? get() = fields.timeout

    // Forward the original edits to Rust without a second pass through the inspection getters.
    @JvmSynthetic
    internal fun declaredOverrides() = fields.overrides

    @JvmSynthetic
    internal fun declaredFilters() = fields.filters

    // status() uses terminal defaults. Only explicit choices override those defaults.
    @JvmSynthetic
    internal fun applyStreams(command: Command) {
        fields.stdin?.let(command::stdin)
        fields.stdout?.let(command::stdout)
        fields.stderr?.let(command::stderr)
    }

    /** Select a directory without granting access to it. */
    fun currentDir(path: Path) = CommandRequest(fields.copy(workingDirectory = path))

    /** Select which variables the command can inherit before filtering. */
    fun environmentBase(base: EnvironmentBase) = CommandRequest(fields.copy(base = base))

    /** Apply a pattern to inherited variable names. The owner limits still apply. */
    fun envFilter(
        pattern: String,
        action: EnvironmentFilterAction,
    ) = CommandRequest(fields.copy(filters = java.util.List.copyOf(fields.filters + EnvironmentFilter(pattern, action))))

    fun env(
        name: String,
        value: String,
    ) = withOverride(name, value)

    fun envRemove(name: String) = withOverride(name, null)

    private fun withOverride(
        name: String,
        value: String?,
    ) = CommandRequest(fields.copy(overrides = java.util.List.copyOf(fields.overrides + EnvironmentOverride(name, value))))

    fun stdin(mode: StdioMode) = CommandRequest(fields.copy(stdin = mode))

    fun stdout(mode: StdioMode) = CommandRequest(fields.copy(stdout = mode))

    fun stderr(mode: StdioMode) = CommandRequest(fields.copy(stderr = mode))

    /** Limit execution to a positive number of whole milliseconds. */
    fun timeout(duration: Duration): CommandRequest {
        duration.exactMillis()
        return CommandRequest(fields.copy(timeoutMode = TimeoutMode.LIMIT, timeout = duration))
    }

    fun disableTimeout() = CommandRequest(fields.copy(timeoutMode = TimeoutMode.DISABLED, timeout = null))

    fun backendDefaultTimeout() = CommandRequest(fields.copy(timeoutMode = TimeoutMode.BACKEND_DEFAULT, timeout = null))

    companion object {
        /** Start with the core environment, null input, piped output and the backend timeout. */
        @JvmStatic
        fun of(argv: List<String>): CommandRequest = CommandRequest(Fields(snapshotArguments(argv)))

        /** The first argument is the program. Empty subsequent arguments are preserved. */
        @JvmStatic
        fun of(vararg argv: String): CommandRequest = of(argv.asList())
    }
}

@JvmSynthetic
internal fun List<String>.environmentFilters(): List<EnvironmentFilter> =
    java.util.List.copyOf(chunked(2).map { (pattern, action) -> EnvironmentFilter(pattern, action.wireEnum()) })

@JvmSynthetic
internal fun List<String>.environmentOverrides(): List<EnvironmentOverride> =
    java.util.List.copyOf(
        chunked(3).map { (name, action, value) ->
            when (action) {
                "set" -> EnvironmentOverride(name, value)
                "remove" -> EnvironmentOverride(name, null)
                else -> throw CageforgeConfigurationException("Invalid environment override")
            }
        },
    )

@JvmSynthetic
internal fun snapshotArguments(argv: List<String>): List<String> {
    val snapshot = java.util.List.copyOf(argv)
    if (snapshot.isEmpty() || snapshot.first().isEmpty()) throw CageforgeConfigurationException("Specify a program")
    if (snapshot.any { '\u0000' in it }) throw CageforgeConfigurationException("argv cannot contain NUL")
    return snapshot
}
