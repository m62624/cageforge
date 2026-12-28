// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** A group of commands. Each command keeps the rights it had at launch. */
class Session private constructor(runtime: Cageforge) : Closeable {
    internal companion object {
        @JvmSynthetic
        operator fun invoke(runtime: Cageforge): Session = Session(runtime)
    }

    private val owner = AtomicReference<Cageforge?>(runtime)

    @JvmOverloads
    fun launch(
        argv: List<String>? = null,
        diagnosticLog: Path? = null,
    ): SandboxProcess {
        val session = owner.get() ?: throw CageforgeLaunchException("Session is closed")
        return session.launch(argv, diagnosticLog)
    }

    @JvmOverloads
    fun launchProcess(
        argv: List<String>? = null,
        diagnosticLog: Path? = null,
    ): CageforgeProcess = launch(argv, diagnosticLog).asJavaProcess()

    private fun current() = owner.get() ?: throw CageforgeLaunchException("Session is closed")

    /** The resolved gateway settings for this session. */
    val gateway: GatewayConfig get() = current().gateway

    /** Inspect the current version of the policy for future commands. */
    fun explain(): String = current().explain()

    /** Prepare a request for future commands. The host must approve it before [apply]. */
    fun request(): RequestBuilder<SessionRequest> = RequestBuilder.session(current())

    /** Bind a fresh invocation with the supplied arguments and profile settings. */
    fun command(argv: List<String>): Command = current().command(argv)

    /** Bind the profile's command template. */
    fun command(): Command = current().command()

    /** Reuse a complete command under this session's policy. */
    fun command(request: CommandRequest): Command = current().command(request)

    /**
     * Give future commands in this session the approved access.
     *
     * This call keeps the session open. It does not wait for commands to exit.
     * A script waiting for a signal and any children it starts later keep
     * the original rights. To use new rights, stop the service when safe and
     * start it again with [launch]. Cageforge does not retry failed work.
     *
     * Use [waitIdle] to wait and keep accepting commands. To end the session,
     * use `close(timeout)` to wait for completion or [shutdown] to stop the
     * remaining process trees. [close] without a timeout calls [shutdown].
     */
    fun apply(grant: SessionGrant) {
        current().useNative { runtime ->
            grant.useNative { NativeBridge.nativeApply(runtime, it) }
        }
    }

    /** Check whether all commands and cleanup have finished. Keep the session open. */
    fun isIdle(): Boolean = owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, -1) } ?: true

    /** Wait up to [timeoutMillis] milliseconds. Return false on timeout. Keep accepting commands. */
    fun waitIdle(timeoutMillis: Long): Boolean {
        require(timeoutMillis >= 0)
        return owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, timeoutMillis) } ?: true
    }

    /** Wait for all commands to finish. Return false on timeout. Keep accepting commands. */
    fun waitIdle(timeout: Duration): Boolean = waitIdle(timeout.exactMillis(allowZero = true))

    /**
     * Reject new commands and wait for the others to finish.
     * On timeout, running commands continue. Retry `close(timeout)` or call
     * [shutdown] to stop them. The session still rejects new commands.
     */
    fun close(timeout: Duration) = close(timeout.exactMillis(allowZero = true))

    /** Reject new commands and wait up to [timeoutMillis] milliseconds. On timeout, retry or call [shutdown]. */
    fun close(timeoutMillis: Long) {
        require(timeoutMillis >= 0)
        val session = owner.get() ?: return
        session.useNative { NativeBridge.nativeSessionClose(it, timeoutMillis) }
        if (owner.compareAndSet(session, null)) session.close()
    }

    /** Terminate outstanding commands and release the session. */
    fun shutdown() {
        val session = owner.get() ?: return
        try {
            session.stopSession()
        } catch (error: CageforgeException) {
            if (owner.get() != null) throw error
            return
        }
        if (owner.compareAndSet(session, null)) session.close()
    }

    /** Call [shutdown] to stop remaining commands. Java try-with-resources and Kotlin `use` call this method. */
    override fun close() = shutdown()
}

/** One launch using the caller's resolved policy. */
class OneShot private constructor(private val runtime: Cageforge) {
    internal companion object {
        @JvmSynthetic
        operator fun invoke(runtime: Cageforge): OneShot = OneShot(runtime)
    }

    private val used = AtomicBoolean()

    @JvmOverloads
    fun launch(
        argv: List<String>? = null,
        diagnosticLog: Path? = null,
    ): SandboxProcess = (if (argv == null) command() else command(argv)).spawn(diagnosticLog)

    private fun current(): Cageforge {
        if (used.get()) throw CageforgeLaunchException("One-shot already used")
        return runtime
    }

    /** All builders from this selection share one launch or approval request. */
    fun command(argv: List<String>): Command = Command(current(), argv, used)

    /** Bind the profile's command template. */
    fun command(): Command = Command(current(), oneShot = used)

    /** Bind a complete description to this single-use selection. */
    fun command(request: CommandRequest): Command = Command(current(), request, used)
}
