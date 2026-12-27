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
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): SandboxProcess {
        val session = owner.get() ?: throw CageforgeLaunchException("Session is closed")
        return session.launch(argv, diagnosticLog)
    }

    @JvmOverloads
    fun launchProcess(
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): CageforgeProcess = launch(argv, diagnosticLog).asJavaProcess()

    private fun current() = owner.get() ?: throw CageforgeLaunchException("Session is closed")

    /** Inspect the current version of the policy for future commands. */
    fun explain(): String = current().explain()

    /** Prepare a request for future commands. The host must approve it before [apply]. */
    fun request(): RequestBuilder<SessionRequest> = RequestBuilder.session(current())

    /** Configure one invocation. An empty list selects the profile command. */
    @JvmOverloads
    fun command(argv: List<String> = emptyList()): Command = current().command(argv)

    /**
     * Give future commands in this session the approved access.
     *
     * A running service and its children keep their original rights. This also
     * applies to children it starts after this call. If the service reports
     * access denied, a retry in that process still fails. Stop it when safe
     * and start it again with [launch] after this call succeeds.
     * Cageforge does not restart services or repeat failed operations.
     */
    fun apply(grant: SessionGrant) {
        current().useNative { runtime ->
            grant.useNative { NativeBridge.nativeApply(runtime, it) }
        }
    }

    /** Check for idle commands without closing admission. */
    fun isIdle(): Boolean = owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, -1) } ?: true

    /** Wait for natural exit. A timeout keeps the session open. */
    fun waitIdle(timeoutMillis: Long): Boolean {
        require(timeoutMillis >= 0)
        return owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, timeoutMillis) } ?: true
    }

    fun waitIdle(timeout: Duration): Boolean = waitIdle(timeout.exactMillis(allowZero = true))

    fun close(timeout: Duration) = close(timeout.exactMillis(allowZero = true))

    /** End admission and wait for commands. After a timeout, retry or call [shutdown]. */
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
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): SandboxProcess = command(argv).spawn(diagnosticLog)

    /** All builders from this selection share one launch or approval request. */
    @JvmOverloads
    fun command(argv: List<String> = emptyList()): Command {
        if (used.get()) throw CageforgeLaunchException("One-shot already used")
        return Command(runtime, argv, used)
    }
}
