// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference

/** A group of commands. Each command keeps the rights it had at launch. */
class Session internal constructor(runtime: Cageforge) : Closeable {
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

    /** Prepare a request for future commands. The host must approve it before [extend]. */
    fun request(): RequestBuilder<SessionRequest> = RequestBuilder(current(), null, ::SessionRequest)

    /** Prepare a request for one invocation. An empty list selects the profile command. */
    @JvmOverloads
    fun command(argv: List<String> = emptyList()): RequestBuilder<LaunchRequest> = current().command(argv)

    /**
     * Give future commands in this session the approved access.
     *
     * A running service and its children keep their original rights. This also
     * applies to children it starts after this call. If the service reports
     * access denied, a retry in that process still fails. Stop it when safe
     * and start it again with [launch] after this call succeeds.
     * Cageforge does not restart services or repeat failed operations.
     */
    fun extend(grant: SessionGrant) {
        current().useNative { runtime ->
            grant.useNative { NativeBridge.nativeExtend(runtime, it) }
        }
    }

    /** Check for idle commands without closing admission. */
    fun isIdle(): Boolean = owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, -1) } ?: true

    /** Wait for natural exit. A timeout keeps the session open. */
    fun waitIdle(timeoutMillis: Long): Boolean {
        require(timeoutMillis >= 0)
        return owner.get()?.useNative { NativeBridge.nativeSessionIdle(it, timeoutMillis) } ?: true
    }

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
class OneShot internal constructor(runtime: Cageforge) {
    private val owner = AtomicReference<Cageforge?>(runtime)

    private fun consume(): Cageforge = owner.getAndSet(null) ?: throw CageforgeLaunchException("One-shot already used")

    @JvmOverloads
    fun launch(
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): SandboxProcess = consume().launch(argv, diagnosticLog)

    /** Consume this one-shot to review one command. */
    @JvmOverloads
    fun command(argv: List<String> = emptyList()): RequestBuilder<LaunchRequest> = consume().command(argv)
}
