// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference

/** A group of independent commands with the same permissions. */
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

    @JvmOverloads
    fun launchEscalated(
        escalation: PermissionEscalationRequest,
        grant: PermissionGrant,
        argv: List<String> = emptyList(),
        diagnosticLog: Path? = null,
    ): SandboxProcess = consume().launchEscalated(escalation, grant, argv, diagnosticLog)
}
