// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.locks.Condition
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** An advisory from preparation of this launch. */
data class LaunchWarning(val code: String, val message: String)

/** Process and complete descendant-boundary lifecycle for one sandbox launch. */
class SandboxProcess private constructor(private var handle: Long) : Closeable {
    private val lifecycleLock = ReentrantLock()
    private val noActiveOperations: Condition = lifecycleLock.newCondition()
    private var activeOperations = 0
    private var closing = false

    /** Advisories for this launch in reporting order. */
    val warnings: List<LaunchWarning> =
        NativeBridge.nativeWarnings(handle).launchWarnings()

    val id: Int
        get() = withHandle { NativeBridge.nativeId(it) }

    /** A readable pipe when TOML configured stdout as `pipe`, otherwise null. */
    val stdout: InputStream? =
        if (hasStdout()) {
            stream(true)
        } else {
            null
        }

    /** A readable pipe when TOML configured stderr as `pipe`, otherwise null. */
    val stderr: InputStream? =
        if (hasStderr()) {
            stream(false)
        } else {
            null
        }

    /** A writable pipe when TOML configured stdin as `pipe`, otherwise null. */
    val stdin: OutputStream? =
        if (hasStdin()) {
            object : OutputStream() {
                override fun write(b: Int) = write(byteArrayOf(b.toByte()))

                override fun write(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ) {
                    require(off >= 0 && len >= 0 && off <= b.size - len) { "invalid byte range" }
                    withHandle {
                        if (len == 0) return
                        val written =
                            NativeBridge.nativeWriteStdin(
                                it,
                                b.copyOfRange(off, off + len),
                            )
                        if (written != len) {
                            throw CageforgeException("Cageforge wrote only $written stdin bytes")
                        }
                    }
                }

                override fun close() {
                    withHandle { NativeBridge.nativeCloseStdin(it) }
                }
            }
        } else {
            null
        }

    /** Returns null while running, otherwise the completed process result. */
    fun tryWait(): ProcessResult? = withHandle { NativeBridge.nativeTryWait(it) }

    /** Waits until the process exits or Cageforge's configured timeout fires. */
    fun waitFor(): ProcessResult = withHandle { NativeBridge.nativeWait(it) }

    /** Return null when the wait expires. A wait timeout leaves the process running. */
    fun waitFor(timeout: Duration): ProcessResult? {
        val millis = timeout.exactMillis(allowZero = true)
        return withHandle { NativeBridge.nativeWaitTimeout(it, millis) }
    }

    /**
     * Waits without occupying the caller's thread.
     *
     * The native wait is synchronous by design, so this method dispatches it
     * to the supplied executor. It is safe to call from Swing, JavaFX, or
     * another application main thread. The default executor is the JVM common
     * pool; applications with their own lifecycle may provide a bounded one.
     */
    @JvmOverloads
    fun waitForAsync(executor: Executor = ForkJoinPool.commonPool()): CompletableFuture<ProcessResult> {
        val future =
            object : CompletableFuture<ProcessResult>() {
                override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
                    val cancelled = super.cancel(mayInterruptIfRunning)
                    if (cancelled) {
                        runCatching { kill() }
                    }
                    return cancelled
                }
            }
        try {
            executor.execute {
                if (future.isCancelled) return@execute
                try {
                    future.complete(waitFor())
                } catch (error: Throwable) {
                    future.completeExceptionally(error)
                }
            }
        } catch (error: Throwable) {
            future.completeExceptionally(error)
        }
        return future
    }

    /**
     * Adapts this native child to the standard Java `Process` contract.
     *
     * The returned facade owns this sandbox process; callers should use the
     * returned `Process` instead of continuing to operate on this object.
     */
    fun asJavaProcess(): CageforgeProcess = CageforgeProcess(this)

    /** Terminates and confirms the complete sandbox boundary. */
    fun kill() = withHandle { NativeBridge.nativeKill(it) }

    override fun close() {
        val value =
            lifecycleLock.withLock {
                while (closing && handle != 0L) {
                    noActiveOperations.awaitUninterruptibly()
                }
                if (handle == 0L) return
                closing = true
                handle
            }

        try {
            // Stop the boundary before waiting for blocking operations.
            // The native child and stream locks are independent, so this
            // also releases a wait/read/write blocked on the same process.
            NativeBridge.nativeKill(value)
        } catch (error: Throwable) {
            // Failed termination may leave blocked I/O. Retain ownership so
            // the caller can retry without waiting for those calls here.
            lifecycleLock.withLock {
                closing = false
                noActiveOperations.signalAll()
            }
            throw error
        }

        lifecycleLock.withLock {
            while (activeOperations != 0) {
                noActiveOperations.awaitUninterruptibly()
            }
            handle = 0L
            closing = false
            noActiveOperations.signalAll()
        }
        NativeBridge.nativeCloseProcess(value)
    }

    private fun stream(stdout: Boolean): InputStream =
        object : InputStream() {
            override fun read(): Int {
                val bytes = readBytes(1)
                return if (bytes.isEmpty()) -1 else bytes[0].toInt() and 0xff
            }

            override fun read(
                b: ByteArray,
                off: Int,
                len: Int,
            ): Int {
                require(off >= 0 && len >= 0 && off <= b.size - len) { "invalid byte range" }
                if (len == 0) return 0
                val bytes = readBytes(len)
                bytes.copyInto(b, off)
                return if (bytes.isEmpty()) -1 else bytes.size
            }

            private fun readBytes(size: Int): ByteArray =
                withHandle {
                    if (stdout) {
                        NativeBridge.nativeReadStdout(it, size)
                    } else {
                        NativeBridge.nativeReadStderr(it, size)
                    }
                }
        }

    private fun hasStdin(): Boolean = withHandle { NativeBridge.nativeHasStdin(it) }

    private fun hasStdout(): Boolean = withHandle { NativeBridge.nativeHasStdout(it) }

    private fun hasStderr(): Boolean = withHandle { NativeBridge.nativeHasStderr(it) }

    private inline fun <T> withHandle(block: (Long) -> T): T {
        val value =
            lifecycleLock.withLock {
                if (handle == 0L || closing) {
                    null
                } else {
                    activeOperations += 1
                    handle
                }
            }
        if (value == null) {
            NativeBridge.nativeClosedProcessError()
            throw CageforgeException("sandbox process is closed")
        }
        return try {
            block(value)
        } finally {
            lifecycleLock.withLock {
                activeOperations -= 1
                if (activeOperations == 0) noActiveOperations.signalAll()
            }
        }
    }

    internal companion object {
        @JvmSynthetic
        fun fromHandle(handle: Long): SandboxProcess =
            try {
                SandboxProcess(handle)
            } catch (error: Throwable) {
                NativeBridge.nativeCloseProcess(handle)
                throw error
            }
    }
}

/**
 * The native result. A Unix signal is different from a confirmed stop
 * without a native exit status. Only the latter sets [terminated].
 */
data class ProcessResult(
    val exitCode: Int?,
    val signal: Int?,
    val terminated: Boolean,
    val warnings: List<LaunchWarning>,
) {
    internal constructor(
        exitCode: Int?,
        signal: Int?,
        terminated: Boolean,
        warningValues: Array<String>,
    ) : this(exitCode, signal, terminated, warningValues.launchWarnings())
}

@JvmSynthetic
internal fun Array<String>.launchWarnings(): List<LaunchWarning> =
    java.util.List.copyOf(asList().chunked(2) { (code, message) -> LaunchWarning(code, message) })
