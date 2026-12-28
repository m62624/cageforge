// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.util.concurrent.locks.Condition
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Owns one native handle without holding a JVM lock during native work. */
internal class NativeHandle private constructor(
    initial: Long,
    private val closeNative: (Long) -> Unit,
    private val closedError: () -> CageforgeException,
) : AutoCloseable {
    internal companion object {
        @JvmSynthetic
        operator fun invoke(
            initial: Long,
            closeNative: (Long) -> Unit,
            closedError: () -> CageforgeException,
        ): NativeHandle = NativeHandle(initial, closeNative, closedError)

        // Claim each handle without nesting locks. If one is already closed,
        // return the preceding claims before propagating that error.
        @JvmSynthetic
        fun <T> useAll(
            handles: List<NativeHandle>,
            block: (LongArray) -> T,
        ): T {
            val ids = LongArray(handles.size)
            var active = 0
            return try {
                while (active < ids.size) {
                    ids[active] = handles[active].acquire()
                    active++
                }
                block(ids)
            } finally {
                while (active > 0) handles[--active].release()
            }
        }
    }

    private val lifecycleLock = ReentrantLock()
    private val noActiveOperations: Condition = lifecycleLock.newCondition()
    private var handle = initial
    private var activeOperations = 0
    private var closing = false

    init {
        require(initial != 0L) { "native handle must not be zero" }
    }

    private fun acquire(): Long =
        lifecycleLock.withLock {
            if (handle == 0L || closing) throw closedError()
            activeOperations += 1
            handle
        }

    private fun release() {
        lifecycleLock.withLock {
            activeOperations -= 1
            if (activeOperations == 0) noActiveOperations.signalAll()
        }
    }

    @JvmSynthetic
    fun <T> use(block: (Long) -> T): T {
        val value = acquire()
        return try {
            block(value)
        } finally {
            release()
        }
    }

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

        lifecycleLock.withLock {
            while (activeOperations != 0) {
                noActiveOperations.awaitUninterruptibly()
            }
            handle = 0L
            closing = false
            noActiveOperations.signalAll()
        }
        closeNative(value)
    }
}
