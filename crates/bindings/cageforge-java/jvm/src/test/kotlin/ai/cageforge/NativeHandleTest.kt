// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NativeHandleTest {
    @Test
    fun groupedClaimsReleaseOnFailureAndReuse() {
        val closed = CountDownLatch(2)

        fun handle(id: Long) = NativeHandle(id, { closed.countDown() }, { CageforgeException("closed") })

        val first = handle(1)
        val second = handle(2)
        assertFailsWith<IllegalStateException> {
            NativeHandle.useAll(listOf(first, second, first)) { ids ->
                assertTrue(ids.contentEquals(longArrayOf(1, 2, 1)))
                error("Failed conversion")
            }
        }
        val closer = Thread { second.close() }
        closer.start()
        closer.join(2_000)
        assertFalse(closer.isAlive)
        assertFailsWith<CageforgeException> {
            NativeHandle.useAll(listOf(first, second)) { error("Closed handle admitted") }
        }
        Thread { first.close() }.start()
        assertTrue(closed.await(2, TimeUnit.SECONDS))
    }

    @Test
    fun closeWaitsForNativeWorkAndRejectsLaterUse() {
        val operationStarted = CountDownLatch(1)
        val releaseOperation = CountDownLatch(1)
        val closeFinished = CountDownLatch(1)
        val nativeClosed = CountDownLatch(1)
        val handle =
            NativeHandle(
                1L,
                { nativeClosed.countDown() },
                { CageforgeException("closed") },
            )

        val worker =
            Thread {
                handle.use {
                    operationStarted.countDown()
                    assertTrue(releaseOperation.await(1, TimeUnit.SECONDS))
                }
            }
        worker.start()
        assertTrue(operationStarted.await(1, TimeUnit.SECONDS))

        Thread {
            handle.close()
            closeFinished.countDown()
        }.start()
        assertFalse(closeFinished.await(100, TimeUnit.MILLISECONDS))

        releaseOperation.countDown()
        assertTrue(closeFinished.await(1, TimeUnit.SECONDS))
        assertTrue(nativeClosed.await(1, TimeUnit.SECONDS))
        worker.join(1_000)
        assertFailsWith<CageforgeException> { handle.use {} }
    }
}
