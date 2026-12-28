package dev.mypass

import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.*
import org.junit.Test

class SessionResourcesTest {
    private class Descriptor : Closeable {
        val reading = CountDownLatch(1)
        val closed = CountDownLatch(1)
        fun read() {
            reading.countDown()
            check(closed.await(3, TimeUnit.SECONDS))
        }
        override fun close() { closed.countDown() }
    }

    @Test fun retiredProviderReturnDoesNotStartReading() {
        val resources = SessionResources<Any, Descriptor>()
        val owner = Any()
        assertTrue(resources.install(resources.startTicket(), owner))

        // A provider may return after the UI already retired the helper.
        assertSame(owner, resources.retire()!!.process)
        val late = Descriptor()
        assertThrows(IllegalStateException::class.java) {
            resources.withChannel(owner, late) { it.read() }
        }
        assertEquals(1L, late.reading.count)
        assertEquals(0L, late.closed.count)
        assertNull(resources.retire()!!.channel)
    }

    @Test fun retirementOwnsAdmittedDescriptorAndWakesSyntheticRead() {
        val resources = SessionResources<Any, Descriptor>()
        val owner = Any()
        assertTrue(resources.install(resources.startTicket(), owner))
        val file = Descriptor()
        val failure = AtomicReference<Throwable?>()
        val reader = Thread {
            try { resources.withChannel(owner, file) { it.read() } }
            catch (t: Throwable) { failure.set(t) }
        }
        reader.start()
        try {
            assertTrue(file.reading.await(2, TimeUnit.SECONDS))
            val retired = resources.retire()!!
            assertSame(owner, retired.process)
            assertSame(file, retired.channel)
            retired.channel!!.close()
            reader.join(2000)
            assertFalse(reader.isAlive)
            assertNull(failure.get())
        } finally {
            file.close()
            reader.join(3000)
        }
    }

    @Test fun staleCleanupCannotClearOrRetireSuccessor() {
        val resources = SessionResources<Any, Descriptor>()
        val prior = Any()
        assertTrue(resources.install(resources.startTicket(), prior))
        val previous = Descriptor()
        val oldEntered = CountDownLatch(1)
        val finishOld = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>()
        val old = Thread {
            try {
                resources.withChannel(prior, previous) {
                    oldEntered.countDown()
                    check(finishOld.await(3, TimeUnit.SECONDS))
                }
            } catch (t: Throwable) { failure.set(t) }
        }
        old.start()
        try {
            assertTrue(oldEntered.await(2, TimeUnit.SECONDS))
            val retired = resources.retire()!!
            assertSame(previous, retired.channel)
            val successor = Any()
            assertTrue(resources.install(resources.startTicket(), successor))
            val current = Descriptor()
            resources.withChannel(successor, current) {
                // Old owner disposal completes while the successor is active.
                retired.channel!!.close()
                finishOld.countDown()
                old.join(2000)
                assertFalse(old.isAlive)
                assertNull(failure.get())
                assertNull(resources.retire(prior))
                assertSame(successor, resources.current())
                assertEquals(1L, current.closed.count)
                assertSame(current, resources.retire(successor)!!.channel)
            }
        } finally {
            finishOld.countDown()
            previous.close()
            old.join(3000)
        }
    }

    @Test fun lockInvalidatesInFlightStartupWithoutExistingHelper() {
        val resources = SessionResources<Any, Descriptor>()
        val ticket = resources.startTicket()
        assertNull(resources.retire()!!.process)
        assertFalse(resources.install(ticket, Any()))
        val fresh = Any()
        assertTrue(resources.install(resources.startTicket(), fresh))
        assertSame(fresh, resources.current())
    }

    @Test fun normalExchangeReleasesAndClosesOnlyItsOwnChannel() {
        val resources = SessionResources<Any, Descriptor>()
        val owner = Any()
        assertTrue(resources.install(resources.startTicket(), owner))
        val first = Descriptor()
        val duplicate = Descriptor()
        assertEquals(7, resources.withChannel(owner, first) {
            assertThrows(IllegalStateException::class.java) {
                resources.withChannel(owner, duplicate) { fail("duplicate admitted") }
            }
            assertEquals(1L, first.closed.count)
            assertEquals(0L, duplicate.closed.count)
            7
        })
        assertEquals(0L, first.closed.count)
        val next = Descriptor()
        resources.withChannel(owner, next) { assertSame(owner, resources.current()) }
        assertEquals(0L, next.closed.count)
        assertNull(resources.retire()!!.channel)
    }
}
