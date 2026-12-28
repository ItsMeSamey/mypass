package dev.mypass

import android.content.Context
import android.content.SharedPreferences
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35], manifest=Config.NONE)
class PersonalVaultReceiptTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val prefs get() = app.getSharedPreferences("personal-vault-presence",Context.MODE_PRIVATE)

    @Test fun actualPersonalReceiptRecordsOnceAndNeverWritesOnLookupOrRepeat() {
        assertTrue(prefs.edit().clear().commit())
        var changes=0
        val listener=SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> changes++ }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        try {
            assertFalse(PersonalVaultReceipt.known(app)); assertEquals(0,changes)
            // Deliberate owned synthetic invocation of the post-open boundary.
            assertTrue(PersonalVaultReceipt.afterAuthenticatedOpen(app))
            assertTrue(PersonalVaultReceipt.known(app)); assertEquals(1,changes)
            val stored=prefs.all.toMap()
            assertEquals(mapOf("authenticated" to true),stored)
            repeat(4) { assertTrue(PersonalVaultReceipt.afterAuthenticatedOpen(app)) }
            assertEquals(stored,prefs.all); assertEquals(1,changes)
        } finally { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }

    @Test fun unknownExistingMarkerRemainsEvidenceAndIsNotOverwritten() {
        assertTrue(prefs.edit().clear().putString("authenticated","owned malformed marker").commit())
        val stored=prefs.all.toMap()
        assertTrue(PersonalVaultReceipt.known(app))
        assertFalse(PersonalVaultReceipt.afterAuthenticatedOpen(app))
        assertEquals(stored,prefs.all)
    }

    @Test fun unconfirmedCommitRetriesEvenIfMemoryLooksWrittenAndUnknownNeverWrites() {
        val writer=PersonalVaultReceiptWriter()
        var state=PriorVaultMarker.Absent
        var calls=0
        assertFalse(writer.record({ state }) { calls++;state=PriorVaultMarker.Verified;false })
        assertEquals(1,calls)
        assertTrue(writer.record({ state }) { calls++;true })
        assertEquals(2,calls)
        assertTrue(writer.record({ state }) { calls++;error("no repeat write") })
        assertEquals(2,calls)
        assertFalse(writer.record({ PriorVaultMarker.Unknown }) { calls++;true })
        assertFalse(writer.record({ error("unknown metadata read") }) { calls++;true })
        assertEquals(2,calls)
    }

    @Test fun concurrentObserverCannotConfirmUnfinishedOwnerOrWriteTwice() {
        val writer=PersonalVaultReceiptWriter()
        val begun=CountDownLatch(1); val finish=CountDownLatch(1)
        val calls=AtomicInteger()
        var first: Boolean?=null
        val owner=Thread {
            first=writer.record({ PriorVaultMarker.Absent }) {
                calls.incrementAndGet();begun.countDown();finish.await(5,TimeUnit.SECONDS)
            }
        }
        owner.start()
        try {
            assertTrue(begun.await(5,TimeUnit.SECONDS))
            assertFalse(writer.record({ PriorVaultMarker.Verified }) { calls.incrementAndGet();true })
            assertEquals(1,calls.get())
        } finally { finish.countDown();owner.join(5000) }
        assertFalse(owner.isAlive);assertEquals(true,first)
        assertTrue(writer.record({ PriorVaultMarker.Verified }) { calls.incrementAndGet();true })
        assertEquals(1,calls.get())
    }
}
