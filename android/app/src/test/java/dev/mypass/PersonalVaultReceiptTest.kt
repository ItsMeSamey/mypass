package dev.mypass

import android.content.Context
import android.content.ContextWrapper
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

    @Test fun failedPublicationAndReadCannotEraseAnAuthenticatedProcessFact() {
        val writer=PersonalVaultReceiptWriter()
        var reads=0
        var writes=0
        assertFalse(writer.known { reads++;false })
        assertTrue(writer.known { reads++;error("unavailable preference") })
        // Read failure alone is not an authenticated observation.
        assertFalse(writer.known { reads++;false })
        assertFalse(writer.record({ PriorVaultMarker.Absent }) { writes++;false })
        assertTrue(writer.known { error("not needed after authenticated observation") })
        assertEquals(3,reads);assertEquals(1,writes)
        assertTrue(writer.record({ PriorVaultMarker.Absent }) { writes++;true })
        assertEquals(2,writes)
        assertTrue(writer.known { false })
    }

    @Test fun acquisitionFaultKeepsObservedOwnerButDoesNotContaminateAnother() {
        assertTrue(prefs.edit().clear().commit())
        class TestApp : ContextWrapper(app) {
            var fail=true
            var reads=0
            override fun getApplicationContext(): Context = this
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
                reads++
                if (fail) error("owned acquisition fault")
                return super.getSharedPreferences(name,mode)
            }
        }
        val original=TestApp();val other=TestApp()
        assertTrue(PersonalVaultReceipt.known(original)) // unknown, not an observation
        original.fail=false
        assertFalse(PersonalVaultReceipt.known(original))
        original.fail=true
        assertFalse(PersonalVaultReceipt.afterAuthenticatedOpen(original))
        original.fail=false
        val reads=original.reads
        assertTrue(PersonalVaultReceipt.known(original))
        assertEquals(reads,original.reads)
        other.fail=false
        assertFalse(PersonalVaultReceipt.known(other))
        assertFalse(PersonalVaultReceipt.known(app))
        assertTrue(prefs.all.isEmpty()) // no marker was durably written
        assertTrue(PersonalVaultReceipt.afterAuthenticatedOpen(original))
        assertEquals(mapOf("authenticated" to true),prefs.all)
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
            assertTrue(writer.known { error("must see pending authenticated owner") })
            assertFalse(writer.record({ PriorVaultMarker.Verified }) { calls.incrementAndGet();true })
            assertEquals(1,calls.get())
        } finally { finish.countDown();owner.join(5000) }
        assertFalse(owner.isAlive);assertEquals(true,first)
        assertTrue(writer.record({ PriorVaultMarker.Verified }) { calls.incrementAndGet();true })
        assertEquals(1,calls.get())
    }
}
