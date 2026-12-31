package dev.mypass

import com.smallthingz.mysync.client.Identity
import com.smallthingz.mysync.client.VaultChannel
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.*

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ReviewedSyncTest {
    private val owner = Identity("a".repeat(64), "b".repeat(64), "c".repeat(64))

    @Test fun encryptedInboxReceiptMatchesLinuxRegardlessOfArrivalOrder() {
        val phone = "b".repeat(64)
        val desktop = "c".repeat(64)
        val blocks = listOf((phone+"one").toByteArray(),(desktop+"two").toByteArray())
        val expected = "KV_OK local=1 remote=1 tag=11914c19a28a98c57d12f3cc"
        assertEquals(expected,VaultInbox.receipt(phone,blocks))
        assertEquals(expected,VaultInbox.receipt(desktop,blocks.reversed()))
        assertNotEquals(expected,VaultInbox.receipt(phone,blocks.drop(1)))
        assertNotEquals(expected,VaultInbox.receipt(phone,blocks + ("d".repeat(64)+"third").toByteArray()))
    }

    @Test fun savedPasskeySignalsOnlyLinkedAccountsAndNeverPublishesAfterDisconnect() {
        val app = RuntimeEnvironment.getApplication() as MyPassApplication
        app.syncPrefs.edit().clear().commit()
        try {
            app.saved()
            assertFalse(app.syncPrefs.getBoolean("pending", false))
            app.syncPrefs.edit().putString("account", owner.account).commit()
            assertEquals(owner.account, app.linkedAccount())
            app.saved()
            assertTrue(app.syncPrefs.getBoolean("pending", false))
            app.syncPrefs.edit().putBoolean("off", true).commit()
            assertNull(app.linkedAccount())
            assertThrows(IllegalStateException::class.java) {
                app.publish(owner.account) { _, _ -> throw AssertionError("Disconnected writer") }
            }
        } finally { app.syncPrefs.edit().clear().commit() }
    }

    @Test fun deviceAndAccountMustBothBeExplicitlyBound() {
        val app = RuntimeEnvironment.getApplication()
        app.syncPrefs.edit().clear().putString("account", owner.account).commit()
        try {
            assertFalse(app.matchesOwner(owner))
            app.syncPrefs.edit().putString("local", owner.local).commit()
            assertTrue(app.matchesOwner(owner))
            assertTrue(app.matchesOwner(owner.copy(epoch = "d".repeat(64))))
            assertFalse(app.matchesOwner(owner.copy(local = "d".repeat(64))))
            assertFalse(app.matchesOwner(owner.copy(account = "e".repeat(64))))
            app.syncPrefs.edit().putBoolean("off", true).commit()
            assertFalse(app.matchesOwner(owner))
        } finally { app.syncPrefs.edit().clear().commit() }
    }

    @Test fun opaqueBlocksReachTheHelperOnlyAfterCompleteValidatedSnapshot() {
        val frame = ByteArrayOutputStream().apply {
            DataOutputStream(this).apply { writeInt(2); writeBytes(owner.local); write(byteArrayOf(3, 4)) }
        }.toByteArray()
        val end = ByteArray(4)
        fun read(bytes: ByteArray) = VaultChannel.readBlocks(DataInputStream(bytes.inputStream()))
        assertArrayEquals(owner.local.toByteArray() + byteArrayOf(3, 4), read(frame + end).single())
        assertTrue(read(end).isEmpty())
        for (invalid in listOf(frame, frame + frame + end, byteArrayOf(0, 64, 0, 0),
            frame.copyOf().apply { this[4] = 'Z'.code.toByte() } + end)) {
            assertTrue(runCatching { read(invalid) }.isFailure)
        }
    }
}
