package dev.mypass

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ClipboardExpiryTest {
    private lateinit var clipboard: ClipboardManager
    @Before fun ownClipboard() {
        clipboard = RuntimeEnvironment.getApplication().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.clearPrimaryClip()
    }
    private fun syntheticClip(tag: String?) {
        val clip = ClipData.newPlainText("Synthetic", "owned fixture")
        if (tag != null) clip.description.extras = PersistableBundle().apply { putString(ClipboardExpiry.TAG, tag) }
        clipboard.setPrimaryClip(clip)
    }
    @Test fun lostFocusAtExpiryDefersExactCleanupUntilRegainWithoutAccess() {
        val owner = ClipboardExpiry()
        syntheticClip("first")
        owner.record("first", 100L, 30000L, null)
        var reads = 0
        val access = { reads++; clipboard }
        assertEquals(1L, owner.tick(true, 0L, 30099L, access))
        assertNull(owner.tick(false, 0L, 30100L, access))
        assertEquals(0, reads)
        assertTrue(clipboard.hasPrimaryClip())
        assertNull(owner.tick(true, 0L, 50000L, access))
        assertEquals(1, reads)
        assertFalse(clipboard.hasPrimaryClip())
        assertNull(owner.tick(true, 0L, 50001L, access))
        assertEquals(1, reads)
    }
    @Test fun differentClipAndSuccessorDeadlineAreNeverClearedByOldTimeout() {
        val owner = ClipboardExpiry()
        syntheticClip("old")
        owner.record("old", 0L, 30L, null)
        syntheticClip(null)
        owner.tick(true, 0L, 40L) { clipboard }
        assertTrue(clipboard.hasPrimaryClip())
        syntheticClip("old")
        owner.record("old", 40L, 30L, null)
        syntheticClip("new")
        owner.record("new", 60L, 30L, null)
        assertEquals(20L, owner.tick(true, 0L, 70L) { error("old timer must not access clipboard") })
        assertEquals("new", clipboard.primaryClipDescription?.extras?.getString(ClipboardExpiry.TAG))
        owner.tick(true, 0L, 90L) { clipboard }
        assertFalse(clipboard.hasPrimaryClip())
    }
    @Test fun absoluteTotpWindowAndRollbackRetireOwnClipEarly() {
        val owner = ClipboardExpiry()
        val code = VerificationWindow.received(30L, 60L, 45000L, 1000L)
        syntheticClip("forward")
        owner.record("forward", 1000L, 15000L, code)
        owner.tick(true, 60000L, 1001L) { clipboard }
        assertFalse(clipboard.hasPrimaryClip())
        syntheticClip("rollback")
        owner.record("rollback", 1000L, 15000L, code)
        owner.tick(true, 44999L, 1001L) { clipboard }
        assertFalse(clipboard.hasPrimaryClip())
    }
    @Test fun deniedAccessKeepsCleanupReceiptButDoesNotPollOrClearForeignClip() {
        val owner = ClipboardExpiry()
        syntheticClip("own")
        owner.record("own", 0L, 30L, null)
        assertNull(owner.tick(true, 0L, 31L) { throw SecurityException("synthetic") })
        assertTrue(clipboard.hasPrimaryClip())
        assertNull(owner.tick(false, 0L, 32L) { error("must not read while unfocused") })
        owner.tick(true, 0L, 33L) { clipboard }
        assertFalse(clipboard.hasPrimaryClip())
    }
}
