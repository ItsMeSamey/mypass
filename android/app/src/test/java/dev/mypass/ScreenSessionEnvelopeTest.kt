package dev.mypass

import android.content.Context
import java.nio.ByteBuffer
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** Own synthetic preference records and already-decrypted literal bytes only.
 * Does not provide a fake AndroidKeyStore or claim platform authentication. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35], manifest=Config.NONE)
class ScreenSessionEnvelopeTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val prefs get() = app.getSharedPreferences("screen-session",Context.MODE_PRIVATE)
    private fun fixture() = ScreenSession(app,LoginSession(app))
    private fun seed(encoded: String, deadline: Long = Long.MAX_VALUE, enabled: Boolean = true) {
        assertTrue(prefs.edit().clear().putString("personal.screen",encoded)
            .putLong("deadline",deadline).putBoolean("enabled",enabled).commit())
    }
    private fun plain() = ByteBuffer.allocate(4).putChar('x').putChar('y').array()
    private fun wiped(bytes: ByteArray) = bytes.all { it == 0.toByte() }

    @Test fun sameDeadlineSuccessorRejectsOldDeliveryAndRetirement() {
        val first = fixture(); val second = fixture()
        seed("owned fixture old")
        val original = checkNotNull(first.capture())
        seed("owned fixture successor")
        val successor = checkNotNull(second.capture())
        assertEquals(original.deadline,successor.deadline)
        assertNotEquals(original,successor)
        val stale = plain()
        assertThrows(IllegalStateException::class.java) { first.deliverRestored(original,stale,true,100) }
        assertTrue(wiped(stale))
        val before = prefs.all.toMap()
        assertNull(first.clearCaptured(original))
        assertEquals(before,prefs.all)
        assertTrue(second.owns(successor))
        val current = plain()
        val chars = second.deliverRestored(successor,current,true,100)
        try { assertArrayEquals(charArrayOf('x','y'),chars); assertTrue(wiped(current)) }
        finally { chars.fill('\u0000') }
    }

    @Test fun modeOrSetupOrExplicitRemovalInvalidatesSameCiphertext() {
        for (change in listOf<(android.content.SharedPreferences.Editor)->Unit>(
            { it.putBoolean("enabled",false) }, { it.putBoolean("setup",true) },
            { it.remove("personal.screen").remove("deadline") })) {
            seed("owned same ciphertext")
            val owner = fixture(); val original = checkNotNull(owner.capture())
            assertTrue(prefs.edit().also(change).commit())
            val before = prefs.all.toMap(); val data = plain()
            assertThrows(IllegalStateException::class.java) { owner.deliverRestored(original,data,true,100) }
            assertTrue(wiped(data)); assertNull(owner.clearCaptured(original)); assertEquals(before,prefs.all)
        }
    }

    @Test fun currentReferenceRetiresWithoutChangingModeOrSetup() {
        seed("owned finite fixture",500,false)
        assertTrue(prefs.edit().putBoolean("setup",true).commit())
        val owner = fixture(); val original = checkNotNull(owner.capture())
        val expired = plain()
        assertThrows(IllegalStateException::class.java) { owner.deliverRestored(original,expired,true,500) }
        assertTrue(wiped(expired))
        val locked = plain()
        assertThrows(IllegalStateException::class.java) { owner.deliverRestored(original,locked,false,100) }
        assertTrue(wiped(locked))
        assertEquals(SessionRetirement(true,true),owner.clearCaptured(original))
        assertFalse(prefs.contains("personal.screen")); assertFalse(prefs.contains("deadline"))
        assertTrue(prefs.getBoolean("setup",false)); assertFalse(prefs.getBoolean("enabled",true))
        assertNull(owner.clearCaptured(original))
    }

    @Test fun alreadyRetiredActivityFailureCannotRemoveNewEnvelope() {
        seed("owned old activity")
        val original = checkNotNull(fixture().capture())
        // Actual Activity construction/attachment; no onCreate, real vault,
        // worker, system biometric prompt or native helper in this test.
        val activity = Robolectric.buildActivity(MainActivity::class.java).get()
        val retire = MainActivity::class.java.getDeclaredMethod("retireCapturedSaved", ScreenSessionEnvelope::class.java)
        retire.isAccessible = true
        seed("owned newer activity")
        val before = prefs.all.toMap()
        retire.invoke(activity,original)
        assertEquals(before,prefs.all)
        val suppress = MainActivity::class.java.getDeclaredField("suppressResume").apply { isAccessible=true }
        val admitted = MainActivity::class.java.getDeclaredField("resumeAdmitted").apply { isAccessible=true }
        assertTrue(suppress.getBoolean(activity)); assertFalse(admitted.getBoolean(activity))
        retire.invoke(activity,null as ScreenSessionEnvelope?)
        assertEquals(before,prefs.all)
    }
}
