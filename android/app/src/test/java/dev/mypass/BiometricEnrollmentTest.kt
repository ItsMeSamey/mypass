package dev.mypass

import android.app.Activity
import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import java.security.InvalidKeyException
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** Owned ciphertext markers only; no real enrollment or Keystore access. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], manifest = Config.NONE)
class BiometricEnrollmentTest {
    private val prefs get() = RuntimeEnvironment.getApplication()
        .getSharedPreferences("owned-biometric-fault-test", Context.MODE_PRIVATE)
    private val key = "owned-ciphertext"
    private fun set(value: String) = BiometricEnrollment.preferences {
        assertTrue(prefs.edit().putString(key, value).commit())
    }
    private fun current() = prefs.getString(key, null)
    private fun retire(captured: String?, missing: Boolean, fault: Exception?) =
        BiometricEnrollment.retireCaptured(captured, missing, fault, ::current) {
            assertTrue(prefs.edit().remove(key).commit())
        }

    @Test fun unknownProviderAndCipherErrorsPreserveEnrollment() {
        set("original synthetic envelope")
        val original = current()
        for (error in listOf(KeyStoreException(), UnrecoverableKeyException(), InvalidKeyException(),
            AEADBadTagException(), IllegalArgumentException(), IllegalStateException(),
            RuntimeException(KeyPermanentlyInvalidatedException()))) {
            assertFalse(retire(original, false, error))
            assertEquals(original, current())
        }
        assertFalse(retire(original, false, null))
        assertEquals(original, current())
    }

    @Test fun exactDefiniteAbsenceRetiresPreferenceOnly() {
        set("original synthetic envelope")
        val captured = current()
        assertTrue(retire(captured, true, null))
        assertNull(current())
        assertFalse(retire(captured, true, null))
    }

    @Test fun directPlatformInvalidationRetiresExactCurrentPreference() {
        set("original synthetic envelope")
        assertTrue(retire(current(), false, KeyPermanentlyInvalidatedException()))
        assertNull(current())
    }

    @Test fun actualAuthenticationMetadataFailureKeepsEnrollmentAndClosesPrompt() {
        Robolectric.buildActivity(Activity::class.java).setup().use { controller ->
            val activity = controller.get()
            val owned = activity.getSharedPreferences("biometric", Context.MODE_PRIVATE)
            // Invalid Base64 padding deterministically fails before any key lookup.
            assertTrue(owned.edit().putString("personal.unlock", "A===").commit())
            val authenticating = BiometricUnlock(activity)
            assertTrue(authenticating.enabled)
            var calls = 0
            authenticating.authenticate({ true }) { secret -> calls++; assertNull(secret) }
            assertEquals(1, calls)
            assertFalse(authenticating.prompting)
            assertTrue(authenticating.failed)
            assertTrue(authenticating.enabled)
            assertEquals("A===", owned.getString("personal.unlock", null))
        }
    }

    @Test fun exactCurrentPromptIssuesOnlyOnceAndKeepsAuthorizedChars() {
        set("current synthetic envelope")
        var serial = true
        var consumed = 0
        val pass = "synthetic".toCharArray()
        val original = pass.copyOf()
        fun deliver(value: CharArray) = BiometricEnrollment.deliver(current(),::current,{ true },
            { true },{ serial },{ serial=false; consumed++ },value)
        assertEquals(BiometricEnrollment.Delivery.Issued,deliver(pass))
        assertArrayEquals(original,pass)
        val duplicate = "late synthetic".toCharArray()
        assertEquals(BiometricEnrollment.Delivery.Retired,deliver(duplicate))
        assertTrue(duplicate.all { it=='\u0000' })
        assertEquals(1,consumed)
        original.fill('\u0000'); pass.fill('\u0000')
    }

    @Test fun oldSuccessAfterOffReplacementOrOwnerRetirementWipesAndConsumesOnlyOwnPrompt() {
        for (reason in listOf("off","replacement","owner")) {
            set("original synthetic envelope")
            val captured = current()
            var serial=true
            var consumed=0
            var automatic=true
            var owner=true
            assertTrue(BiometricEnrollment.allows(captured,::current,{ automatic },{ owner },{ serial }))
            when(reason) {
                "off" -> automatic=false
                "replacement" -> set("successor synthetic envelope")
                "owner" -> owner=false
            }
            assertFalse(BiometricEnrollment.allows(captured,::current,{ automatic },{ owner },{ serial }))
            val pass = "late synthetic".toCharArray()
            assertEquals(BiometricEnrollment.Delivery.Denied,
                BiometricEnrollment.deliver(captured,::current,{ automatic },{ owner },{ serial },
                    { serial=false; consumed++ },pass))
            assertTrue(pass.all { it=='\u0000' })
            assertEquals(1,consumed)
            assertEquals(if(reason=="replacement") "successor synthetic envelope" else captured,current())
        }
    }

    @Test fun retiredOwnerCannotClearStillCurrentPreferenceAfterLateKeyFailure() {
        set("current synthetic envelope")
        assertFalse(BiometricEnrollment.retireCaptured(current(),true,null,::current,{ false }) {
            fail("retired owner reached retirement")
        })
        assertEquals("current synthetic envelope",current())
    }

    @Test fun retiredSignalCannotConsumeCurrentSuccessor() {
        set("current synthetic envelope")
        var newSerial=true
        val pass="old synthetic".toCharArray()
        assertEquals(BiometricEnrollment.Delivery.Retired,
            BiometricEnrollment.deliver(current(),::current,{ true },{ true },{ false },
                { newSerial=false },pass))
        assertTrue(newSerial)
        assertTrue(pass.all { it=='\u0000' })
    }

    @Test fun oldPromptCannotRetireNewEnrollment() {
        set("original synthetic envelope")
        val old = current()
        set("successor synthetic envelope")
        assertFalse(retire(old, true, null))
        assertFalse(retire(old, false, KeyPermanentlyInvalidatedException()))
        assertFalse(retire(null, true, null))
        assertEquals("successor synthetic envelope", current())
    }
}
