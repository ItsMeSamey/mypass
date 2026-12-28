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
            authenticating.authenticate { secret -> calls++; assertNull(secret) }
            assertEquals(1, calls)
            assertFalse(authenticating.prompting)
            assertTrue(authenticating.failed)
            assertTrue(authenticating.enabled)
            assertEquals("A===", owned.getString("personal.unlock", null))
        }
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
