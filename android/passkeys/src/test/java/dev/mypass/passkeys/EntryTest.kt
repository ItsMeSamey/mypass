package dev.mypass.passkeys

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.SystemClock
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35])
class EntryTest {
    private val options = """{"challenge":"QW5kcm9pZFRlc3RGaXh0dXJl","rp":{"id":"example.org","name":"Example"},
        "user":{"id":"dGVzdA","name":"fixture","displayName":"Fixture"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""

    @Test fun frameworkEntryIsGenericAndRejectsDelegatedHash() {
        val service = Robolectric.buildService(NativePasskeys::class.java).create()
        try {
            val provider = service.get()
            var offers = 0
            var rejected = 0
            val receiver = object : OutcomeReceiver<BeginCreateCredentialResponse,CreateCredentialException> {
                override fun onResult(result: BeginCreateCredentialResponse) {
                    val entry = result.createEntries.single()
                    assertEquals("MyPass on this device",entry.accountName)
                    assertFalse(entry.isAutoSelectAllowed)
                    offers++
                }
                override fun onError(error: CreateCredentialException) { rejected++ }
            }
            for (hash in listOf(null,ByteArray(32))) {
                val request = BeginCreatePublicKeyCredentialRequest(options,null,Bundle(),hash)
                provider.onBeginCreateCredentialRequest(request,CancellationSignal(),receiver)
                provider.onBeginCreateCredentialRequest(request,CancellationSignal().apply { cancel() },receiver)
            }
            assertEquals(1,offers)
            assertEquals(1,rejected)
        } finally { service.destroy() }
    }

    @Test fun cancellationExpiryAndSupersessionBlockSelection() {
        val app = RuntimeEnvironment.getApplication()
        fun issue(signal: CancellationSignal = CancellationSignal()) =
            Selection(Options.parse(options,true),null,signal).also { Pending.offer(app,it) }
        val cancel = CancellationSignal()
        val request = issue(cancel)
        assertNull(Pending.take("forged"))
        assertSame(request,Pending.take(request.token))
        assertNull(Pending.take(request.token))
        cancel.cancel()
        assertFalse(Pending.active(request))
        val previous = issue()
        val current = issue()
        assertNull(Pending.take(previous.token))
        SystemClock.sleep(91_000)
        assertNull(Pending.take(current.token))
    }

    @Test fun noFinalSystemRequestNeverOpensApproval() {
        val app = RuntimeEnvironment.getApplication()
        val request = Selection(Options.parse(options,true),null,CancellationSignal())
        Pending.offer(app,request)
        val intent = Intent(app,PasskeyApproval::class.java).setAction(request.token)
        Robolectric.buildActivity(PasskeyApproval::class.java,intent).create().use {
            assertTrue(it.get().isFinishing)
            assertEquals(Activity.RESULT_CANCELED,shadowOf(it.get()).resultCode)
            assertNull(shadowOf(it.get()).resultIntent)
        }
    }
}
