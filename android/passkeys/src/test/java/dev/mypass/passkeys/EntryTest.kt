package dev.mypass.passkeys

import android.app.Activity
import android.content.Intent
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.SystemClock
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderClearCredentialStateRequest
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

    @Test fun frameworkEntryIsGenericAndRejectsMalformedCandidateHash() {
        val service = Robolectric.buildService(NativePasskeys::class.java).create()
        try {
            val provider = service.get()
            var offers = 0
            var rejected = 0
            val receiver = object : OutcomeReceiver<BeginCreateCredentialResponse,CreateCredentialException> {
                override fun onResult(result: BeginCreateCredentialResponse) {
                    val entry = result.createEntries.single()
                    assertEquals("My Pass",entry.accountName)
                    assertFalse(entry.isAutoSelectAllowed)
                    offers++
                }
                override fun onError(error: CreateCredentialException) { rejected++ }
            }
            for (hash in listOf(null,ByteArray(32),ByteArray(31))) {
                val request = BeginCreatePublicKeyCredentialRequest(options,null,Bundle(),hash)
                provider.onBeginCreateCredentialRequest(request,CancellationSignal(),receiver)
                provider.onBeginCreateCredentialRequest(request,CancellationSignal().apply { cancel() },receiver)
            }
            assertEquals(2,offers)
            assertEquals(1,rejected)
        } finally { service.destroy() }
    }

    @Test fun delegatedOriginRequiresChromeReleaseAndCannotFallBackToNative() {
        val input = Options.parse(options,true)
        val signing = SigningInfo().also { shadowOf(it).setSignatures(arrayOf(Signature(byteArrayOf(1,2,3)))) }
        for (pkg in listOf("com.android.chrome","org.example.app")) {
            val origin = CallingAppInfo(pkg,signing,"https://example.org")
            assertTrue(runCatching { origin.checkedClient(input,ByteArray(32)) }.isFailure)
            assertTrue(runCatching { origin.checkedClient(input,null) }.isFailure)
            val direct = CallingAppInfo(pkg,signing,null)
            assertTrue(runCatching { direct.checkedClient(input,ByteArray(32)) }.isFailure)
            assertNull(direct.checkedClient(input,null).web)
        }
    }

    @Test fun mixedPasswordAndPasskeyRequestOffersOneGenericEntryForVault() {
        val service = Robolectric.buildService(NativePasskeys::class.java).create()
        val app = RuntimeEnvironment.getApplication()
        val vault = java.io.File(app.noBackupFilesDir,"personal.mypass")
        check(vault.createNewFile())
        try {
            val options = """{"rpId":"example.org","challenge":"QW5kcm9pZFRlc3RGaXh0dXJl"}"""
            val passkey = BeginGetPublicKeyCredentialOption(Bundle(),"fixture",options)
            val password = androidx.credentials.provider.BeginGetPasswordOption(emptySet(),Bundle(),"other")
            var count = -1
            val callback = object : OutcomeReceiver<BeginGetCredentialResponse,GetCredentialException> {
                override fun onResult(result: BeginGetCredentialResponse) { count = result.credentialEntries.size }
                override fun onError(error: GetCredentialException) { fail("Unexpected error") }
            }
            val provider = service.get()
            provider.onBeginGetCredentialRequest(BeginGetCredentialRequest(listOf(password,passkey),null),
                CancellationSignal(),callback)
            assertEquals(1,count)
            provider.onBeginGetCredentialRequest(BeginGetCredentialRequest(listOf(passkey,passkey),null),
                CancellationSignal(),callback)
            assertEquals(0,count)
        } finally {
            Pending.cancel()
            vault.delete()
            service.destroy()
        }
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
    @Test fun canceledProviderRequestsNeverSupersedeClaimedOriginal() {
        val app = RuntimeEnvironment.getApplication()
        val service = Robolectric.buildService(NativePasskeys::class.java).create()
        val provider = service.get()
        val original = Selection(Options.parse(options,true),null,CancellationSignal())
        val prefs = provider.getSharedPreferences("passkeys",0)
        // Owned noncredential sentinel makes the generic get entry path
        // eligible without creating a real signing key or passkey record.
        prefs.edit().putString("fixture-presence","synthetic").commit()
        Pending.offer(app,original)
        assertSame(original,Pending.take(original.token))
        val cancelled = CancellationSignal().apply { cancel() }
        val create = BeginCreatePublicKeyCredentialRequest(options,null,Bundle(),null)
        val getOptions = """{"rpId":"example.org","challenge":"QW5kcm9pZFRlc3RGaXh0dXJl"}"""
        val get = BeginGetCredentialRequest(listOf(BeginGetPublicKeyCredentialOption(Bundle(),"fixture",getOptions)),null)
        val signing = SigningInfo().also { shadowOf(it).setSignatures(arrayOf(Signature(byteArrayOf(1,2,3)))) }
        val clear = ProviderClearCredentialStateRequest(CallingAppInfo("fixture.invalid",signing,null))
        var clears = 0
        val clearReceiver = object : OutcomeReceiver<Void?,ClearCredentialException> {
            override fun onResult(result: Void?) { clears++ }
            override fun onError(error: ClearCredentialException) { fail("Unexpected clear error") }
        }
        try {
            provider.onBeginCreateCredentialRequest(create,cancelled,
                object : OutcomeReceiver<BeginCreateCredentialResponse,CreateCredentialException> {
                    override fun onResult(result: BeginCreateCredentialResponse) { fail("Canceled create callback") }
                    override fun onError(error: CreateCredentialException) { fail("Canceled create error") }
                })
            assertTrue(Pending.active(original))
            provider.onBeginGetCredentialRequest(get,cancelled,
                object : OutcomeReceiver<BeginGetCredentialResponse,GetCredentialException> {
                    override fun onResult(result: BeginGetCredentialResponse) { fail("Canceled get callback") }
                    override fun onError(error: GetCredentialException) { fail("Canceled get error") }
                })
            assertTrue(Pending.active(original))
            provider.onClearCredentialStateRequest(clear,cancelled,clearReceiver)
            assertEquals(0,clears)
            assertTrue(Pending.active(original))

            val invalid = Selection(Options.parse(options,true),null,cancelled)
            assertThrows(IllegalStateException::class.java) { Pending.offer(app,invalid) }
            assertTrue(Pending.active(original))
            Pending.cancel(invalid)
            assertTrue(Pending.active(original))
            provider.onClearCredentialStateRequest(clear,CancellationSignal(),clearReceiver)
            assertEquals(1,clears)
            assertFalse(Pending.active(original))
        } finally {
            Pending.cancel(original)
            prefs.edit().remove("fixture-presence").commit()
            service.destroy()
        }
    }

    @Test fun lateCancellationCancelsOnlyExactOwnedPendingSender() {
        val app = RuntimeEnvironment.getApplication()
        fun issue(signal: CancellationSignal) = Selection(Options.parse(options,true),null,signal)
        val originalSignal = CancellationSignal()
        val original = issue(originalSignal)
        val originalSender = Pending.offer(app,original)
        assertSame(original,Pending.take(original.token))
        assertFalse(shadowOf(originalSender).isCanceled)
        originalSignal.cancel()
        assertFalse(Pending.active(original))
        assertTrue(shadowOf(originalSender).isCanceled)

        val predecessorSignal = CancellationSignal()
        val predecessor = issue(predecessorSignal)
        val predecessorSender = Pending.offer(app,predecessor)
        val successorSignal = CancellationSignal()
        val successor = issue(successorSignal)
        val successorSender = Pending.offer(app,successor)
        try {
            assertTrue(shadowOf(predecessorSender).isCanceled)
            assertSame(successor,Pending.take(successor.token))
            predecessorSignal.cancel()
            assertTrue(Pending.active(successor))
            assertFalse(shadowOf(successorSender).isCanceled)
            successorSignal.cancel()
            assertFalse(Pending.active(successor))
            assertTrue(shadowOf(successorSender).isCanceled)
        } finally { Pending.cancel(successor) }
    }

}
