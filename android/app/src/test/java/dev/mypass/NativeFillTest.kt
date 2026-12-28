package dev.mypass

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.os.CancellationSignal
import android.os.SystemClock
import android.text.InputType
import android.view.View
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
class NativeFillTest {
    private val context = RuntimeEnvironment.getApplication()
    private val app = AppIdentity(ComponentName("org.example.app","LoginActivity"),10001,"a".repeat(64))
    private val username = View(context).autofillId
    private val password = View(context).autofillId
    private val text = InputType.TYPE_CLASS_TEXT
    private val secret = text or InputType.TYPE_TEXT_VARIATION_PASSWORD

    @Test fun focusedNativePartitionOnly() {
        val scan = FormScan()
        scan.field(username,View.AUTOFILL_HINT_USERNAME,text,false)
        scan.field(password,View.AUTOFILL_HINT_PASSWORD,secret,true)
        assertEquals(Form(username,password),scan.finish())
        assertThrows(IllegalArgumentException::class.java) {
            scan.field(password,View.AUTOFILL_HINT_PASSWORD,secret,true)
        }
        for (kind in listOf(text,text or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            text or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) {
            assertThrows(IllegalArgumentException::class.java) {
                FormScan().field(password,View.AUTOFILL_HINT_PASSWORD,kind,true)
            }
        }
        for (focus in listOf(true,false)) assertThrows(IllegalArgumentException::class.java) {
            FormScan().apply {
                field(username,View.AUTOFILL_HINT_USERNAME,text,focus)
                field(password,View.AUTOFILL_HINT_PASSWORD,secret,focus)
            }.finish()
        }
        assertThrows(IllegalArgumentException::class.java) {
            FormScan().field(password,"newPassword",secret,true)
        }
    }

    @Test fun pinRequiresExactSignerPackageAndNativeLiveLogin() {
        val pins = NativePins(context)
        val row = LoginRow("1".repeat(64),"Synthetic","","fixture",false,false)
        assertTrue(pins.pin(app,row))
        assertTrue(pins.allows(app,row.copy(id = "1".repeat(32)+"2".repeat(32))))
        assertFalse(pins.allows(app.copy(signer = "b".repeat(64)),row))
        assertFalse(pins.allows(app.copy(component = ComponentName("other.app","Login")),row))
        assertFalse(pins.allows(app,row.copy(deleted = true)))
        assertFalse(pins.allows(app,row.copy(conflict = true)))
        assertFalse(pins.allows(app,row.copy(origin = "https://example.org")))
        assertFalse(pins.allows(app,row.copy(user = "")))
        assertNull(context.resolveNative(app.component))
    }

    private fun prepared(signal: CancellationSignal = CancellationSignal()): OwnedFillSender {
        val ticket = checkNotNull(GrantSlot.begin(signal))
        return FillGrant(app,Form(username,password),ticket).sender(context)
    }
    private fun offer(): FillGrant = prepared().also {
        assertTrue(GrantSlot.publish(it.grant.attempt,it))
    }.grant
    private fun canceled(value: OwnedFillSender) = shadowOf(value.sender).isCanceled

    @Test fun exactOneShotAndCancellation() {
        val first = offer()
        assertNull(GrantSlot.claim("wrong"))
        assertSame(first,GrantSlot.claim(first.token))
        assertNull(GrantSlot.claim(first.token))
        val second = offer()
        assertFalse(GrantSlot.consume(first))
        assertSame(second,GrantSlot.claim(second.token))
        second.signal.cancel()
        assertFalse(GrantSlot.consume(second))
        val third = offer()
        assertSame(third,GrantSlot.claim(third.token))
        assertTrue(GrantSlot.consume(third))
        assertFalse(GrantSlot.consume(third))
        val expired = offer()
        SystemClock.sleep(91000)
        assertNull(GrantSlot.claim(expired.token))
    }

    @Test fun preCanceledActualOfferDoesNotReplaceClaimedOriginal() {
        val original = prepared()
        assertTrue(GrantSlot.publish(original.grant.attempt,original))
        assertSame(original.grant,GrantSlot.claim(original.grant.token))
        val preCanceled = CancellationSignal().apply { cancel() }
        val request = android.service.autofill.FillRequest::class.java.getConstructor(
            Int::class.javaPrimitiveType, List::class.java, List::class.java,
            android.os.Bundle::class.java, Int::class.javaPrimitiveType,
            android.view.inputmethod.InlineSuggestionsRequest::class.java, android.content.IntentSender::class.java
        ).newInstance(37,emptyList<android.service.autofill.FillContext>(),emptyList<String>(),
            android.os.Bundle(),0,null,null)
        assertNull(context.offerFill(request,preCanceled))
        assertNull(GrantSlot.begin(preCanceled))
        assertTrue(GrantSlot.active(original.grant)); assertFalse(canceled(original))
        GrantSlot.discard(original.grant)
        assertTrue(canceled(original))
    }

    @Test fun delayedOldPublicationAndCleanupCannotRetireNewSenderOrDuplicateAlias() {
        val old = prepared()
        val current = prepared()
        assertNotEquals(old.grant.token,current.grant.token)
        assertNotEquals(old.sender,current.sender)
        assertFalse(GrantSlot.publish(current.grant.attempt,old)) // wrong attempt even before current publishes
        assertTrue(GrantSlot.publish(current.grant.attempt,current))
        assertFalse(GrantSlot.publish(old.grant.attempt,old))
        GrantSlot.abandon(old.grant.attempt)
        GrantSlot.cancelUnissued(old)
        GrantSlot.discard(old.grant)
        assertTrue(canceled(old)); assertFalse(canceled(current)); assertTrue(GrantSlot.offered(current.grant))
        // Android may return a different wrapper for the same immutable
        // action/sender. A duplicate cleanup may never cancel that identity.
        val same = current.grant.sender(context)
        assertEquals(current.sender,same.sender)
        assertFalse(GrantSlot.publish(current.grant.attempt,same))
        GrantSlot.cancelUnissued(same)
        assertFalse(canceled(current)); assertTrue(GrantSlot.offered(current.grant))
        assertSame(current.grant,GrantSlot.claim(current.grant.token))
        assertNull(GrantSlot.claim(current.grant.token)); GrantSlot.discard(current.grant)
        assertTrue(canceled(current))
    }

    @Test fun canceledOrAbandonedAfterAdmissionNeverPublishes() {
        val original = prepared()
        assertTrue(GrantSlot.publish(original.grant.attempt,original))
        val signal = CancellationSignal()
        val arriving = prepared(signal)
        // A genuinely admitted new request retires the old security context.
        assertTrue(canceled(original)); assertFalse(GrantSlot.offered(original.grant))
        signal.cancel()
        assertFalse(GrantSlot.publish(arriving.grant.attempt,arriving))
        GrantSlot.abandon(arriving.grant.attempt); GrantSlot.cancelUnissued(arriving)
        assertTrue(canceled(arriving)); assertNull(GrantSlot.claim(arriving.grant.token))
        val abandoned = prepared()
        GrantSlot.abandon(abandoned.grant.attempt)
        assertFalse(GrantSlot.publish(abandoned.grant.attempt,abandoned))
        GrantSlot.cancelUnissued(abandoned); assertTrue(canceled(abandoned))
    }

    @Test fun approvalWithForgedLaunchReturnsNothing() {
        val launch = Intent(context,FillApproval::class.java).setAction("synthetic")
        Robolectric.buildActivity(FillApproval::class.java,launch).create().use { controller ->
            val activity = controller.get()
            assertTrue(activity.isFinishing)
            assertEquals(Activity.RESULT_CANCELED,shadowOf(activity).resultCode)
            assertNull(shadowOf(activity).resultIntent)
        }
    }
}
