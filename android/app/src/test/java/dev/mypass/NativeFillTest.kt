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

    @Test fun workerScanPreservesPolicyOrderAndDropsCancelledResults() {
        val pins = NativePins(context)
        val grant = offer()
        assertSame(grant,GrantSlot.claim(grant.token))
        val row = LoginRow("1".repeat(64),"Synthetic","","fixture",false,false)
        val other = row.copy(id = "2".repeat(64))
        val rows = listOf(other,row.copy(deleted = true),row.copy(origin = "https://example.test"),
            row.copy(id = "A".repeat(64)),row.copy(user = ""),row.copy(conflict = true),row)
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            fun scan(input: List<LoginRow>) = worker.submit<List<LoginRow>> {
                pins.candidates(grant,input)
            }.get(5,java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(listOf(other,row),scan(rows))
            val reads = java.util.concurrent.atomic.AtomicInteger()
            val interrupted = object : AbstractList<LoginRow>() {
                override val size = 5000
                override fun get(index: Int): LoginRow {
                    if (reads.incrementAndGet() == 3) grant.signal.cancel()
                    return row
                }
            }
            assertTrue(scan(interrupted).isEmpty())
            assertTrue(reads.get() in 3..32)
            assertTrue(scan(rows).isEmpty())
        } finally {
            worker.shutdownNow()
            GrantSlot.discard(grant)
        }
    }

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
        val grant = offer()
        assertSame(grant,GrantSlot.claim(grant.token))
        val receipt = checkNotNull(GrantSlot.confirm(grant,row))
        assertTrue(pins.pin(receipt))
        assertTrue(GrantSlot.consumePinned(receipt))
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
        val row = LoginRow("9".repeat(64),"Synthetic","","fixture",false,false)
        val first = offer()
        assertNull(GrantSlot.claim("wrong"))
        assertSame(first,GrantSlot.claim(first.token))
        assertNull(GrantSlot.claim(first.token))
        val old = checkNotNull(GrantSlot.confirm(first,row))
        val second = offer()
        assertFalse(GrantSlot.consumePinned(old))
        assertSame(second,GrantSlot.claim(second.token))
        val secondReceipt = checkNotNull(GrantSlot.confirm(second,row))
        second.signal.cancel()
        assertFalse(GrantSlot.consumePinned(secondReceipt))
        val third = offer()
        assertSame(third,GrantSlot.claim(third.token))
        val receipt = checkNotNull(GrantSlot.confirm(third,row))
        assertFalse(GrantSlot.consumePinned(receipt)) // No pin yet.
        assertTrue(NativePins(context).pin(receipt))
        assertTrue(GrantSlot.consumePinned(receipt))
        assertFalse(GrantSlot.consumePinned(receipt))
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

    private val pinPrefs get() = context.getSharedPreferences("native-login-pins",android.content.Context.MODE_PRIVATE)
    private fun approved(row: LoginRow): ConfirmedFill {
        val grant = offer()
        assertSame(grant,GrantSlot.claim(grant.token))
        return checkNotNull(GrantSlot.confirm(grant,row))
    }

    @Test fun supersededCanceledOrForgedConfirmationCannotWritePins() {
        val row = LoginRow("2".repeat(64),"Synthetic","","fixture",false,false)
        val pins = NativePins(context)
        val before = pinPrefs.all.toMap()
        val old = approved(row)
        val newer = offer()
        assertFalse(pins.pin(old)); assertEquals(before,pinPrefs.all)
        assertFalse(GrantSlot.consumePinned(old)); assertTrue(GrantSlot.offered(newer))
        assertSame(newer,GrantSlot.claim(newer.token))
        val current = checkNotNull(GrantSlot.confirm(newer,row))
        assertNull(GrantSlot.confirm(newer,row))
        val forged = ConfirmedFill(newer,row)
        assertFalse(pins.pin(forged)); assertFalse(GrantSlot.consumePinned(forged))
        assertEquals(before,pinPrefs.all)
        newer.signal.cancel()
        assertFalse(pins.pin(current)); assertFalse(GrantSlot.consumePinned(current))
        assertEquals(before,pinPrefs.all)
        GrantSlot.discard(newer)
    }

    @Test fun originalAdmittedPinCanCommitButSupersessionDuringCommitCannotDeliver() {
        val row = LoginRow("3".repeat(64),"Synthetic","","fixture",false,false)
        assertTrue(pinPrefs.edit().clear().commit())
        val old = approved(row)
        var successor: FillGrant? = null
        val changed = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, _ ->
            if (successor == null) successor = offer()
        }
        pinPrefs.registerOnSharedPreferenceChangeListener(changed)
        try {
            // Real preference listener runs during commit of the already
            // admitted own metadata. It creates a distinct newer request.
            assertFalse(NativePins(context).pin(old))
            val next = checkNotNull(successor)
            assertTrue(GrantSlot.offered(next)); assertFalse(GrantSlot.consumePinned(old))
            assertEquals(app.signer,pinPrefs.getString("signer."+app.pkg,null))
            assertEquals(app.pkg,pinPrefs.getString("item."+row.id.take(32),null))
            assertSame(next,GrantSlot.claim(next.token)); GrantSlot.discard(next)
        } finally { pinPrefs.unregisterOnSharedPreferenceChangeListener(changed) }
    }

    @Test fun exactAlreadyPinnedRevisionDoesNotWriteAgainAndOnlyOwnReceiptIssues() {
        val row = LoginRow("4".repeat(64),"Synthetic","","fixture",false,false)
        val pins = NativePins(context)
        val first = approved(row); assertTrue(pins.pin(first)); assertTrue(GrantSlot.consumePinned(first))
        val before = pinPrefs.all.toMap()
        var notifications=0
        val changed = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> notifications++ }
        pinPrefs.registerOnSharedPreferenceChangeListener(changed)
        try {
            val next = approved(row.copy(id="4".repeat(32)+"5".repeat(32)))
            assertTrue(pins.pin(next)); assertEquals(before,pinPrefs.all); assertEquals(0,notifications)
            assertFalse(GrantSlot.consumePinned(first)); assertTrue(GrantSlot.consumePinned(next))
            assertFalse(GrantSlot.consumePinned(next))
        } finally { pinPrefs.unregisterOnSharedPreferenceChangeListener(changed) }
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
