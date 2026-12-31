package dev.mypass

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import android.os.SystemClock
import android.service.autofill.Dataset
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.RemoteViews
import java.security.MessageDigest
import java.util.UUID

internal data class AppIdentity(val component: ComponentName, val uid: Int, val signer: String) {
    val pkg get() = component.packageName
}

internal fun Context.resolveNative(component: ComponentName): AppIdentity? = runCatching {
    val pkg = component.packageName
    require(pkg != packageName && pkg.length <= 255 &&
        pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
    val pm = packageManager
    val info = pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES)
    val app = requireNotNull(info.applicationInfo)
    require(app.enabled && app.uid != applicationInfo.uid && info.sharedUserId == null)
    require(pm.getActivityInfo(component,0).applicationInfo.uid == app.uid)
    val signer = requireNotNull(info.signingInfo).apkContentsSigners.single()
    val pin = MessageDigest.getInstance("SHA-256").digest(signer.toByteArray()).toHexString()
    AppIdentity(component,app.uid,pin)
}.getOrNull()

internal data class Form(val username: AutofillId, val password: AutofillId)
internal class FormScan {
    private var user: AutofillId? = null
    private var pass: AutofillId? = null
    private var focus = 0
    fun field(id: AutofillId, hint: String, input: Int, focused: Boolean) {
        require(input and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT)
        val variation = input and InputType.TYPE_MASK_VARIATION
        when (hint) {
            View.AUTOFILL_HINT_USERNAME -> {
                require(user == null && (variation == InputType.TYPE_TEXT_VARIATION_NORMAL ||
                    variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS))
                user = id
            }
            View.AUTOFILL_HINT_PASSWORD -> {
                require(pass == null && variation == InputType.TYPE_TEXT_VARIATION_PASSWORD)
                pass = id
            }
            else -> throw IllegalArgumentException("Unsupported field")
        }
        if (focused) focus++
    }
    fun finish(): Form {
        require(focus == 1 && user != pass)
        return Form(checkNotNull(user), checkNotNull(pass))
    }
}

// Only a single native login form with two visible, explicitly tagged fields.
// Never read the contents of a field or accept browser compatibility structures.
private fun form(structure: AssistStructure): Form {
    require(structure.windowNodeCount == 1)
    val scan = FormScan()
    var budget = 512
    fun visit(node: AssistStructure.ViewNode, visible: Boolean, depth: Int) {
        require(--budget >= 0 && depth <= 32 && !node.isAssistBlocked)
        require(node.webDomain == null && node.webScheme == null && node.htmlInfo == null &&
            !node.className.orEmpty().contains("WebView",ignoreCase=true))
        val shown = visible && node.visibility == View.VISIBLE && node.alpha > 0f
        if (node.autofillType != View.AUTOFILL_TYPE_NONE || !node.autofillHints.isNullOrEmpty() ||
            node.inputType != InputType.TYPE_NULL || node.className == "android.widget.EditText") {
            require(shown && node.isEnabled && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                node.className == "android.widget.EditText" && node.childCount == 0)
            val id = requireNotNull(node.autofillId)
            if (Build.VERSION.SDK_INT >= 36) require(!id.isVirtual)
            else require(node.id != View.NO_ID && node.idType == "id" &&
                node.idPackage == structure.activityComponent.packageName)
            scan.field(id, requireNotNull(node.autofillHints).single(), node.inputType, node.isFocused)
        }
        for (index in 0 until node.childCount) visit(node.getChildAt(index),shown,depth+1)
    }
    visit(structure.getWindowNodeAt(0).rootViewNode,true,0)
    return scan.finish()
}

internal class FillAttempt internal constructor(val signal: CancellationSignal) {
    val token = UUID.randomUUID().toString()
}
internal class FillGrant(val app: AppIdentity, val form: Form, val attempt: FillAttempt) {
    val token get() = attempt.token
    val signal get() = attempt.signal
    val expires = SystemClock.elapsedRealtime()+90_000
    fun valid() = !signal.isCanceled && SystemClock.elapsedRealtime() < expires
    fun sender(context: Context): OwnedFillSender = OwnedFillSender.create(context,this)
}
internal class OwnedFillSender private constructor(val grant: FillGrant, val sender: PendingIntent) {
    companion object {
        fun create(context: Context, grant: FillGrant): OwnedFillSender {
            val prompt = Intent(context,FillApproval::class.java).setAction(grant.token)
            val sender = PendingIntent.getActivity(context,0,prompt,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT)
            return OwnedFillSender(grant,sender)
        }
    }
}
internal data class IssuedFill(val grant: FillGrant, val response: FillResponse)
// Exact registered object identity, not a caller-supplied tuple, is authority.
// The private approval UI creates this only on explicit Confirm and fill.
internal class ConfirmedFill internal constructor(val grant: FillGrant, val row: LoginRow)

// Only the current request can open the private activity, once. A request
// validating outside this monitor owns an exact ticket; neither an already
// canceled request nor a delayed older publication may replace another.
internal object GrantSlot {
    private var pending: FillAttempt? = null
    private var current: OwnedFillSender? = null
    private var claimed = false
    private enum class PinPhase { Confirmed, Writing, Pinned, Failed }
    private var confirmation: ConfirmedFill? = null
    private var pinPhase: PinPhase? = null
    private fun clearConfirmation() { confirmation = null; pinPhase = null }
    private fun cancel(sender: PendingIntent?) { sender?.let { runCatching { it.cancel() } } }

    fun begin(signal: CancellationSignal): FillAttempt? {
        val (ticket, displaced) = synchronized(this) {
            if (signal.isCanceled) return null
            // Preserve the original security boundary: a genuine new
            // request retires the last offer even if validation later fails.
            val ticket = FillAttempt(signal)
            val displaced = current?.sender
            pending = ticket
            current = null
            claimed = false
            clearConfirmation()
            ticket to displaced
        }
        cancel(displaced) // Android call outside the ownership monitor.
        return ticket
    }
    @Synchronized fun pending(ticket: FillAttempt) = pending === ticket && !ticket.signal.isCanceled
    @Synchronized fun abandon(ticket: FillAttempt) {
        if (pending === ticket) pending = null
    }
    @Synchronized fun publish(ticket: FillAttempt, owned: OwnedFillSender): Boolean {
        if (pending !== ticket || owned.grant.attempt !== ticket || !owned.grant.valid()) return false
        pending = null
        current = owned
        claimed = false
        return true
    }
    fun cancelUnissued(owned: OwnedFillSender) {
        // Equality here is Android's sender identity, not a wrapper object.
        // An accidental retry of an issued sender must never cancel it. A
        // distinct ticket always has a distinct immutable token/action.
        val retired = synchronized(this) {
            if (pending === owned.grant.attempt) pending = null
            owned.sender.takeIf { current?.sender != it }
        }
        cancel(retired)
    }
    @Synchronized fun offered(value: FillGrant) = current?.grant === value && !claimed && value.valid()
    @Synchronized fun claim(token: String?): FillGrant? {
        val grant = current?.grant ?: return null
        if (claimed || grant.token != token || !grant.valid()) return null
        claimed = true
        return grant
    }
    @Synchronized fun active(value: FillGrant) = current?.grant === value && claimed && value.valid()
    @Synchronized fun confirm(value: FillGrant, row: LoginRow): ConfirmedFill? {
        if (!active(value) || confirmation != null || !row.nativeLogin()) return null
        return ConfirmedFill(value,row).also { confirmation = it; pinPhase = PinPhase.Confirmed }
    }
    @Synchronized fun confirmed(own: ConfirmedFill) =
        confirmation === own && pinPhase == PinPhase.Confirmed && active(own.grant)
    @Synchronized fun startPin(own: ConfirmedFill): Boolean {
        if (!confirmed(own)) return false
        pinPhase = PinPhase.Writing
        return true // Explicit user confirmation and still current at write admission.
    }
    @Synchronized fun finishPin(own: ConfirmedFill, stored: Boolean): Boolean {
        if (confirmation !== own || pinPhase != PinPhase.Writing || !active(own.grant)) return false
        pinPhase = if (stored) PinPhase.Pinned else PinPhase.Failed
        return stored
    }
    @Synchronized fun consumePinned(own: ConfirmedFill): Boolean {
        if (confirmation !== own || pinPhase != PinPhase.Pinned || !active(own.grant)) return false
        current = null // The claimant already consumed its one-shot sender.
        clearConfirmation()
        return true
    }
    fun discard(value: FillGrant) {
        val retired = synchronized(this) {
            if (current?.grant !== value) return
            current?.sender.also { current = null; clearConfirmation() }
        }
        cancel(retired)
    }
}

internal fun Context.selectedForFill() =
    getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true

internal fun Context.prepareFill(request: FillRequest, ticket: FillAttempt): IssuedFill? {
    if (!GrantSlot.pending(ticket) || request.flags and FillRequest.FLAG_COMPATIBILITY_MODE_REQUEST != 0 ||
        !selectedForFill() || !LoginSession(this).exists()) return null
    val structure = request.fillContexts.singleOrNull()?.structure ?: return null
    if (!GrantSlot.pending(ticket)) return null
    val app = resolveNative(structure.activityComponent) ?: return null
    return authenticatedOffer(ticket,app,form(structure))
}

@Suppress("DEPRECATION")
internal fun Context.authenticatedOffer(ticket: FillAttempt, app: AppIdentity, form: Form): IssuedFill? {
    if (!GrantSlot.pending(ticket)) return null
    var sender: OwnedFillSender? = null
    var published = false
    try {
        val grant = FillGrant(app,form,ticket)
        val auth = grant.sender(this)
        sender = auth
        val label = RemoteViews(packageName,android.R.layout.simple_list_item_1)
        label.setTextViewText(android.R.id.text1,"Unlock MyPass")
        val offer = Dataset.Builder(label).setValue(form.username,null).setValue(form.password,null)
            .setAuthentication(auth.sender.intentSender).build()
        val response = FillResponse.Builder().addDataset(offer).build()
        published = GrantSlot.publish(ticket,auth)
        return if (published) IssuedFill(grant,response) else null
    } finally {
        if (!published) {
            GrantSlot.abandon(ticket)
            sender?.let(GrantSlot::cancelUnissued)
        }
    }
}

private val nativeItemId = Regex("[0-9a-f]{64}")
internal fun LoginRow.nativeLogin() = origin.isEmpty() && !deleted && !conflict &&
    user.isNotBlank() && nativeItemId.matches(id)

// Store the local signer and stable item id only, never autofill values.
// A password change updates the revision (last 16 bytes), not the item id.
internal class NativePins(context: Context) {
    private val prefs = context.getSharedPreferences("native-login-pins",Context.MODE_PRIVATE)
    val knownVaultPolicy get() = prefs.all.keys.any { it.startsWith("signer.") || it.startsWith("item.") }
    private fun binding(app: AppIdentity, row: LoginRow): Pair<String?,String?>? {
        if (!row.nativeLogin()) return null
        return runCatching {
            val pin = prefs.getString("signer."+app.pkg,null)
            val pkg = prefs.getString("item."+row.id.take(32),null)
            if ((pin == null || pin == app.signer) && (pkg == null || (pkg == app.pkg && pin != null))) pin to pkg
            else null
        }.getOrNull()
    }
    fun allows(app: AppIdentity, row: LoginRow) = binding(app,row) != null
    // Read-only candidate scan on the unlock worker. Never cache approval:
    // release and pin each check the binding again on the main thread.
    fun candidates(grant: FillGrant, rows: List<LoginRow>): List<LoginRow> {
        val matches = ArrayList<LoginRow>()
        for (i in rows.indices) {
            if (i % 32 == 0 && !GrantSlot.active(grant)) return emptyList()
            val row = rows[i]
            if (allows(grant.app,row)) matches.add(row)
        }
        return if (GrantSlot.active(grant)) matches else emptyList()
    }
    fun pin(own: ConfirmedFill): Boolean {
        // The approval Activity is the sole production writer; all calls
        // are on its main looper. No lock is held around preference I/O.
        check(Looper.myLooper() == Looper.getMainLooper())
        val app = own.grant.app
        val row = own.row
        val before = binding(app,row) ?: return false
        if (!GrantSlot.startPin(own)) return false
        val stored = if (before.first == app.signer && before.second == app.pkg) true else runCatching {
            prefs.edit().putString("signer."+app.pkg,app.signer)
                .putString("item."+row.id.take(32),app.pkg).commit()
        }.getOrDefault(false)
        // The explicitly admitted own metadata commit may have completed
        // even as a newer request cancelled delivery. Never release a
        // credential for that obsolete receipt.
        return GrantSlot.finishPin(own,stored)
    }
}
