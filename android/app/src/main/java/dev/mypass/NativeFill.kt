package dev.mypass

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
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

internal class FillGrant(val app: AppIdentity, val form: Form, val signal: CancellationSignal) {
    val token = UUID.randomUUID().toString()
    val expires = SystemClock.elapsedRealtime()+90_000
    fun valid() = !signal.isCanceled && SystemClock.elapsedRealtime() < expires
}

// Only the current request can open the private activity, once. No vault data.
internal object GrantSlot {
    private var current: FillGrant? = null
    private var claimed = false
    @Synchronized fun replace(value: FillGrant?) { current = value; claimed = false }
    @Synchronized fun claim(token: String?): FillGrant? {
        val grant = current ?: return null
        if (claimed || grant.token != token || !grant.valid()) return null
        claimed = true
        return grant
    }
    @Synchronized fun active(value: FillGrant) = current === value && claimed && value.valid()
    @Synchronized fun consume(value: FillGrant): Boolean {
        if (!active(value)) return false
        current = null
        return true
    }
    @Synchronized fun discard(value: FillGrant) { if (current === value) current = null }
}

internal fun Context.selectedForFill() =
    getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true

@Suppress("DEPRECATION")
internal fun Context.offerFill(request: FillRequest, signal: CancellationSignal): FillResponse? {
    GrantSlot.replace(null)
    if (signal.isCanceled || !selectedForFill() || !LoginSession(this).exists() ||
        request.flags and FillRequest.FLAG_COMPATIBILITY_MODE_REQUEST != 0) return null
    val structure = request.fillContexts.singleOrNull()?.structure ?: return null
    val app = resolveNative(structure.activityComponent) ?: return null
    val form = form(structure)
    val grant = FillGrant(app,form,signal)
    val prompt = Intent(this,FillApproval::class.java).setAction(grant.token)
    val auth = PendingIntent.getActivity(this,0,prompt,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT)
    val label = RemoteViews(packageName,android.R.layout.simple_list_item_1)
    label.setTextViewText(android.R.id.text1,"Unlock MyPass")
    val offer = Dataset.Builder(label).setValue(form.username,null).setValue(form.password,null)
        .setAuthentication(auth.intentSender).build()
    val response = FillResponse.Builder().addDataset(offer).build()
    GrantSlot.replace(grant)
    return response
}

internal fun LoginRow.nativeLogin() = origin.isEmpty() && !deleted && !conflict &&
    user.isNotBlank() && id.matches(Regex("[0-9a-f]{64}"))

// Store the local signer and stable item id only, never autofill values.
// A password change updates the revision (last 16 bytes), not the item id.
internal class NativePins(context: Context) {
    private val prefs = context.getSharedPreferences("native-login-pins",Context.MODE_PRIVATE)
    fun allows(app: AppIdentity, row: LoginRow): Boolean {
        if (!row.nativeLogin()) return false
        val pin = prefs.getString("signer."+app.pkg,null)
        val pkg = prefs.getString("item."+row.id.take(32),null)
        return (pin == null || pin == app.signer) && (pkg == null || (pkg == app.pkg && pin != null))
    }
    fun pin(app: AppIdentity, row: LoginRow): Boolean {
        if (!allows(app,row)) return false
        return prefs.edit().putString("signer."+app.pkg,app.signer)
            .putString("item."+row.id.take(32),app.pkg).commit()
    }
}
