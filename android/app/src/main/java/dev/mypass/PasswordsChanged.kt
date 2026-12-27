package dev.mypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager

internal val Context.centeral: String
    get() = "com.smallthingz.centeral" + if (packageName.endsWith(".syncqa")) ".syncqa" else ""
internal val Context.syncPrefs get() = getSharedPreferences("centeral", Context.MODE_PRIVATE)

// A locked vault needs only a hint. Never launch a helper or a UI here.
class PasswordsChanged : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val peer = context.centeral
        if (sentFromPackage != peer ||
            sentFromUid < 0 || context.packageManager.checkSignatures(context.applicationInfo.uid,
                sentFromUid) != PackageManager.SIGNATURE_MATCH) return
        if (intent.action == "$peer.PASSWORDS_PROBE") {
            ProbeControl.wake(context, this)
            return
        }
        if (intent.action != "$peer.PASSWORDS_CHANGED" || !context.syncPrefs.contains("account")) return
        context.syncPrefs.edit().putBoolean("pending", true).apply()
        onChange?.invoke()
    }

    internal companion object {
        var onChange: (() -> Unit)? = null
    }
}
