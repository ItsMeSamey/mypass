package dev.mypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager

internal val Context.centeral: String
    get() = "com.smallthingz.centeral" + if (packageName.endsWith(".syncqa")) ".syncqa" else ""
internal val Context.syncPrefs get() = getSharedPreferences("centeral", Context.MODE_PRIVATE)

// These transitions are called on the main thread by Activity and receiver.
private fun SharedPreferences.demand() = PendingDemand(getBoolean("pending", false),
    getLong("pendingGeneration", 0L))
private fun SharedPreferences.setDemand(value: PendingDemand) {
    edit().putLong("pendingGeneration", value.generation).apply {
        if (value.present) putBoolean("pending", true) else remove("pending")
    }.apply()
}
internal fun SharedPreferences.signalDemand() = setDemand(demand().signal())
internal fun SharedPreferences.ensureDemand(): Long {
    val before = demand()
    val after = before.ensure()
    if (before != after) setDemand(after)
    return after.generation
}
internal fun SharedPreferences.completeDemand(generation: Long) {
    val before = demand()
    val after = before.complete(generation)
    if (before != after) setDemand(after)
}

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
        context.syncPrefs.signalDemand()
        onChange?.invoke()
    }

    internal companion object {
        var onChange: (() -> Unit)? = null
    }
}
