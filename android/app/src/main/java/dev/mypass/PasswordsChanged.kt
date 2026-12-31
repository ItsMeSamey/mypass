package dev.mypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import com.smallthingz.mysync.client.LegacyVault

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

// The broker owns replication. Record pending work even while locked.
class PasswordsChanged : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (context.legacyVault.wake(this, intent)) {
            LegacyVault.Wake.PROBE -> return ProbeControl.wake(context, this)
            LegacyVault.Wake.CHANGED -> if (!context.syncPrefs.contains("account")) return
            null -> return
        }
        context.syncPrefs.signalDemand()
        wakes.notifyCurrent()
    }

    internal companion object {
        val wakes = SyncWakeOwners()
    }
}
