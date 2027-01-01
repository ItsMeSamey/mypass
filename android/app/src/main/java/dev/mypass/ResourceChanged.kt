package dev.mypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import com.smallthingz.mysync.client.Identity
import com.smallthingz.mysync.client.MySyncClient
import com.smallthingz.mysync.client.LegacyVault
import com.smallthingz.mysync.client.ProviderTrust
import com.smallthingz.mysync.client.Result as SyncResult

internal data class SyncOwner(val account: String, val local: String?)

// The release apps share a signing certificate. The pin comes from the
// reviewed distribution, never from a provider's response or its APK.
internal val syncTrust = ProviderTrust("app.itsmesamey.mysync",
    "3866bc43d3dd58bc0cfa9c716a93aaa6f34abdfaa7315a3b924079397d1decfe")

internal val Context.legacyVault get() = LegacyVault(this, syncTrust)

internal fun Context.reviewedProvider(): Boolean {
    if (packageName != "app.itsmesamey.mypass") return false
    if (syncPrefs.contains("local")) return true
    // Detect support before a pass. Never downgrade on denial or an ambiguous write.
    val permission = try { packageManager.getPermissionInfo(MySyncClient.OWN_DATA_PERMISSION, 0) }
        catch (_: PackageManager.NameNotFoundException) { return false }
    check(permission.packageName == syncTrust.packageName)
    return true
}

internal fun Context.inspectSync(): Identity {
    val result = MySyncClient.inspect(this, syncTrust).completion.toCompletableFuture().get()
    return (result as? SyncResult.Ok<Identity>)?.value ?: error("MySync identity unavailable")
}

internal fun Context.matchesOwner(pass: Identity) =
    !syncPrefs.getBoolean("off", false) && syncPrefs.getString("account", null) == pass.account &&
        syncPrefs.getString("local", null) == pass.local

// The reviewed provider directs opaque change notifications to this exact
// receiver. The broker stores incoming encrypted data even while MyPass is locked.
class ResourceChanged : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!syncTrust.verifyWake(context, this, intent) ||
            configuredSyncAccount(context.syncPrefs.getString("account", null),
                context.syncPrefs.getBoolean("off", false)) == null) return
        context.syncPrefs.signalDemand()
        PasswordsChanged.wakes.notifyCurrent()
    }
}
