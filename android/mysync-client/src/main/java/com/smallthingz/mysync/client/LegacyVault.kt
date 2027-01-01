package com.smallthingz.mysync.client

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor

/** Build 17 transport for the reviewed MyPass writer. No arbitrary URI or method. */
class LegacyVault(context: Context, private val trust: ProviderTrust) {
    private val app = context.applicationContext
    private val qa = app.packageName == "app.itsmesamey.mypass.syncqa"
    val provider = trust.packageName + if (qa) ".syncqa" else ""
    private val uri = Uri.parse("content://$provider.passwords")

    enum class Route(internal val path: String) { SNAPSHOT("sync"), RECORDS("records"), PROBE("probe") }
    enum class Wake { CHANGED, PROBE }

    private fun verify(): Int {
        val pm = app.packageManager
        val info = checkNotNull(pm.resolveContentProvider(uri.authority!!, 0))
        check(info.packageName == provider && info.exported)
        check(pm.checkSignatures(app.packageName, provider) == PackageManager.SIGNATURE_MATCH)
        val uid = info.applicationInfo.uid
        // Release v17 also declares .ipc. Require the pinned current signer and
        // same UID on both authorities. QA has its own package and signing key.
        if (!qa) check(trust.verifyProvider(app) == uid)
        return uid
    }

    inner class Owner internal constructor(val account: String, val recordsV2: Boolean) {
        init { require(canonical(account)) }

        fun open(route: Route = Route.SNAPSHOT): ParcelFileDescriptor {
            require(route != Route.RECORDS || recordsV2)
            verify()
            val path = uri.buildUpon().appendPath(route.path).appendPath(account).build()
            return checkNotNull(app.contentResolver.openFileDescriptor(path, "rw"))
        }
    }

    fun inspect(): Owner {
        verify()
        val result = checkNotNull(app.contentResolver.call(uri, "identity", null, null))
        return Owner(checkNotNull(result.getString("account")), result.getBoolean("recordsV2", false))
    }

    fun setProbe(armed: Boolean) {
        inspect()
        val method = if (armed) "probeArm" else "probeClear"
        check(app.contentResolver.call(uri, method, null, null)?.getBoolean("ok") == true)
    }

    fun wake(receiver: BroadcastReceiver, intent: Intent): Wake? {
        if (Build.VERSION.SDK_INT < 34 || receiver.sentFromPackage != provider ||
            receiver.sentFromUid < 0 || receiver.sentFromUid != runCatching { verify() }.getOrNull()) return null
        return when (intent.action) {
            "$provider.PASSWORDS_CHANGED" -> Wake.CHANGED
            "$provider.PASSWORDS_PROBE" -> Wake.PROBE
            else -> null
        }
    }
}
