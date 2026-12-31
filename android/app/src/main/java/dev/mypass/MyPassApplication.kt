package dev.mypass

import android.app.Application
import com.smallthingz.mysync.client.ReviewedWriter
import com.smallthingz.mysync.client.VaultChannel
import dev.mypass.passkeys.PasskeySync

class MyPassApplication : Application(), PasskeySync {
    override fun linkedAccount() = configuredSyncAccount(
        syncPrefs.getString("account", null), syncPrefs.getBoolean("off", false))

    override fun saved() {
        // Only a foreground exchange that also merges incoming records may
        // acknowledge this generation. A background publish is outbound only.
        if (linkedAccount() != null) syncPrefs.signalDemand()
    }

    override fun publish(account: String, seal: (ByteArray, List<ByteArray>) -> ByteArray) {
        check(account == linkedAccount())
        val pass = if (reviewedProvider()) inspectSync() else null
        val stream = if (pass != null) {
            check(account == pass.account && matchesOwner(pass))
            ReviewedWriter.open(this, syncTrust)
        } else {
            val owner = legacyVault.inspect()
            check(account == owner.account)
            owner.open()
        }
        stream.use {
            val channel = VaultChannel(it)
            val writer = channel.writer(pass)
            val blocks = channel.blocks()
            fun stillLinked() = account == linkedAccount() && (pass == null || matchesOwner(pass))
            check(stillLinked())
            val encrypted = seal(writer, blocks)
            check(stillLinked())
            channel.publish(encrypted, reviewed = pass != null)
        }
    }
}
