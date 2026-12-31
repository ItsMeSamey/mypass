package dev.mypass

import android.content.Context
import com.smallthingz.mysync.client.VaultChannel
import com.smallthingz.mysync.client.ReviewedWriter
import java.security.MessageDigest

/** Read-only diagnostic for the broker-owned inbox. No vault key or item data leaves the app. */
internal object VaultInbox {
    @Synchronized fun receive(app: Context): String {
        val expected = app.syncPrefs.getString("account", null) ?: return "NOT_LINKED"
        if (app.syncPrefs.getBoolean("off", false)) return "DISABLED"
        val pass = if (app.reviewedProvider()) {
            runCatching { app.inspectSync() }.getOrNull() ?: return "NO_PROVIDER"
        } else null
        val stream = if (pass != null) {
            if (pass.account != expected || !app.matchesOwner(pass)) return "ACCOUNT_CHANGED"
            ReviewedWriter.open(app, syncTrust)
        } else {
            val owner = runCatching { app.legacyVault.inspect() }.getOrNull() ?: return "NO_PROVIDER"
            if (expected != owner.account) return "ACCOUNT_CHANGED"
            owner.open()
        }
        val frames = sortedMapOf<String, ByteArray>()
        var own = 0
        stream.use {
            val channel = VaultChannel(it)
            if (pass != null) check(app.matchesOwner(pass))
            val local = String(channel.writer(pass), Charsets.US_ASCII)
            for (block in channel.blocks()) {
                val device = String(block, 0, 64, Charsets.US_ASCII)
                val hash = MessageDigest.getInstance("SHA-256")
                hash.update(block, 64, block.size - 64)
                frames[device] = hash.digest()
                if (device == local) own++
            }
        }
        val digest = MessageDigest.getInstance("SHA-256")
        frames.values.forEach { digest.update(it) }
        val tag = digest.digest().take(12).joinToString("") { "%02x".format(it) }
        return "KV_OK local=$own remote=${frames.size - own} tag=$tag"
    }
}
