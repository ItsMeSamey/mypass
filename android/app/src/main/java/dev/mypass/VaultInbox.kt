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
        stream.use {
            val channel = VaultChannel(it)
            if (pass != null) check(app.matchesOwner(pass))
            val local = String(channel.writer(pass), Charsets.US_ASCII)
            return receipt(local, channel.blocks())
        }
    }

    // VaultChannel has already validated unique canonical writers and frame bounds.
    internal fun receipt(local: String, blocks: List<ByteArray>): String {
        val frames = sortedMapOf<String, ByteArray>()
        val digest = MessageDigest.getInstance("SHA-256")
        for (block in blocks) {
            val device = String(block, 0, 64, Charsets.US_ASCII)
            digest.update(block, 64, block.size - 64)
            frames[device] = digest.digest() // digest() resets the provider for the next frame.
        }
        val own = if (local in frames) 1 else 0
        frames.values.forEach { digest.update(it) }
        val tag = digest.digest().toHexString(0, 12)
        return "KV_OK local=$own remote=${frames.size - own} tag=$tag"
    }
}
