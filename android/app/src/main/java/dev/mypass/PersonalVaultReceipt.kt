package dev.mypass

import android.content.Context
import java.util.concurrent.atomic.AtomicBoolean

/** A metadata-only, once-per-install receipt for the known personal vault.
 * It is not authentication, a remote identity or authority to recreate data. */
internal enum class PriorVaultMarker { Absent, Verified, Unknown }

internal class PersonalVaultReceiptWriter {
    private val writing = AtomicBoolean(false)
    private var retry = false // Owned exclusively while writing is true.

    fun record(read: () -> PriorVaultMarker, publish: () -> Boolean): Boolean {
        // Multiple Activity/native workers may authenticate at once. Only one
        // writes; a concurrent observer must not claim an unfinished commit.
        if (!writing.compareAndSet(false,true)) return false
        try {
            when (runCatching(read).getOrDefault(PriorVaultMarker.Unknown)) {
                PriorVaultMarker.Unknown -> return false // Never overwrite unknown prior metadata.
                PriorVaultMarker.Verified -> if (!retry) return true
                PriorVaultMarker.Absent -> Unit
            }
            val stored = runCatching(publish).getOrDefault(false)
            // Failed SharedPreferences.commit may still change in-memory
            // facts. Retry on a later authenticated open; do not call it durable.
            retry = !stored
            return stored
        } finally { writing.set(false) }
    }
}

internal object PersonalVaultReceipt {
    private const val NAME = "personal-vault-presence"
    private const val KEY = "authenticated"
    private val writer = PersonalVaultReceiptWriter()
    private fun prefs(context: Context) = context.getSharedPreferences(NAME,Context.MODE_PRIVATE)

    // Even a malformed existing marker is conservative evidence, not a
    // reason to enter the new-vault flow or delete metadata.
    fun known(context: Context) = prefs(context).contains(KEY)

    fun afterAuthenticatedOpen(context: Context): Boolean = runCatching {
        val stored = prefs(context)
        writer.record({
            if (!stored.contains(KEY)) PriorVaultMarker.Absent
            else if (stored.getBoolean(KEY,false)) PriorVaultMarker.Verified else PriorVaultMarker.Unknown
        }, { stored.edit().putBoolean(KEY,true).commit() })
    }.getOrDefault(false)
}
