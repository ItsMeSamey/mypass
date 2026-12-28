package dev.mypass

import android.content.Context
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean

/** A metadata-only, once-per-install receipt for the known personal vault.
 * It is not authentication, a remote identity or authority to recreate data. */
internal enum class PriorVaultMarker { Absent, Verified, Unknown }

internal class PersonalVaultReceiptWriter {
    private val observed = AtomicBoolean(false)
    private val writing = AtomicBoolean(false)
    private var retry = false // Owned exclusively while writing is true.

    // A process that authenticated this vault must not treat it as fresh
    // merely because persistence failed or its marker disappeared. An
    // uncertain read likewise cannot establish absence.
    fun known(read: () -> Boolean): Boolean =
        observed.get() || runCatching(read).getOrDefault(true) || observed.get()

    fun record(read: () -> PriorVaultMarker, publish: () -> Boolean): Boolean {
        observed.set(true) // This function is admitted only after authenticated open.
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
    // Scope observations to the actual Application identity, not an Activity
    // or arbitrary wrapper. No preference IO under this tiny owner monitor.
    private val owners = mutableListOf<Pair<WeakReference<Context>, PersonalVaultReceiptWriter>>()
    private fun writer(app: Context): PersonalVaultReceiptWriter = synchronized(owners) {
        owners.removeAll { it.first.get() == null }
        owners.firstOrNull { it.first.get() === app }?.second
            ?: PersonalVaultReceiptWriter().also { owners.add(WeakReference(app) to it) }
    }
    private fun prefs(context: Context) = context.getSharedPreferences(NAME,Context.MODE_PRIVATE)

    // Even a malformed existing marker is conservative evidence, not a
    // reason to enter the new-vault flow or delete metadata.
    fun known(context: Context): Boolean = runCatching {
        val app = checkNotNull(context.applicationContext)
        writer(app).known { prefs(app).contains(KEY) }
    }.getOrDefault(true)

    fun afterAuthenticatedOpen(context: Context): Boolean = runCatching {
        val app = checkNotNull(context.applicationContext)
        // The writer records the process fact before acquiring preferences.
        val stored by lazy(LazyThreadSafetyMode.NONE) { prefs(app) }
        writer(app).record({
            if (!stored.contains(KEY)) PriorVaultMarker.Absent
            else if (stored.getBoolean(KEY,false)) PriorVaultMarker.Verified else PriorVaultMarker.Unknown
        }, { stored.edit().putBoolean(KEY,true).commit() })
    }.getOrDefault(false)
}
