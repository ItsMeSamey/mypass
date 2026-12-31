package dev.mypass

import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import java.security.SecureRandom
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties.*
import android.util.Base64
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** The clock and mode are authenticated. A restart cannot extend a saved session. */
internal object SessionWindow {
    const val HOUR = 3_600_000L
    fun deadline(now: Long, untilLock: Boolean) = if (untilLock) Long.MAX_VALUE else now + HOUR
    // A persisted envelope alone is not authority for the current UI lease.
    // An admitted expired lease stays expired; only an unadmitted session
    // receives a fresh finite inactivity deadline.
    fun activeDeadline(now: Long, admitted: Boolean, untilLock: Boolean, stored: Long): Long =
        if (admitted && (stored == Long.MAX_VALUE) == untilLock) stored else deadline(now,false)
    fun aad(expires: Long, boot: Int, untilLock: Boolean, now: Long): ByteArray {
        check(boot >= 0 && now >= 0 && expires > now)
        check(if (untilLock) expires == Long.MAX_VALUE else expires - now <= HOUR)
        return ByteBuffer.allocate(12).putInt(boot).putLong(expires).array()
    }
}

/** A saved deadline is not a generation: all until-lock sessions have
 * Long.MAX_VALUE. Capture the exact immutable preference envelope, including
 * mode and pending setup state, before any provider or Keystore calls. */
internal data class ScreenSessionEnvelope(val encoded: String, val deadline: Long,
    val enabled: Boolean?, val setup: Boolean?) {
    val untilLock get() = enabled == true
}

/** A screen lease dies with the process or screen. It never crosses app boundaries. */
internal class ScreenLease : BroadcastReceiver() {
    private var registered = false
    private var key: ByteArray? = null

    @Synchronized fun begin(context: Context): SecretKey {
        if (!registered) {
            context.applicationContext.registerReceiver(this, IntentFilter(Intent.ACTION_SCREEN_OFF),
                Context.RECEIVER_NOT_EXPORTED)
            registered = true
        }
        clear()
        val fresh = ByteArray(32).also { SecureRandom().nextBytes(it) }
        key = fresh
        return SecretKeySpec(fresh, "AES")
    }

    @Synchronized fun current(): SecretKey = SecretKeySpec(checkNotNull(key), "AES")

    @Synchronized fun clear() {
        key?.fill(0)
        key = null
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_SCREEN_OFF) clear()
    }
}

/** Both the in-process lease and the device-unlocked Keystore key are required. */
internal class ScreenSession private constructor(private val context: Context, @Suppress("UNUSED_PARAMETER") session: LoginSession,
    diagnostic: Boolean) {
    constructor(context: Context, session: LoginSession) : this(context,session,false)
    private val prefs = context.getSharedPreferences(if (diagnostic) "probe-screen" else "screen-session", Context.MODE_PRIVATE)
    private val alias = if (diagnostic) "probe.screen" else "personal.screen"

    private val lease = if (diagnostic) probeLease else personalLease
    private val preferenceOwner = if (diagnostic) probePreferences else personalPreferences
    companion object {
        private val personalLease = ScreenLease()
        private val probeLease = ScreenLease()
        private val personalPreferences = Any()
        private val probePreferences = Any()
        fun fixture(context: Context, session: LoginSession) = ScreenSession(context,session,true)
    }
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    val interactive get() = keyguard?.isDeviceSecure == true && !keyguard.isDeviceLocked &&
        !keyguard.isKeyguardLocked && power?.isInteractive == true
    val enabled get() = prefs.getBoolean("enabled", false)
    val pendingSetup get() = prefs.getBoolean("setup", false)
    private var retirementUnconfirmed = false
    private var disablePending = false
    fun arm() = synchronized(preferenceOwner) {
        // A fresh explicit opt-in supersedes an earlier requested disable.
        disablePending = false
        prefs.edit().putBoolean("setup", true).apply()
    }

    private fun captureLocked(): ScreenSessionEnvelope? {
        val facts = prefs.all
        val encoded = facts[alias] as? String ?: return null
        val deadline = facts["deadline"] as? Long ?: return null
        if (facts.containsKey("enabled") && facts["enabled"] !is Boolean) return null
        if (facts.containsKey("setup") && facts["setup"] !is Boolean) return null
        return ScreenSessionEnvelope(encoded, deadline, facts["enabled"] as? Boolean,
            facts["setup"] as? Boolean)
    }
    fun capture(): ScreenSessionEnvelope? = synchronized(preferenceOwner) { captureLocked() }
    fun owns(expected: ScreenSessionEnvelope): Boolean = synchronized(preferenceOwner) {
        captureLocked() == expected
    }

    /** Successful automatic retirement requires durable removal of exactly
     * this reference. Never delete the deterministic key on behalf of an
     * asynchronous old owner: another Activity may already have generated
     * a successor key, and key identity is not a preference identity. */
    fun clearCaptured(expected: ScreenSessionEnvelope): SessionRetirement? = synchronized(preferenceOwner) {
        if (captureLocked() != expected) return@synchronized null
        lease.clear()
        val stored = prefs.edit().remove(alias).remove("deadline").commit()
        retirementResult(stored,false,false).also { retirementUnconfirmed = !it.referenceGone }
    }

    /** Only after the real decrypt succeeds. No callback, provider or
     * Keystore operation under this monitor, and the temporary plaintext is
     * wiped even if the original envelope has been replaced. */
    internal fun deliverRestored(expected: ScreenSessionEnvelope, data: ByteArray,
        isInteractive: Boolean, now: Long): CharArray = try {
        synchronized(preferenceOwner) {
            check(isInteractive && expected.deadline > now && captureLocked() == expected)
            CharArray(data.size / 2).also { ByteBuffer.wrap(data).asCharBuffer().get(it) }
        }
    } finally { data.fill(0) }
    val saved get() = prefs.contains(alias)
    val knownVaultPolicy get() = synchronized(preferenceOwner) {
        prefs.contains(alias) || prefs.contains("deadline") || prefs.contains("enabled") || prefs.contains("setup")
    }
    fun available() = interactive && runCatching { keyStore() }.isSuccess

    val deadline get() = prefs.getLong("deadline", 0L)
    private fun binding(expires: Long, untilLock: Boolean) = SessionWindow.aad(expires,
        Settings.Global.getInt(context.contentResolver,Settings.Global.BOOT_COUNT,-1),
        untilLock,SystemClock.elapsedRealtime())

    fun save(blob: ByteArray, expires: Long): Boolean {
        if (!interactive || expires <= SystemClock.elapsedRealtime() ||
            (expires == Long.MAX_VALUE && disablePending)) {
            clear(force = true)
            return false
        }
        val stored = synchronized(preferenceOwner) {
            val edit = prefs.edit().putLong("deadline",expires)
            if (expires == Long.MAX_VALUE) edit.remove("setup").putBoolean("enabled", true)
            else if (disablePending) edit.remove("enabled").remove("setup")
            edit.putString(alias, Base64.encodeToString(blob, Base64.NO_WRAP)).commit()
        }
        if (!stored) clear(force = true)
        else { retirementUnconfirmed = false; disablePending = false }
        return stored
    }

    fun clear(disable: Boolean = false, force: Boolean = false): SessionRetirement {
        lease.clear()
        disablePending = disablePending || disable
        if (!saved && !disablePending && !retirementUnconfirmed && !force)
            return SessionRetirement(true,true)
        val disabling = disablePending
        val stored = synchronized(preferenceOwner) {
            prefs.edit().remove(alias).remove("deadline").apply {
                if (disabling) remove("enabled").remove("setup")
            }.commit()
        }
        val keyAbsent = verifiedKeyRetirement {
            val store = keyStore()
            store.deleteEntry(alias)
            store.getKey(alias, null)
        }
        val result = retirementResult(stored,keyAbsent,disabling)
        if (disabling && stored) disablePending = false
        retirementUnconfirmed = !result.referenceGone
        return result
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun generate() = KeyGenerator.getInstance(KEY_ALGORITHM_AES, "AndroidKeyStore").run {
        init(KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(BLOCK_MODE_GCM).setEncryptionPaddings(ENCRYPTION_PADDING_NONE)
            .setUnlockedDeviceRequired(true).build())
        generateKey()
    }

    private fun crypt(data: ByteArray, key: SecretKey, seal: Boolean, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (seal) {
            cipher.init(Cipher.ENCRYPT_MODE, key)
            require(cipher.iv.size == 12)
            cipher.updateAAD(aad)
            return cipher.iv + cipher.doFinal(data)
        }
        require(data.size > 28)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(data, 12, data.size - 12)
    }

    fun seal(pass: CharArray, expires: Long): ByteArray {
        val aad = binding(expires,expires == Long.MAX_VALUE)
        check(interactive)
        val key = lease.begin(context)
        val data = ByteArray(pass.size * 2)
        return try {
            ByteBuffer.wrap(data).asCharBuffer().put(pass)
            crypt(crypt(data, key, true,aad), generate(), true,aad)
        } finally { data.fill(0) }
    }

    fun restore(): CharArray = restore(checkNotNull(capture()))

    fun restore(expected: ScreenSessionEnvelope): CharArray {
        check(owns(expected))
        val aad = binding(expected.deadline,expected.untilLock)
        check(interactive)
        val key = lease.current()
        val blob = Base64.decode(expected.encoded, Base64.NO_WRAP)
        val inner = crypt(blob, keyStore().getKey(alias, null) as SecretKey, false,aad)
        val data = crypt(inner, key, false,aad)
        return try {
            deliverRestored(expected,data,interactive,SystemClock.elapsedRealtime())
        } finally { data.fill(0) }
    }
}
