package dev.mypass

import android.app.KeyguardManager
import android.content.Context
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

internal data class SessionRetirement(val referenceGone: Boolean, val policyStored: Boolean) {
    fun warning(): String = when {
        !referenceGone -> "Saved session revocation unconfirmed. Lock your device."
        !policyStored -> "Saved session removed, but settings could not be saved."
        else -> ""
    }
}
internal fun retirementResult(prefsCommitted: Boolean, keyAbsent: Boolean, disable: Boolean) =
    SessionRetirement(prefsCommitted || keyAbsent, !disable || prefsCommitted)

/** The provider's volatile secret and the device-unlocked Keystore key are both required. */
internal class ScreenSession private constructor(private val context: Context, private val session: LoginSession,
    diagnostic: Boolean) {
    constructor(context: Context, session: LoginSession) : this(context,session,false)
    private val prefs = context.getSharedPreferences(if (diagnostic) "probe-screen" else "screen-session", Context.MODE_PRIVATE)
    private val alias = if (diagnostic) "probe.screen" else "personal.screen"

    companion object {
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
    fun arm() {
        // A fresh explicit opt-in supersedes an earlier requested disable.
        disablePending = false
        prefs.edit().putBoolean("setup", true).apply()
    }
    val saved get() = prefs.contains(alias)
    fun available() = interactive && runCatching { session.deviceSecret().fill(0) }.isSuccess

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
        val edit = prefs.edit().putLong("deadline",expires)
        if (expires == Long.MAX_VALUE) edit.remove("setup").putBoolean("enabled", true)
        else if (disablePending) edit.remove("enabled").remove("setup")
        val stored = edit.putString(alias, Base64.encodeToString(blob, Base64.NO_WRAP)).commit()
        if (!stored) clear(force = true)
        else { retirementUnconfirmed = false; disablePending = false }
        return stored
    }

    fun clear(disable: Boolean = false, force: Boolean = false): SessionRetirement {
        disablePending = disablePending || disable
        if (!saved && !disablePending && !retirementUnconfirmed && !force)
            return SessionRetirement(true,true)
        val disabling = disablePending
        val stored = prefs.edit().remove(alias).remove("deadline").apply {
            if (disabling) remove("enabled").remove("setup")
        }.commit()
        val keyAbsent = runCatching {
            val store = keyStore()
            store.deleteEntry(alias)
            !store.containsAlias(alias)
        }.getOrDefault(false)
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

    private fun volatileKey(): SecretKey {
        check(interactive)
        val secret = session.deviceSecret()
        return try { SecretKeySpec(secret, "AES") } finally { secret.fill(0) }
    }

    fun seal(pass: CharArray, expires: Long): ByteArray {
        val aad = binding(expires,expires == Long.MAX_VALUE)
        val key = volatileKey()
        val data = ByteArray(pass.size * 2)
        return try {
            ByteBuffer.wrap(data).asCharBuffer().put(pass)
            crypt(crypt(data, key, true,aad), generate(), true,aad)
        } finally { data.fill(0) }
    }

    fun restore(): CharArray {
        check(saved)
        val expires = deadline
        val aad = binding(expires,enabled)
        val key = volatileKey()
        val blob = Base64.decode(prefs.getString(alias, null), Base64.NO_WRAP)
        val inner = crypt(blob, keyStore().getKey(alias, null) as SecretKey, false,aad)
        val data = crypt(inner, key, false,aad)
        return try {
            check(interactive && expires == deadline && expires > SystemClock.elapsedRealtime())
            CharArray(data.size / 2).also { ByteBuffer.wrap(data).asCharBuffer().get(it) }
        } finally { data.fill(0) }
    }
}
