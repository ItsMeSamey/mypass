package dev.mypass

import android.app.KeyguardManager
import android.content.Context
import android.os.PowerManager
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

/** The provider's volatile secret and the device-unlocked Keystore key are both required. */
internal class ScreenSession(private val context: Context, private val session: LoginSession) {
    private val prefs = context.getSharedPreferences("screen-session", Context.MODE_PRIVATE)
    private val alias = "personal.screen"
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    val interactive get() = keyguard?.isDeviceSecure == true && !keyguard.isDeviceLocked &&
        !keyguard.isKeyguardLocked && power?.isInteractive == true
    val enabled get() = prefs.getBoolean("enabled", false)
    val pendingSetup get() = prefs.getBoolean("setup", false)
    fun arm() { prefs.edit().putBoolean("setup", true).apply() }
    val saved get() = prefs.contains(alias)
    fun available() = interactive && runCatching { session.deviceSecret().fill(0) }.isSuccess

    fun save(blob: ByteArray?) {
        if (blob == null || !interactive) return
        prefs.edit().remove("setup").putBoolean("enabled", true).putString(alias, Base64.encodeToString(blob, Base64.NO_WRAP)).apply()
    }

    fun clear(disable: Boolean = false) {
        if (!saved && !disable) return
        prefs.edit().remove(alias).apply { if (disable) remove("enabled").remove("setup") }.commit()
        runCatching { keyStore().deleteEntry(alias) }
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun generate() = KeyGenerator.getInstance(KEY_ALGORITHM_AES, "AndroidKeyStore").run {
        init(KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(BLOCK_MODE_GCM).setEncryptionPaddings(ENCRYPTION_PADDING_NONE)
            .setUnlockedDeviceRequired(true).build())
        generateKey()
    }

    private fun crypt(data: ByteArray, key: SecretKey, seal: Boolean): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (seal) {
            cipher.init(Cipher.ENCRYPT_MODE, key)
            require(cipher.iv.size == 12)
            return cipher.iv + cipher.doFinal(data)
        }
        require(data.size > 28)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
        return cipher.doFinal(data, 12, data.size - 12)
    }

    private fun volatileKey(): SecretKey {
        check(interactive)
        val secret = session.deviceSecret()
        return try { SecretKeySpec(secret, "AES") } finally { secret.fill(0) }
    }

    fun seal(pass: CharArray): ByteArray {
        val key = volatileKey()
        val data = ByteArray(pass.size * 2)
        return try {
            ByteBuffer.wrap(data).asCharBuffer().put(pass)
            crypt(crypt(data, key, true), generate(), true)
        } finally { data.fill(0) }
    }

    fun restore(): CharArray {
        check(enabled && saved)
        val key = volatileKey()
        val blob = Base64.decode(prefs.getString(alias, null), Base64.NO_WRAP)
        val inner = crypt(blob, keyStore().getKey(alias, null) as SecretKey, false)
        val data = crypt(inner, key, false)
        return try {
            check(interactive)
            CharArray(data.size / 2).also { ByteBuffer.wrap(data).asCharBuffer().get(it) }
        } finally { data.fill(0) }
    }
}
