package dev.mypass

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties.*
import android.util.Base64
import java.nio.ByteBuffer
import java.security.*
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.*

/** Android Keystore uses MGF1-SHA1 with OAEP-SHA256 on API 34. */
internal object PasswordEnvelope {
    private const val wrappedSize = 256
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    fun decryptor(key: PrivateKey): Cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        .apply { init(Cipher.DECRYPT_MODE, key, oaep) }

    fun seal(publicKey: PublicKey, pass: CharArray): ByteArray {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val raw = key.encoded
        val wrapped = try {
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.ENCRYPT_MODE, publicKey, oaep)
                doFinal(raw)
            }
        } finally { raw.fill(0) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        require(wrapped.size == wrappedSize && cipher.iv.size == 12)
        val bytes = ByteArray(pass.size * 2)
        return try {
            ByteBuffer.wrap(bytes).asCharBuffer().put(pass)
            wrapped + cipher.iv + cipher.doFinal(bytes)
        } finally { bytes.fill(0) }
    }

    fun open(cipher: Cipher, data: ByteArray): CharArray {
        require(data.size > wrappedSize + 28)
        val raw = cipher.doFinal(data, 0, wrappedSize)
        val aes = Cipher.getInstance("AES/GCM/NoPadding")
        try {
            require(raw.size == 32)
            aes.init(Cipher.DECRYPT_MODE, SecretKeySpec(raw, "AES"), GCMParameterSpec(128, data, wrappedSize, 12))
        } finally { raw.fill(0) }
        val bytes = aes.doFinal(data, wrappedSize + 12, data.size - wrappedSize - 12)
        return try {
            require(bytes.size % 2 == 0)
            CharArray(bytes.size / 2).also { ByteBuffer.wrap(bytes).asCharBuffer().get(it) }
        } finally { bytes.fill(0) }
    }
}

/** Only platform-confirmed absence/irreversible invalidation permits retiring
 * the exact old encrypted enrollment. Service errors are not absence. All
 * access here is short preference-only work, never a Keystore/prompt call. */
internal object BiometricEnrollment {
    @Synchronized fun <T> preferences(read: () -> T): T = read()

    @Synchronized fun retireCaptured(captured: String?, keyMissing: Boolean, failure: Exception?,
                                     current: () -> String?, retire: () -> Unit): Boolean {
        if (captured == null || (!keyMissing && failure !is KeyPermanentlyInvalidatedException) ||
            current() != captured) return false
        retire()
        return true
    }
}

internal class BiometricUnlock(private val activity: Activity) {
    private val prefs = activity.getSharedPreferences("biometric", Context.MODE_PRIVATE)
    private val alias = "personal.unlock"
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val prompting get() = pending != null
    var automatic: Boolean
        get() = !prefs.getBoolean("off", false)
        set(value) {
            BiometricEnrollment.preferences { prefs.edit().putBoolean("off", !value).apply() }
            if (!value) forget()
        }
    val enabled get() = automatic && prefs.contains(alias)
    val available get() = activity.getSystemService(BiometricManager::class.java)
        ?.canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun forget() {
        BiometricEnrollment.preferences { prefs.edit().remove(alias).apply() }
        runCatching { store().deleteEntry(alias) }
    }

    // Public-key encryption does not ask for authentication. The private key never leaves Keystore.
    fun enroll(pass: CharArray) {
        if (!automatic || enabled) return
        runCatching {
            if (!available) return
            val pair = KeyPairGenerator.getInstance(KEY_ALGORITHM_RSA, "AndroidKeyStore").run {
                initialize(KeyGenParameterSpec.Builder(alias, PURPOSE_DECRYPT)
                    .setKeySize(2048).setDigests(DIGEST_SHA256, DIGEST_SHA1)
                    .setEncryptionPaddings(ENCRYPTION_PADDING_RSA_OAEP)
                    .setUserAuthenticationRequired(true).setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)
                    .setInvalidatedByBiometricEnrollment(true).build())
                generateKeyPair()
            }
            val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(pair.public.encoded))
            val sealed = PasswordEnvelope.seal(publicKey, pass)
            BiometricEnrollment.preferences {
                if (automatic) prefs.edit().putString(alias, Base64.encodeToString(sealed, Base64.NO_WRAP)).apply()
            }
        }.onFailure { forget() }
    }

    private var pending: CancellationSignal? = null
    var failed = false
        private set
    fun cancel() {
        val signal = pending
        pending = null
        signal?.cancel()
    }

    fun authenticate(done: (CharArray?) -> Unit) {
        if (!enabled || prompting) return done(null)
        val signal = CancellationSignal()
        pending = signal
        failed = false
        var captured: String? = null
        fun finish(value: CharArray?) {
            if (pending !== signal) { value?.fill('\u0000'); return }
            pending = null
            done(value)
        }
        fun failure(error: Exception? = null, keyMissing: Boolean = false) {
            if (pending !== signal) return
            failed = true
            // Never delete the deterministic key alias on an old async
            // authentication failure: it may already belong to a successor.
            // Unknown provider/cipher/metadata faults preserve enrollment.
            runCatching {
                BiometricEnrollment.retireCaptured(captured, keyMissing, error,
                    { prefs.getString(alias, null) }, { prefs.edit().remove(alias).apply() })
            }
            finish(null)
        }
        try {
            captured = BiometricEnrollment.preferences { prefs.getString(alias, null) }
            val data = Base64.decode(requireNotNull(captured), Base64.NO_WRAP)
            val key = store().getKey(alias, null)
            if (key == null) { failure(keyMissing = true); return }
            val cipher = PasswordEnvelope.decryptor(key as PrivateKey)
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle("Unlock MyPass")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButton("Use password", activity.mainExecutor) { _, _ -> finish(null) }
                .build()
            prompt.authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationError(code: Int, message: CharSequence) = finish(null)

                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (pending !== signal) return
                        val pass = try {
                            check(result.cryptoObject?.cipher === cipher)
                            PasswordEnvelope.open(cipher, data)
                        } catch (error: Exception) {
                            failure(error)
                            return
                        }
                        finish(pass)
                    }
                })
        } catch (error: Exception) {
            failure(error)
        }
    }
}
