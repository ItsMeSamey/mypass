package dev.mypass.passkeys

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties.*
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

internal class DeviceKey(context: Context, private val options: Options, client: NativeClient,
                         saved: SavedKey? = null) : AutoCloseable {
    private val base = options.scope(client)
    private val scope = saved?.slot ?: "$base.${java.util.UUID.randomUUID()}"
    private val prefs = context.getSharedPreferences("passkeys",Context.MODE_PRIVATE)
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val item = if (options.create) {
        require(saved == null)
        val existing = SavedKey.load(context,options,client)
        require(existing.size < 64 && existing.none { it.record.id in options.ids })
        Record(ByteArray(32).also { SecureRandom().nextBytes(it) }.encode(),requireNotNull(options.handle))
    } else {
        require(scope == base || scope.startsWith("$base."))
        requireNotNull(saved).record.also { require(it.accepts(options)) }
    }
    private val alias = "$scope.${item.id}"
    private val ceremony = Ceremony(options,client,item)
    private var temporary = false
    val operation = Signature.getInstance("SHA256withECDSA")

    fun prepare() {
        if (options.create) {
            check(!store.containsAlias(alias))
            val spec = KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0,AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .build()
            KeyPairGenerator.getInstance(KEY_ALGORITHM_EC,"AndroidKeyStore").apply {
                initialize(spec)
                generateKeyPair()
            }
            temporary = true
        }
        operation.initSign(store.getKey(alias,null) as PrivateKey)
    }

    fun complete(authorized: Signature): String {
        require(authorized === operation)
        if (!options.create) {
            authorized.update(ceremony.signingInput())
            return ceremony.assertion(authorized.sign())
        }
        // Consume this exact key's authentication operation for registration.
        // The local proof never leaves the device. The RP receives fmt=none.
        val proof = ByteArray(32).also { SecureRandom().nextBytes(it) }
        authorized.update(proof)
        val signature = authorized.sign()
        val publicKey = store.getCertificate(alias).publicKey as ECPublicKey
        check(Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey); update(proof); verify(signature)
        })
        return ceremony.registration(publicKey)
    }

    @Synchronized fun publish() {
        if (!options.create) return
        check(temporary && !prefs.contains(scope))
        val spec = KeyGenParameterSpec.Builder(scope,PURPOSE_ENCRYPT or PURPOSE_DECRYPT)
            .setBlockModes(BLOCK_MODE_GCM).setEncryptionPaddings(ENCRYPTION_PADDING_NONE).build()
        val seal = KeyGenerator.getInstance(KEY_ALGORITHM_AES,"AndroidKeyStore").run {
            init(spec); generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,seal)
        cipher.updateAAD(scope.toByteArray())
        check(cipher.iv.size == 12)
        val handle = item.handle.decode(1..64)
        val plain = item.id.decode(32..32) + handle.size.toByte() + handle + options.account.orEmpty().toByteArray()
        val record = try { cipher.iv + cipher.doFinal(plain) } finally { plain.fill(0); handle.fill(0) }
        check(prefs.edit().putString(scope,record.encode()).commit())
        temporary = false
    }
    @Synchronized override fun close() {
        if (temporary) {
            runCatching { store.deleteEntry(alias) }
            runCatching { store.deleteEntry(scope) }
        }
        temporary = false
    }
}
