package dev.mypass.passkeys

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.fasterxml.jackson.databind.JsonNode
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/** The host supplies an already linked MySync account and a verified writer.
 * Only encrypted blocks cross the callback. No UI session is required. */
interface PasskeySync {
    fun linkedAccount(): String?
    fun saved()
    fun publish(account: String, seal: (ByteArray, List<ByteArray>) -> ByteArray)
}

/** Process-local invalidation only. No account or credential data. */
object VaultPasskeyChanges {
    private val generation = AtomicLong()
    val revision: Long get() = generation.get()
    private val observers = mutableSetOf<() -> Unit>()
    fun observe(observer: () -> Unit) { observers.add(observer) }
    fun remove(observer: () -> Unit) { observers.remove(observer) }
    internal fun saved(sync: PasskeySync?) {
        generation.incrementAndGet()
        Handler(Looper.getMainLooper()).post {
            sync?.saved()
            observers.toList().forEach { it() }
        }
    }
}

internal fun Context.hasVault() = File(noBackupFilesDir,"personal.mypass").isFile

internal class VaultChoice(val item: String, val revision: String, val credential: String,
                           val handle: String, val name: String, val reprompt: Boolean)

/** Only verified native associations or privileged browser requests reach this path.
 * Construct clientData once. Discovery and assertion must use the exact same bytes. */
internal class VaultRequest(private val options: Options, client: NativeClient) {
    private val data = options.clientData(client)
    val wire: String = json.writeValueAsString(mapOf(
        "origin" to client.origin, "rpId" to options.rp,
        "clientDataHash" to client.clientHash(data).encode(), "allowCredentialIds" to options.ids
    ))
    init { require(!options.create) }

    fun choices(rows: JsonNode): List<VaultChoice> {
        require(rows.isArray && rows.size() <= 256)
        return rows.map { row ->
            fun string(key: String) = requireNotNull(row.path(key).textValue())
            require(row.size() == 8 && string("rpId") == options.rp && row.path("reprompt").isBoolean)
            val verify = row.path("reprompt").booleanValue()
            val credential = string("credentialId").also { it.decode(1..1023) }
            require(options.ids.isEmpty() || credential in options.ids)
            val handle = string("userHandle")
            if (handle.isEmpty()) require(credential in options.ids) else handle.decode(1..64)
            val name = if (verify) "" else listOfNotNull(row.path("username").textValue(),
                row.path("displayName").textValue()).distinct().joinToString(" · ").take(128)
            VaultChoice(string("itemId").also { it.decode(16..16) },
                string("revisionId").also { it.decode(16..16) }, credential, handle, name, verify)
        }
    }

    fun response(choice: VaultChoice, signed: JsonNode): String {
        require(signed.isArray && signed.size() == 1)
        val row = signed[0]
        fun string(key: String) = requireNotNull(row.path(key).textValue())
        require(row.size() == 4 && string("credentialId") == choice.credential && string("userHandle") == choice.handle)
        val auth = string("authenticatorData").decode(37..37)
        require(auth.copyOfRange(0,32).contentEquals(options.rp.toByteArray().digest()) &&
            (auth[32].toInt() == 0x1d || auth[32].toInt() == 0x0d))
        val signature = string("signature").also { it.decode(8..80) }
        return json.writeValueAsString(mapOf(
            "type" to "public-key", "id" to choice.credential, "rawId" to choice.credential,
            "authenticatorAttachment" to "platform", "clientExtensionResults" to emptyMap<String,Any>(),
            "response" to mapOf("clientDataJSON" to data.encode(), "authenticatorData" to auth.encode(),
                "signature" to signature, "userHandle" to choice.handle.ifEmpty { null })
        ))
    }
}

/** The native core retains the private key. Only the random ID and SPKI
 * public key are needed for WebAuthn4J to build a none attestation. */
internal class VaultRegistration(private val options: Options, private val client: NativeClient) {
    init { require(options.create) }
    private val hash = client.clientHash(options.clientData(client)).encode()
    val wire: String = json.writeValueAsString(mapOf(
        "origin" to client.origin, "rpId" to options.rp, "clientDataHash" to hash,
        "userHandle" to options.handle, "username" to options.account, "excludeCredentialIds" to options.ids
    ))
    fun response(rows: JsonNode): String {
        require(rows.isArray && rows.size() == 1)
        val row = rows[0]
        require(row.size() == 3 && row.path("clientDataHash").textValue() == hash)
        val item = Record(requireNotNull(row.path("credentialId").textValue()),requireNotNull(options.handle))
        val encoded = requireNotNull(row.path("publicKey").textValue()).decode(91..91)
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded)) as ECPublicKey
        require(key.params.curve.field.fieldSize == 256 && key.encoded.contentEquals(encoded))
        return Ceremony(options,client,item).registration(key,backupEligible=true)
    }
}

/** A dedicated short-lived credential actor. No general login reads or mutations. */
internal class VaultPasskeys(context: Context,
    private val sync: PasskeySync? = context.applicationContext as? PasskeySync) : AutoCloseable {
    private var account: String? = null
    @Volatile private var publishing = false
    private lateinit var request: VaultRequest
    private var staged: Pair<VaultRegistration,String>? = null
    private val process = ProcessBuilder(File(context.applicationInfo.nativeLibraryDir, "libmypass.so").path,
        "--mobile").directory(context.noBackupFilesDir).start()
    private val reader = process.inputStream.buffered()
    private var discovered = emptyList<VaultChoice>()

    private fun send(command: Map<String,Any>): JsonNode {
        val bytes = json.writeValueAsBytes(command)
        try {
            require(bytes.size < 65536)
            process.outputStream.apply { write(bytes); write(10); flush() }
        } finally { bytes.fill(0) }
        val reply = ByteArray(512 * 1024 + 3)
        try {
            for (i in reply.indices) {
                val b = reader.read()
                check(b >= 0)
                if (b == 10) return json.readTree(reply,0,i)
                reply[i] = b.toByte()
            }
            error("Invalid response")
        } finally { reply.fill(0) }
    }

    private fun unlock(password: CharArray) {
        val opened = send(buildMap<String,Any> {
            put("op","portable_unlock")
            put("password",password)
            account?.let { put("account",it) }
        })
        require(opened.isArray && opened.isEmpty)
    }

    fun prepare(password: CharArray, registration: VaultRegistration) {
        account = sync?.linkedAccount()
        unlock(password)
        val rows = send(mapOf("op" to "portable_create","portableRequest" to registration.wire))
        staged = registration to registration.response(rows)
    }

    fun publishAfterVerification(): String {
        val (registration,response) = requireNotNull(staged)
        staged = null
        val rows = send(mapOf("op" to "portable_publish","portableRequest" to registration.wire))
        check(rows.isArray && rows.size() == 1 && rows[0].path("saved").booleanValue())
        VaultPasskeyChanges.saved(sync)
        account?.let { publishSnapshot(it) }
        return response
    }

    // The local commit has already succeeded. Return it to Credential Manager
    // immediately. After commit the child accepts just one bounded exchange.
    private fun publishSnapshot(account: String) {
        val clock = Handler(Looper.getMainLooper())
        val expire = Runnable { process.destroyForcibly() }
        publishing = true
        clock.postDelayed(expire, 15_000)
        try {
            thread(name = "passkey-sync", isDaemon = true) {
                try {
                    sync?.publish(account) { writer, blocks ->
                        DataOutputStream(process.outputStream).use { out ->
                            out.write(writer)
                            blocks.forEach { out.writeInt(it.size - 64); out.write(it) }
                            out.writeInt(0)
                        }
                        DataInputStream(reader).use { input ->
                            val size = input.readInt()
                            check(size in 1..3*1024*1024)
                            ByteArray(size).also { input.readFully(it) }
                        }
                    }
                } catch (_: Exception) {
                    // The normal vault exchange still has the pending change.
                } finally {
                    clock.removeCallbacks(expire)
                    process.destroyForcibly()
                }
            }
        } catch (_: Exception) {
            clock.removeCallbacks(expire)
            process.destroyForcibly()
        }
    }

    fun discover(password: CharArray, query: VaultRequest): List<VaultChoice> {
        unlock(password)
        request = query
        discovered = request.choices(send(mapOf("op" to "portable_discover","portableRequest" to request.wire)))
        return discovered
    }

    fun assertAfterVerification(choice: VaultChoice, password: CharArray?): String {
        require(choice in discovered && (password != null) == choice.reprompt)
        discovered = emptyList()
        val command = mutableMapOf<String,Any>("op" to "portable_assert", "portableRequest" to request.wire,
            "portableItem" to choice.item, "portableRevision" to choice.revision, "portableCredential" to choice.credential)
        if (password != null) command["portablePassword"] = password
        return request.response(choice, send(command))
    }

    override fun close() { if (!publishing) process.destroyForcibly() }
}
