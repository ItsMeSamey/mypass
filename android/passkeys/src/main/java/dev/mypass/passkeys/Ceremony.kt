package dev.mypass.passkeys

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.webauthn4j.converter.AttestationObjectConverter
import com.webauthn4j.converter.AuthenticatorDataConverter
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.data.attestation.AttestationObject
import com.webauthn4j.data.attestation.authenticator.*
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement
import com.webauthn4j.data.extension.authenticator.AuthenticationExtensionAuthenticatorOutput
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.util.Base64
import okhttp3.HttpUrl.Companion.toHttpUrl

internal val json = ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
internal fun ByteArray.encode() = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
internal fun ByteArray.digest() = MessageDigest.getInstance("SHA-256").digest(this)
internal fun String.decode(size: IntRange): ByteArray {
    require(length <= 2048)
    return Base64.getUrlDecoder().decode(this).also { require(it.size in size && it.encode() == this) }
}
private fun JsonNode.text(key: String) = requireNotNull(path(key).textValue())
internal data class NativeClient(val pkg: String, val signer: String) {
    init {
        require(pkg.length <= 255 && pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
        signer.decode(32..32)
    }
    val origin get() = "android:apk-key-hash:$signer"
}

internal data class Options(val rp: String, val challenge: String, val handle: String?, val ids: Set<String>) {
    val create get() = handle != null
    fun scope(client: NativeClient) = "pk1." + "$rp|${client.pkg}|${client.signer}".toByteArray().digest().encode()
    companion object {
        fun parse(raw: String, create: Boolean): Options {
            require(raw.length in 1..32768)
            val input = json.readTree(raw)
            val rp = if (create) input.path("rp").text("id") else input.text("rpId")
            require(rp.length in 3..253 && rp.split('.').all {
                it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
            })
            val host = "https://$rp/".toHttpUrl()
            require(host.host == rp && host.topPrivateDomain() != null &&
                rp.substringAfterLast('.').all { it in 'a'..'z' })
            val challenge = input.text("challenge")
            challenge.decode(16..256)
            val extensions = input.path("extensions")
            require(extensions.isMissingNode || (extensions.isObject && extensions.isEmpty))
            val selection = input.path("authenticatorSelection")
            if (create) {
                require(!input.has("attestation") || input.text("attestation") == "none")
                require(!input.has("attestationFormats"))
                require(selection.isMissingNode || selection.isObject)
                require(!selection.has("authenticatorAttachment") ||
                    selection.text("authenticatorAttachment") == "platform")
                val algorithms = input.path("pubKeyCredParams")
                require(algorithms.isArray && algorithms.any {
                    it.path("type").textValue() == "public-key" && it.path("alg").isInt && it["alg"].intValue() == -7
                })
            }
            val handle = if (create) input.path("user").text("id").also { it.decode(1..64) } else null
            val descriptors = input.path(if (create) "excludeCredentials" else "allowCredentials")
            require(descriptors.isMissingNode || (descriptors.isArray && descriptors.size() <= 64))
            val ids = descriptors.map {
                require(it.text("type") == "public-key")
                it.text("id").also { value -> value.decode(1..1024) }
            }.toSet()
            return Options(rp,challenge,handle,ids)
        }
    }
}

internal data class Record(val id: String, val handle: String) {
    init { id.decode(32..32); handle.decode(1..64) }
    fun accepts(o: Options) = !o.create && (o.ids.isEmpty() || id in o.ids)
    override fun toString() = "Record(redacted)"
}

/** Platform, device-bound ES256. No backup flags, attestation identity or signature counter. */
internal class Ceremony(private val options: Options, client: NativeClient, private val item: Record) {
    private val converter = ObjectConverter()
    private val clientData = json.writeValueAsBytes(linkedMapOf(
        "type" to if (options.create) "webauthn.create" else "webauthn.get",
        "challenge" to options.challenge, "origin" to client.origin, "crossOrigin" to false,
        "androidPackageName" to client.pkg
    ))
    private val rpHash = options.rp.toByteArray().digest()
    private val verified = AuthenticatorData.BIT_UP.toInt() or AuthenticatorData.BIT_UV.toInt()
    private val assertion = AuthenticatorDataConverter(converter).convert(
        AuthenticatorData<AuthenticationExtensionAuthenticatorOutput>(rpHash, verified.toByte(), 0L))
    fun signingInput(): ByteArray {
        check(item.accepts(options))
        return assertion + clientData.digest()
    }
    private fun result(response: Map<String,Any>) = json.writeValueAsString(mapOf(
        "type" to "public-key", "id" to item.id, "rawId" to item.id,
        "authenticatorAttachment" to "platform", "clientExtensionResults" to emptyMap<String,Any>(),
        "response" to response + ("clientDataJSON" to clientData.encode())
    ))
    fun registration(key: ECPublicKey): String {
        require(options.handle == item.handle && item.id !in options.ids)
        val attested = AttestedCredentialData(AAGUID.ZERO,item.id.decode(32..32),
            EC2COSEKey.create(key,COSEAlgorithmIdentifier.ES256))
        val auth = AuthenticatorData<RegistrationExtensionAuthenticatorOutput>(
            rpHash,(verified or AuthenticatorData.BIT_AT.toInt()).toByte(),0L,attested)
        val obj = AttestationObject(auth,NoneAttestationStatement())
        return result(mapOf(
            "attestationObject" to AttestationObjectConverter(converter).convertToBytes(obj).encode(),
            "authenticatorData" to AuthenticatorDataConverter(converter).convert(auth).encode(),
            "publicKey" to key.encoded.encode(), "publicKeyAlgorithm" to -7, "transports" to listOf("internal")
        ))
    }
    fun assertion(signature: ByteArray): String {
        check(item.accepts(options))
        return result(mapOf("authenticatorData" to assertion.encode(),
            "userHandle" to item.handle, "signature" to signature.encode()))
    }
}
