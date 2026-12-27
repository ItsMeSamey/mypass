package dev.mypass.passkeys

import com.webauthn4j.converter.AttestationObjectConverter
import com.webauthn4j.converter.util.ObjectConverter
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

class CeremonyTest {
    private val client = NativeClient("org.example.test",ByteArray(32) { it.toByte() }.encode())
    private val item = Record(ByteArray(32) { (it+1).toByte() }.encode(),"test-account".toByteArray().encode())
    private val nonce = ByteArray(32) { (it+2).toByte() }.encode()
    private val create = """{"challenge":"$nonce","rp":{"id":"example.org","name":"Example"},
        "user":{"id":"${item.handle}","name":"fixture","displayName":"Fixture"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
    private val get = """{"challenge":"$nonce","rpId":"example.org",
        "allowCredentials":[{"type":"public-key","id":"${item.id}"}]}"""

    @Test fun registrationAndAssertionInteroperate() {
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val registration = Ceremony(Options.parse(create,true),client,item).registration(pair.public as ECPublicKey)
        val response = json.readTree(registration)["response"]
        val attestation = AttestationObjectConverter(ObjectConverter()).convert(
            response["attestationObject"].asText().decode(1..1024))!!
        val data = attestation.authenticatorData
        assertEquals("none",attestation.format)
        assertTrue(data.isFlagUV && data.isFlagUP && data.isFlagAT && !data.isFlagBE && !data.isFlagBS)
        assertArrayEquals("example.org".toByteArray().digest(),data.rpIdHash)
        val key = requireNotNull(data.attestedCredentialData)
        assertEquals(item.id,key.credentialId.encode())
        val assertion = Ceremony(Options.parse(get,false),client,item)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(assertion.signingInput())
            sign()
        }
        val result = json.readTree(assertion.assertion(signature))["response"]
        val auth = result["authenticatorData"].asText().decode(37..37)
        val clientData = result["clientDataJSON"].asText().decode(1..1024)
        assertEquals("webauthn.get",json.readTree(clientData)["type"].asText())
        assertEquals("android:apk-key-hash:${client.signer}",json.readTree(clientData)["origin"].asText())
        assertEquals(nonce,json.readTree(clientData)["challenge"].asText())
        assertEquals(5,auth[32].toInt())
        assertEquals(item.handle,result["userHandle"].asText())
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(key.getCOSEKey().publicKey)
            update(auth + clientData.digest())
            verify(result["signature"].asText().decode(1..128))
        })
    }
    @Test fun rejectInvalidOptions() {
        for (domain in listOf("co.uk","EXAMPLE.org","localhost","10.0.0.1","example.org/path","evil.org@ok.org",
            "example.org:8443","example.org.")) {
            assertTrue(runCatching { Options.parse(get.replace("example.org",domain),false) }.isFailure)
        }
        for (bad in listOf(create.replace(nonce,"AAAA"),create.replace("-7","-257"),
            create.replaceFirst("{","{\"challenge\":\"$nonce\","),create + "{}",
            create.replaceFirst("{","{\"extensions\":{\"appid\":true},"))) {
            assertTrue(runCatching { Options.parse(bad,true) }.isFailure)
        }
        val valid = Options.parse(get,false)
        assertFalse(item.accepts(valid.copy(ids=setOf("different"))))
        assertNotEquals(valid.scope(client),valid.scope(client.copy(pkg="org.example.other")))
        assertNotEquals(valid.scope(client),valid.scope(client.copy(signer=ByteArray(32).encode())))
    }
    @Test fun associationRequiresExactDelegateAndCertificate() {
        val fingerprint = client.signer.decode(32..32).toHexString().uppercase().chunked(2).joinToString(":")
        val doc = """[{"relation":["delegate_permission/common.get_login_creds"],
           "target":{"namespace":"android_app","package_name":"org.example.test","sha256_cert_fingerprints":["$fingerprint"]}}]"""
        assertTrue(Association.matches(doc.toByteArray(),client))
        for (bad in listOf(doc.replace("login_creds","urls"),doc.replace("example","examples"),
            doc.replace(fingerprint,"invalid"),doc.replace("android_app","web"))) {
            assertFalse(Association.matches(bad.toByteArray(),client))
        }
        for (ip in listOf("127.0.0.1","192.168.1.2","169.254.169.254","::1","10.0.0.2","100.64.0.1"))
            assertFalse(Association.allowed(InetAddress.getByName(ip)))
    }
}
