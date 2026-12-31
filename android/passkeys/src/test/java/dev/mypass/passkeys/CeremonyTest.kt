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
    @Test fun vaultRegistrationAndAssertionShareKeyAndBackupEligibility() {
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val options = Options.parse(create,true)
        val registration = VaultRegistration(options,client)
        val wire = json.readTree(registration.wire)
        assertEquals(item.handle,wire["userHandle"].asText())
        val digest = options.clientData(client).digest().encode()
        assertEquals(digest,wire["clientDataHash"].asText())
        val public = pair.public.encoded.encode()
        val staged = """[{"credentialId":"${item.id}","publicKey":"$public","clientDataHash":"$digest"}]"""
        val response = json.readTree(registration.response(json.readTree(staged)))["response"]
        val auth = AttestationObjectConverter(ObjectConverter()).convert(
            response["attestationObject"].asText().decode(1..1024))!!.authenticatorData
        assertTrue(auth.isFlagUV && auth.isFlagUP && auth.isFlagAT && auth.isFlagBE && !auth.isFlagBS)
        val key = requireNotNull(auth.attestedCredentialData)
        assertEquals(item.id,key.credentialId.encode())
        assertArrayEquals(options.clientData(client),response["clientDataJSON"].asText().decode(1..1024))
        for (bad in listOf(staged.replace(digest,nonce),staged.replace(public,nonce))) {
            assertTrue(runCatching { registration.response(json.readTree(bad)) }.isFailure)
        }
        assertTrue(runCatching {
            VaultRegistration(options.copy(ids=setOf(item.id)),client).response(json.readTree(staged))
        }.isFailure)

        val query = Options.parse(get,false)
        val request = VaultRequest(query,client)
        val signedData = query.rp.toByteArray().digest() + byteArrayOf(13,0,0,0,0)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(signedData + query.clientData(client).digest())
            sign()
        }
        val choice = VaultChoice("fixture","revision",item.id,item.handle,"fixture",false)
        val signed = json.readTree("""[{"credentialId":"${item.id}","userHandle":"${item.handle}",
            "authenticatorData":"${signedData.encode()}","signature":"${signature.encode()}"}]""")
        val assertion = json.readTree(request.response(choice,signed))["response"]
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(key.getCOSEKey().publicKey)
            update(assertion["authenticatorData"].asText().decode(37..37) +
                assertion["clientDataJSON"].asText().decode(1..1024).digest())
            verify(assertion["signature"].asText().decode(8..80))
        })
    }
    @Test fun creationReportsResidentKeyAndHonorsExclusions() {
        val options = Options.parse(create.replaceFirst("{", """{"extensions":{"credProps":true},"""),true)
        val key = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair().public as ECPublicKey
        }
        val response = json.readTree(Ceremony(options,client,item).registration(key))
        assertTrue(response["clientExtensionResults"]["credProps"]["rk"].asBoolean())
        assertEquals(-7,response["response"]["publicKeyAlgorithm"].asInt())
        assertTrue(runCatching { Ceremony(options.copy(ids=setOf(item.id)),client,item).registration(key) }.isFailure)
    }
    @Test fun delegatedBrowserUsesSuppliedHashAndReturnsPlaceholderForBothKeyStores() {
        val origin = "https://login.example.org:8443"
        val supplied = ByteArray(32) { (it + 47).toByte() }
        val web = client.copy(web=WebRequest("example.org",origin,supplied.encode()))
        val createOptions = Options.parse(create,true)
        val getOptions = Options.parse(get,false)
        assertNotEquals(getOptions.scope(web),getOptions.scope(client))
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val placeholder = "{}".toByteArray().encode()
        val registration = VaultRegistration(createOptions,web)
        val vault = VaultRequest(getOptions,web)
        for (wire in listOf(registration.wire,vault.wire)) {
            val request = json.readTree(wire)
            assertEquals(origin,request["origin"].asText())
            assertEquals(supplied.encode(),request["clientDataHash"].asText())
        }
        val data = json.readTree("""[{"credentialId":"${item.id}","publicKey":"${pair.public.encoded.encode()}",
            "clientDataHash":"${supplied.encode()}"}]""")
        val device = Ceremony(createOptions,web,item).registration(pair.public as ECPublicKey)
        for (response in listOf(device,registration.response(data))) {
            assertEquals(placeholder,json.readTree(response)["response"]["clientDataJSON"].asText())
        }
        val assertion = Ceremony(getOptions,web,item)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private); update(assertion.signingInput()); sign()
        }
        val response = json.readTree(assertion.assertion(signature))["response"]
        val auth = response["authenticatorData"].asText().decode(37..37)
        assertEquals(placeholder,response["clientDataJSON"].asText())
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(pair.public); update(auth + supplied); verify(signature)
        })
        val portableAuth = auth.clone().apply { this[32] = 13 }
        val portableSignature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private); update(portableAuth + supplied); sign()
        }
        val signed = json.readTree("""[{"credentialId":"${item.id}","userHandle":"${item.handle}",
            "authenticatorData":"${portableAuth.encode()}","signature":"${portableSignature.encode()}"}]""")
        val choice = VaultChoice("fixture","revision",item.id,item.handle,"fixture",false)
        val result = json.readTree(vault.response(choice,signed))["response"]
        assertEquals(placeholder,result["clientDataJSON"].asText())
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(pair.public)
            update(result["authenticatorData"].asText().decode(37..37) + supplied)
            verify(result["signature"].asText().decode(8..80))
        })
    }

    @Test fun delegatedBrowserRejectsIncorrectOriginRpOrHash() {
        for (invalid in listOf("http://example.org","https://evil-example.org","https://example.org.invalid",
            "https://user@example.org","https://example.org/","https://example.org:443",
            "https://example.org#fragment","https://example.org/path","https://example.org?query")) {
            assertTrue(runCatching { WebRequest("example.org",invalid,nonce) }.isFailure)
        }
        assertTrue(runCatching { WebRequest("github.io","https://alice.github.io",nonce) }.isFailure)
        assertTrue(runCatching { WebRequest("example.org","https://example.org",ByteArray(31).encode()) }.isFailure)
        val other = client.copy(web=WebRequest("example.net","https://example.net",nonce))
        assertTrue(runCatching { VaultRequest(Options.parse(get,false),other) }.isFailure)
        assertTrue(runCatching { VaultRegistration(Options.parse(create,true),other) }.isFailure)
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
