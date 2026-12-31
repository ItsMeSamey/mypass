package dev.mypass.passkeys

import org.junit.Assert.*
import org.junit.Test

class VaultRequestTest {
    private val client = NativeClient("org.example.test",ByteArray(32) { it.toByte() }.encode())
    private val nonce = ByteArray(32) { 7 }.encode()
    private val options = Options.parse("""{"rpId":"example.org","challenge":"$nonce",
        "allowCredentials":[{"id":"AQIDBA","type":"public-key"}]}""", false)
    private val item = ByteArray(16) { 11 }.encode()
    private val revision = ByteArray(16) { 12 }.encode()
    private val rows = """[{"itemId":"$item","revisionId":"$revision","credentialId":"AQIDBA",
        "userHandle":"","rpId":"example.org","username":"synthetic","displayName":"Fixture","reprompt":true}]"""

    @Test fun vaultAssertionBindsExactClientDataAndCredential() {
        val request = VaultRequest(options,client)
        val data = options.clientData(client)
        val wire = json.readTree(request.wire)
        assertEquals(client.origin,wire["origin"].asText())
        assertEquals(data.digest().encode(),wire["clientDataHash"].asText())
        assertEquals("AQIDBA",wire["allowCredentialIds"][0].asText())
        val choice = request.choices(json.readTree(rows)).single()
        assertTrue(choice.name.isEmpty() && choice.reprompt)
        val auth = ("example.org".toByteArray().digest()+byteArrayOf(29,0,0,0,0)).encode()
        val signed = """[{"credentialId":"AQIDBA","userHandle":"","authenticatorData":"$auth",
            "signature":"${ByteArray(70).encode()}"}]"""
        val result = json.readTree(request.response(choice,json.readTree(signed)))["response"]
        assertEquals(data.encode(),result["clientDataJSON"].asText())
        assertTrue(result["userHandle"].isNull)
        for (bad in listOf(signed.replace("AQIDBA","AQIDBQ"),signed.replace(auth,ByteArray(37).encode()))) {
            assertTrue(runCatching { request.response(choice,json.readTree(bad)) }.isFailure)
        }
        for (bad in listOf(rows.replace("AQIDBA","AQIDBQ"),rows.replace("example.org","other.example.org"))) {
            assertTrue(runCatching { request.choices(json.readTree(bad)) }.isFailure)
        }
        assertTrue(runCatching {
            VaultRequest(options.copy(ids=emptySet()),client).choices(json.readTree(rows))
        }.isFailure)
    }

    @Test fun deviceCredentialsRemainReadableAfterMultiAccountUpgrade() {
        val id = ByteArray(32) { 1 }
        val handle = ByteArray(64) { 2 }
        val old = SavedKey.unpack("slot",id+handle,true)
        val next = SavedKey.unpack("next",id+64.toByte()+handle+"Fixture".toByteArray(),false)
        assertEquals(old.record,next.record)
        assertEquals("Fixture",next.name)
        assertTrue(runCatching { SavedKey.unpack("next",id+65.toByte()+handle,false) }.isFailure)
    }
}
