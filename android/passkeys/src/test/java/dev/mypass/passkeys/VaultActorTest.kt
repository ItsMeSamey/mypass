package dev.mypass.passkeys

import com.webauthn4j.converter.AttestationObjectConverter
import com.webauthn4j.converter.util.ObjectConverter
import java.io.File
import java.nio.file.Files
import java.security.Signature
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** Real Kotlin ↔ Rust messages. OS caller identity and biometrics are tested separately. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VaultActorTest {
    @Test fun stagedRegistrationThenSignatureAfterReopen() = roundTrip(false)
    @Test fun browserHashSurvivesRegistrationAndSignInAfterReopen() = roundTrip(true)

    private fun roundTrip(browser: Boolean) {
        val actor = System.getenv("MYPASS_TEST_ACTOR").orEmpty()
        assumeTrue("Set MYPASS_TEST_ACTOR to a host mypass-sync build", actor.isNotEmpty())
        require(File(actor).isAbsolute && File(actor).canExecute())
        val app = RuntimeEnvironment.getApplication()
        val original = app.applicationInfo.nativeLibraryDir
        val dir = Files.createTempDirectory(app.cacheDir.toPath(), "actor-").toFile()
        val signerId = ByteArray(32) { it.toByte() }.encode()
        val origin = "https://login.example.org"
        fun webData(op: String, challenge: String) =
            """{"type":"webauthn.$op","challenge":"$challenge","origin":"$origin","crossOrigin":false}""".toByteArray()
        fun client(op: String, challenge: String) = if (browser)
            NativeClient("com.android.chrome", signerId, WebRequest("example.org", origin, webData(op, challenge).digest().encode()))
        else NativeClient("org.example.test", signerId)
        val password = "synthetic vault".toCharArray()
        val handle = "test-account".toByteArray().encode()
        val create = Options.parse("""{"challenge":"${ByteArray(32) { 1 }.encode()}",
            "rp":{"id":"example.org","name":"Example"},
            "user":{"id":"$handle","name":"fixture","displayName":"Fixture"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}]}""", true)
        val get = Options.parse("""{"rpId":"example.org","challenge":"${ByteArray(32) { 2 }.encode()}"}""", false)
        try {
            Files.createSymbolicLink(dir.resolve("libmypass.so").toPath(), File(actor).toPath())
            app.applicationInfo.nativeLibraryDir = dir.path
            val main = ProcessBuilder(actor,"--mobile").directory(app.noBackupFilesDir).start()
            try {
                val reader = main.inputStream.bufferedReader()
                fun call(command: String) = main.outputStream.run {
                    write((command + "\n").toByteArray())
                    flush()
                    json.readTree(requireNotNull(reader.readLine()))
                }
                assertTrue(call("""{"op":"create","password":"synthetic vault"}""").isEmpty)
                val generation = VaultPasskeyChanges.revision
                val creator = client("create", create.challenge)
                val user = client("get", get.challenge)
                val request = VaultRegistration(create, creator)
                VaultPasskeys(app).use { it.prepare(password, request) }
                assertEquals(generation, VaultPasskeyChanges.revision)
                VaultPasskeys(app).use { assertTrue(it.discover(password, VaultRequest(get, user)).isEmpty()) }
                val released = CountDownLatch(1)
                val result = CompletableFuture<ByteArray>()
                val sync = if (!browser) null else object : PasskeySync {
                    override fun linkedAccount() = "a".repeat(64)
                    override fun saved() {}
                    override fun publish(account: String, seal: (ByteArray, List<ByteArray>) -> ByteArray) {
                        try {
                            check(account == linkedAccount())
                            // Credential Manager should finish even if the writer is still waiting.
                            check(released.await(5, TimeUnit.SECONDS))
                            result.complete(seal("b".repeat(64).toByteArray(), emptyList()))
                        } catch (e: Throwable) {
                            result.completeExceptionally(e)
                        }
                    }
                }
                val registration = VaultPasskeys(app, sync).use {
                    it.prepare(password, request)
                    json.readTree(it.publishAfterVerification())
                }
                released.countDown()
                if (browser) {
                    val packet = result.get(10, TimeUnit.SECONDS)
                    assertArrayEquals("MYPASS\u0003\u0002".toByteArray(), packet.copyOf(8))
                    assertFalse(String(packet, Charsets.ISO_8859_1).contains("example.org"))
                }
                assertEquals(generation + 1, VaultPasskeyChanges.revision)
                if (browser) assertEquals("e30", registration["response"]["clientDataJSON"].textValue())
                assertTrue(call("""{"op":"refreshVault"}""").isEmpty)
                val items = call("""{"op":"portable_local","portableLocal":{"list":{"offset":0}}}""")
                assertEquals(1, items[0]["total"].intValue())
                assertEquals("login", items[0]["rows"][0]["category"].textValue())
                val attestation = AttestationObjectConverter(ObjectConverter()).convert(
                    registration["response"]["attestationObject"].textValue().decode(1..1024))!!
                val data = attestation.authenticatorData
                assertTrue(data.isFlagUP && data.isFlagUV && data.isFlagBE && !data.isFlagBS)
                assertArrayEquals("example.org".toByteArray().digest(), data.rpIdHash)
                val key = requireNotNull(data.attestedCredentialData)
                assertEquals(key.credentialId.encode(), registration["id"].textValue())
                VaultPasskeys(app).use { signer ->
                    val choice = signer.discover(password, VaultRequest(get, user)).single()
                    assertEquals(registration["id"].textValue(),choice.credential)
                    val signed = json.readTree(signer.assertAfterVerification(choice,null))["response"]
                    val auth = signed["authenticatorData"].textValue().decode(37..37)
                    assertEquals(0x0d,auth[32].toInt())
                    assertEquals(handle,signed["userHandle"].textValue())
                    assertEquals(if (browser) "e30" else get.clientData(user).encode(), signed["clientDataJSON"].textValue())
                    val clientData = if (browser) webData("get", get.challenge) else get.clientData(user)
                    assertTrue(Signature.getInstance("SHA256withECDSA").run {
                        initVerify(key.getCOSEKey().publicKey)
                        update(auth + clientData.digest())
                        verify(signed["signature"].textValue().decode(8..80))
                    })
                }
            } finally { main.destroyForcibly() }
        } finally {
            password.fill('\u0000')
            app.applicationInfo.nativeLibraryDir = original
            dir.deleteRecursively()
        }
    }
}
