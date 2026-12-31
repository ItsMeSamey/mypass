package dev.mypass

import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class AuthenticatorTransferTest {
    private fun field(tag: Int, bytes: ByteArray) = byteArrayOf(tag.toByte(), bytes.size.toByte()) + bytes

    private fun item(name: String, type: Int = 2, alg: Int = 1, digits: Int = 1) =
        field(10, field(10, "1234567890".toByteArray()) + field(18, name.toByteArray()) +
            field(26, "Demo".toByteArray()) + byteArrayOf(32, alg.toByte(), 40, digits.toByte(), 48, type.toByte()))

    private fun qr(items: ByteArray, size: Int = 1, index: Int = 0, batch: Int = 7): String {
        val message = items + byteArrayOf(16, 1, 24, size.toByte(), 32, index.toByte(), 40, batch.toByte())
        val data = Base64.getEncoder().encodeToString(message).replace("=", "%3D").replace("+", "%2B").replace("/", "%2F")
        return "otpauth-migration://offline?data=$data"
    }

    @Test fun ordersPagesCountsUnsupportedAndClearsBuffers() {
        val transfer = AuthenticatorTransfer()
        transfer.add(qr(item("last", alg = 3, digits = 2), size = 2, index = 1))
        assertFalse(transfer.complete)
        assertEquals(2, transfer.expected)
        assertTrue(transfer.entries.isEmpty())
        transfer.add(qr(item("Demo:first") + item("counter", type = 1) + item("second", alg = 2), size = 2))
        assertTrue(transfer.complete)
        assertEquals(1, transfer.unsupported)
        val entries = transfer.entries
        assertEquals(listOf("first", "second", "last"), entries.map { it.account })
        assertEquals(listOf("SHA1", "SHA256", "SHA512"), entries.map { it.settings.algorithm })
        assertEquals(8, entries.last().settings.digits)
        assertTrue(entries.all { it.issuer == "Demo" && it.settings.period == 30 })
        assertTrue(entries.all { it.seed.contentEquals("GEZDGNBVGY3TQOJQ".toCharArray()) })
        assertEquals("Account(redacted)", entries.first().toString())
        transfer.clear()
        assertTrue(entries.all { it.seed.all { c -> c == '\u0000' } })
        assertFalse(transfer.complete)
        assertEquals(0, transfer.received)
    }

    @Test fun duplicateAndMalformedPagesNeverPartiallyReplaceABatch() {
        val transfer = AuthenticatorTransfer()
        val first = qr(item("one"), size = 2)
        transfer.add(first)
        val invalid = listOf(first, qr(item("two"), 2, 1, 99), qr(item("two"), 3, 1),
            qr(item("two"), 2, 2), qr(item("two") + byteArrayOf(10, 127), 2, 1),
            qr(item("two") + byteArrayOf(16, 1), 2, 1), qr(item(""), 2, 1),
            qr(ByteArray(11) { -1 }, 2, 1), first + "&other=1", first + "%XX",
            "otpauth-migration://offline?data=" + "A".repeat(4096), "otpauth://totp/other")
        for (uri in invalid) {
            assertThrows(IllegalArgumentException::class.java) { transfer.add(uri) }
            assertEquals(1, transfer.received)
            assertFalse(transfer.complete)
        }
        transfer.add(qr(item("two"), 2, 1))
        assertEquals(listOf("one", "two"), transfer.entries.map { it.account })
        transfer.clear()
    }

    @Test fun unsupportedAccountsAreNotSilentlyConverted() {
        val transfer = AuthenticatorTransfer()
        transfer.add(qr(item("counter", type = 1) + item("unknown", alg = 4) + item("other", digits = 3)))
        assertTrue(transfer.complete)
        assertEquals(3, transfer.unsupported)
        assertTrue(transfer.entries.isEmpty())
        transfer.clear()
    }

    @Test fun loginQrRetainsOneAccountAndNeverGuessesAmongSeveral() {
        val uri = "otpauth://totp/Mail:alex?secret=GEZDGNBVGY3TQOJQ&issuer=Mail"
        assertEquals(uri, AuthenticatorTransfer.setupFromQr(uri))
        val source = qr(item("test+account@work.example", alg = 3, digits = 2))
        val parsed = AuthenticatorTransfer()
        parsed.add(requireNotNull(AuthenticatorTransfer.setupFromQr(source)))
        val account = parsed.entries.single()
        assertEquals("test+account@work.example", account.account)
        assertEquals("SHA512", account.settings.algorithm)
        assertEquals(8, account.settings.digits)
        assertEquals(30, account.settings.period)
        assertTrue(account.seed.contentEquals("GEZDGNBVGY3TQOJQ".toCharArray()))
        parsed.clear()
        assertThrows(IllegalStateException::class.java) { account.setupUri() }
        assertNull(AuthenticatorTransfer.setupFromQr(qr(item("first") + item("second"))))
        assertNull(AuthenticatorTransfer.setupFromQr(qr(item("first") + item("hotp", type = 1))))
        assertNull(AuthenticatorTransfer.setupFromQr(qr(item("first"), size = 2)))
        assertNull(AuthenticatorTransfer.setupFromQr("not a code"))
    }

    @Test fun standardSetupLinkPreservesPlusAndCustomSettings() {
        val transfer = AuthenticatorTransfer()
        val url = "otpauth://totp/Demo:alex+work?issuer=Demo&algorithm=SHA256&digits=8&period=60&secret=GEZDGNBVGY3TQOJQ"
        transfer.add(url)
        val result = transfer.entries.single()
        assertEquals("alex+work", result.account)
        assertEquals("SHA256", result.settings.algorithm)
        assertEquals(8, result.settings.digits)
        assertEquals(60, result.settings.period)
        transfer.clear()
        for (bad in listOf(url + "&issuer=Other", url + "&secret=BAD", url + "%00",
            url + "&counter=1", url + "#bad", url.dropLast(3))) {
            val error = assertThrows(IllegalArgumentException::class.java) { transfer.add(bad) }
            assertFalse(error.message.orEmpty().contains("GEZD"))
            assertTrue(transfer.entries.isEmpty())
        }
        transfer.add(url.replace("totp/", "hotp/") + "&counter=1")
        assertEquals(1, transfer.unsupported)
        assertTrue(transfer.entries.isEmpty())
        transfer.clear()
    }
}
