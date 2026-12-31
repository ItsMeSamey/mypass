package com.smallthingz.mysync.client

import org.junit.Assert.*
import org.junit.Test
import java.io.*

class ReviewedWriterTest {
    private val pass = Identity("a".repeat(64), "b".repeat(64), "c".repeat(64))
    private fun header(id: Identity) = ("ORE2" + id.account + id.local + id.epoch).toByteArray()
    private fun confirm(data: ByteArray, out: ByteArrayOutputStream) =
        ReviewedWriter.confirm(DataInputStream(data.inputStream()), DataOutputStream(out), pass)

    @Test fun confirmsOnlyReviewedModeAndExactPass() {
        val out = ByteArrayOutputStream()
        confirm(header(pass), out)
        assertArrayEquals(byteArrayOf(1) + (pass.account + pass.epoch).toByteArray(), out.toByteArray())
    }

    @Test fun neverSendsConfirmationAfterMismatchOrMalformedPrelude() {
        val other = "d".repeat(64)
        val bad = listOf(header(pass.copy(account = other)), header(pass.copy(local = other)),
            header(pass.copy(epoch = other)), header(pass).copyOf(132),
            header(pass).apply { this[3] = '1'.code.toByte() })
        for (bytes in bad) {
            val out = ByteArrayOutputStream()
            assertTrue(runCatching { confirm(bytes, out) }.isFailure)
            assertEquals(0, out.size())
        }
    }
}
