package com.smallthingz.mysync.client

import java.io.DataInputStream
import org.junit.Assert.*
import org.junit.Test

class VaultChannelTest {
    @Test fun v17ReadsOnlyTheCanonicalWriterPrefix() {
        val writer = "a1".repeat(32)
        val input = DataInputStream((writer + "x").byteInputStream())
        assertArrayEquals(writer.toByteArray(), VaultChannel.readWriter(input))
        assertEquals('x'.code, input.read())
        for (bad in listOf(writer.drop(1), writer.uppercase(), "z".repeat(64))) {
            assertTrue(runCatching { VaultChannel.readWriter(DataInputStream(bad.byteInputStream())) }.isFailure)
        }
    }
}
