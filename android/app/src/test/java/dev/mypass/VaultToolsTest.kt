package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class VaultToolsTest {
    @Test fun generatorHonorsBounds() {
        for (length in listOf(12, 24, 64)) {
            val result = PasswordGenerator.generate(length)
            assertEquals(length, result.size)
            assertTrue(result.all { it.code in 33..126 })
        }
        for (invalid in listOf(11, 65)) assertTrue(runCatching { PasswordGenerator.generate(invalid) }.isFailure)
    }

    @Test fun categoriesRoundTrip() {
        for (kind in NoteKind.entries) {
            val row = NoteRow("fixture", kind.prefix + "Example", false, false)
            assertEquals(kind, row.kind)
            assertEquals("Example", row.title)
        }
    }
}
