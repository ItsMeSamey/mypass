package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class VerificationWindowTest {
    @Test fun delayedRevealAndCopyCannotUsePreviousStep() {
        val w = VerificationWindow.received(0, 30, 29_900, 1_000)
        assertEquals(100L, w.remaining(29_900, 1_000))
        assertEquals(1L, w.remaining(29_999, 1_099))
        assertNull(w.remaining(30_000, 1_100))
        assertNull(w.remaining(30_050, 1_150))
        assertNull(w.remaining(90_000, 61_100))
    }

    @Test fun deliveryAlreadyExpiredCanNeverBecomeUsable() {
        val w = VerificationWindow.received(0, 30, 30_001, 1_000)
        assertNull(w.remaining(30_001, 1_000))
        assertNull(w.remaining(29_950, 1_001))
    }

    @Test fun monotonicDelayAndWallJumpsCannotRenewLifetime() {
        val w = VerificationWindow.received(30, 60, 59_500, 1_000)
        assertEquals(100L, w.remaining(59_600, 1_400))
        assertEquals(100L, w.remaining(59_900, 1_050))
        assertNull(w.remaining(59_499, 1_001))
        assertNull(w.remaining(59_501, 1_500))
        assertNull(w.remaining(60_001, 1_001))
        assertNull(w.remaining(59_501, 999))
    }

    @Test fun exactNativePeriodAndDigitsAreRequired() {
        for ((start, end) in listOf(-1L to 29L, 30L to 30L, 60L to 30L, 0L to 301L,
            1L to 31L, 0L to Long.MAX_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) { VerificationWindow.received(start, end, 0, 0) }
        }
        val w = VerificationWindow.received(300, 600, 300_000, 1)
        assertEquals(300_000L, w.remaining(300_000, 1))
        for (bad in listOf("12345", "1234567", "123456789", "12345a", "１２３４５６")) {
            assertThrows(IllegalArgumentException::class.java) { VerificationCode(bad,w) }
        }
        for (valid in listOf("123456", "12345678")) {
            val code = VerificationCode(valid,w)
            assertArrayEquals(valid.toCharArray(), code.digits)
            code.clear()
            assertTrue(code.digits.all { it == '\u0000' })
        }
    }
}
