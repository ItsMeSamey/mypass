package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class TotpEnrollmentTest {
    @Test fun defaultAndNondefaultSelectionsMatchNativeModel() {
        val defaults = TotpEnrollment.DEFAULT
        assertEquals("SHA1", defaults.algorithm)
        assertEquals(6, defaults.digits)
        assertEquals(30, defaults.period)
        for (algorithm in listOf("SHA1", "SHA256", "SHA512")) {
            for (digits in listOf("6", "8")) {
                for (period in listOf("1", "30", "45", "300")) {
                    val settings = checkNotNull(TotpEnrollment.parse(algorithm, digits, period))
                    assertEquals(algorithm, settings.algorithm)
                    assertEquals(digits.toInt(), settings.digits)
                    assertEquals(period.toInt(), settings.period)
                }
            }
        }
    }

    @Test fun invalidSelectionsCannotEnterNativeEnrollment() {
        for (bad in listOf("", "SHA3", "sha1", "SHA-256"))
            assertNull(TotpEnrollment.parse(bad, "6", "30"))
        for (bad in listOf("", "7", "06", "8.0"))
            assertNull(TotpEnrollment.parse("SHA1", bad, "30"))
        for (bad in listOf("", "0", "301", "-1", "+1", "30.5", "1e2", " 30", "３０", "999999999999999"))
            assertNull(TotpEnrollment.parse("SHA1", "6", bad))
    }
}
