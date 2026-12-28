package dev.mypass

/** Exact local native enrollment settings, independent of the setup key. */
internal class TotpEnrollment private constructor(val algorithm: String, val digits: Int, val period: Int) {
    companion object {
        val DEFAULT = TotpEnrollment("SHA1", 6, 30)
        fun parse(algorithm: String, digits: String, period: String): TotpEnrollment? {
            if (algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512") return null
            val count = when (digits) { "6" -> 6; "8" -> 8; else -> return null }
            if (period.isEmpty() || !period.all { it in '0'..'9' }) return null
            val seconds = period.toIntOrNull()?.takeIf { it in 1..300 } ?: return null
            return TotpEnrollment(algorithm, count, seconds)
        }
    }
}
