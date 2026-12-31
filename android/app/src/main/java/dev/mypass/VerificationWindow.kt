package dev.mypass

/** Bind a returned code to its native absolute window and the receipt's monotonic lifetime. */
internal class VerificationWindow private constructor(
    private val start: Long,
    private val end: Long,
    private val wallAtReceipt: Long,
    private val elapsedAtReceipt: Long,
) {
    val periodMillis get() = end - start
    companion object {
        fun received(startSeconds: Long, endSeconds: Long, wall: Long, elapsed: Long): VerificationWindow {
            require(startSeconds >= 0 && endSeconds <= Long.MAX_VALUE / 1000 && endSeconds > startSeconds)
            val period = endSeconds - startSeconds
            require(period in 1L..300L && startSeconds % period == 0L)
            require(wall >= 0 && elapsed >= 0)
            return VerificationWindow(startSeconds * 1000, endSeconds * 1000, wall, elapsed)
        }
    }

    /** Never renew a returned code's lifetime after a wall-clock rollback or delayed callback. */
    fun remaining(wall: Long, elapsed: Long): Long? {
        if (wallAtReceipt !in start until end || wall !in start until end ||
            wall < wallAtReceipt || elapsed < elapsedAtReceipt) return null
        val left = minOf(end - wall, end - wallAtReceipt - (elapsed - elapsedAtReceipt))
        return left.takeIf { it > 0 }
    }
}

internal class VerificationCode(code: String, val window: VerificationWindow) {
    val digits: CharArray
    init {
        require((code.length == 6 || code.length == 8) && code.all { it in '0'..'9' })
        digits = code.toCharArray()
    }
    fun clear() = digits.fill('\u0000')
}
