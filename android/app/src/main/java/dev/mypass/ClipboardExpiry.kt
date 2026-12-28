package dev.mypass

import android.content.ClipboardManager
import android.os.Looper

/** One process-local receipt, never clipboard text or persistent preference state.
 * Android restricts clipboard reads while unfocused; retry only on real focus.
 */
internal class ClipboardExpiry {
    companion object {
        const val TAG = "dev.mypass.tag"
        val process = ClipboardExpiry()
    }
    private data class Receipt(val tag: String, val recorded: Long, val deadline: Long,
                               val codeWindow: VerificationWindow?)
    private var current: Receipt? = null

    fun record(tag: String, elapsed: Long, lifetime: Long, codeWindow: VerificationWindow?) {
        check(Looper.myLooper() === Looper.getMainLooper())
        require(tag.isNotEmpty() && elapsed >= 0 && lifetime in 1..30_000L)
        current = Receipt(tag, elapsed, Math.addExact(elapsed, lifetime), codeWindow)
    }

    /** Returns time to the next check only while focused and not yet due. */
    fun tick(focused: Boolean, wall: Long, elapsed: Long, clipboard: () -> ClipboardManager): Long? {
        check(Looper.myLooper() === Looper.getMainLooper())
        if (!focused) return null
        val receipt = current ?: return null
        val remaining = if (elapsed < receipt.recorded) 0L else receipt.deadline - elapsed
        val codeRemaining = receipt.codeWindow?.let { it.remaining(wall, elapsed) ?: 0L }
        val wait = minOf(remaining, codeRemaining ?: remaining)
        if (wait > 0) return wait
        try {
            val service = clipboard()
            // A null description can also mean access denied; retain the receipt
            // without polling or making assumptions about the actual clipboard.
            val description = service.primaryClipDescription ?: return null
            if (current !== receipt) return null
            // Android has no atomic cross-process compare-and-clear operation.
            // Inspect the exact current own tag immediately before clearing.
            if (description.extras?.getString(TAG) == receipt.tag) service.clearPrimaryClip()
            if (current === receipt) current = null
        } catch (_: SecurityException) { /* retry on next genuine focus */ }
        return null
    }
}
