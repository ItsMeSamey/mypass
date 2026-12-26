package dev.mypass

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.mypass.core.LocalV2 as Abi

/**
 * Local core v2 wire bytes only. No session, actor, storage, provider or UI
 * authority. The caller owns each direct allocation and must wipe it after
 * its JNI call (including error paths). No secrets or tokens in diagnostics.
 *
 * This deliberately does not adapt the legacy synchronous LocalV1 UI model.
 * It models only the authoritative local v2 operations 1–10; backup and
 * migration paths are not admitted by this Android boundary.
 */
internal object V2Wire {
    const val OK = 0
    const val COMMITTED = 2
    const val MISSING = -10
    private const val REPLY_HEADER = 36
    private const val SUMMARY = 41
    private const val RECEIPT = 49
    private const val MAX_REPLY = Abi.MAX_REQUEST + 64

    internal data class Reply(val status: Int, val promoted: Boolean, val payloadBytes: Int)

    // Only 80 nonsecret bytes survive submit: exact admission, expected
    // session, durable ID, item target, and queried receipt ID. Tokens are
    // still short-lived authority, so wipe when the actor retires the job.
    internal class Pending internal constructor(
        val op: Int, val deadlineMs: Long, private val identity: ByteBuffer
    ) : AutoCloseable {
        private var retired = false
        internal fun field(offset: Int): ByteBuffer {
            check(!retired)
            require(offset >= 0 && offset <= 64 && offset % 16 == 0)
            val span = identity.duplicate()
            span.position(offset).limit(offset + 16)
            return span.slice().asReadOnlyBuffer()
        }
        fun admission(): ByteBuffer = field(0)
        fun expectedSession(): ByteBuffer = field(16)
        fun durableId(): ByteBuffer = field(32)
        fun itemTarget(): ByteBuffer = field(48)
        fun queriedId(): ByteBuffer = field(64)
        override fun close() {
            if (!retired) {
                V2Wire.wipe(identity)
                retired = true
            }
        }
    }

    internal class Frame internal constructor(
        val bytes: ByteBuffer, val pending: Pending
    ) {
        // Immediately after synchronous submit returns, regardless of status.
        // Keep only pending until poll/cancel/recovery has retired the job.
        fun wipeFrame() = V2Wire.wipe(bytes)
    }

    private fun directId(id: ByteBuffer): Boolean =
        id.isDirect && id.capacity() == Abi.ID_BYTES

    private fun zero(b: ByteBuffer, off: Int, n: Int): Boolean {
        for (i in 0 until n) if (b.get(off + i).toInt() != 0) return false
        return true
    }

    private fun matches(a: ByteBuffer, off: Int, b: ByteBuffer): Boolean {
        if (!directId(b) || off < 0 || off > a.capacity() - Abi.ID_BYTES) return false
        var diff = 0
        for (i in 0 until Abi.ID_BYTES)
            diff = diff or (a.get(off + i).toInt() xor b.get(i).toInt())
        return diff == 0
    }

    private fun normalized(b: ByteBuffer): ByteBuffer =
        b.duplicate().apply { clear() }.order(ByteOrder.LITTLE_ENDIAN)

    private fun persistent(op: Int): Boolean =
        op == Abi.CREATE || op in Abi.INSERT..Abi.RESTORE

    private fun payloadLength(op: Int, n: Int): Boolean =
        n in 0..(Abi.MAX_REQUEST - Abi.HEADER_BYTES) && when (op) {
            Abi.CREATE, Abi.UNLOCK -> n in 1..1024
            Abi.LIVE, Abi.TRASH -> n == 0
            Abi.READ_LOCAL, Abi.DELETE, Abi.RESTORE -> n == 32
            Abi.INSERT -> n > 0
            Abi.REPLACE -> n > 32
            Abi.RECONCILE -> n == 16
            else -> false
        }

    /** Construct the exact JNI allocation; callback writes directly into the
     * payload slice, avoiding a second frame-sized copy. The callback must
     * not retain the slice. Rust alone parses item JSON/authenticates data. */
    fun request(
        op: Int,
        admission: ByteBuffer,
        expected: ByteBuffer,
        durable: ByteBuffer,
        nowMs: Long,
        deadlineMs: Long,
        payloadBytes: Int,
        writePayload: (ByteBuffer) -> Unit
    ): Frame {
        require(payloadLength(op, payloadBytes) && nowMs >= 0 &&
            deadlineMs > nowMs && deadlineMs - nowMs <= 120_000L)
        val a = normalized(admission)
        val e = normalized(expected)
        val d = normalized(durable)
        require(directId(a) && directId(e) && directId(d))
        require(!zero(a, 0, 16) && !zero(e, 0, 16))
        require(persistent(op) != zero(d, 0, 16) && !matches(a, 0, d))
        val frame = ByteBuffer.allocateDirect(Abi.HEADER_BYTES + payloadBytes)
            .order(ByteOrder.LITTLE_ENDIAN)
        try {
            frame.putShort(Abi.ABI_MAJOR.toShort())
            frame.put(a).put(e).putLong(deadlineMs)
            frame.put(op.toByte()).put(d)
            check(frame.position() == Abi.HEADER_BYTES)
            val tail = frame.slice().order(ByteOrder.LITTLE_ENDIAN)
            writePayload(tail)
            require(tail.position() == payloadBytes)
            if (op == Abi.READ_LOCAL || op in Abi.REPLACE..Abi.RESTORE) {
                require(!zero(frame, Abi.HEADER_BYTES, 16) &&
                    !zero(frame, Abi.HEADER_BYTES + 16, 16))
            }
            if (op == Abi.RECONCILE) require(!zero(frame, Abi.HEADER_BYTES, 16))
            frame.clear()
            val identity = ByteBuffer.allocateDirect(80)
            try {
                fun retain(to: Int, from: Int) {
                    for (i in 0 until 16) identity.put(to + i, frame.get(from + i))
                }
                retain(0, 2)
                retain(16, 18)
                retain(32, 43)
                if (op in Abi.REPLACE..Abi.RESTORE) retain(48, Abi.HEADER_BYTES)
                if (op == Abi.RECONCILE) retain(64, Abi.HEADER_BYTES)
                return Frame(frame, Pending(op, deadlineMs, identity))
            } catch (failure: Throwable) {
                wipe(identity)
                throw failure
            }
        } catch (failure: Throwable) {
            wipe(frame)
            throw failure
        }
    }

    /**
     * Validate completed reply bytes against the precise admitted metadata
     * and authoritative native monotonic time. No request payload is retained. A successful CREATE receipt is
     * EMPTY, correlated by the original submitted RECONCILE admission and
     * queried durable ID. A missing receipt is status MISSING, not empty OK.
     * The caller supplies the original operation of a RECONCILE, and must
     * retain that operation ID/target under the authenticated vault owner.
     */
    fun reply(
        raw: ByteBuffer, pending: Pending, nowMs: Long,
        originalOperation: Int = 0, originalTarget: ByteBuffer? = null
    ): Reply {
        require(raw.isDirect && raw.capacity() in REPLY_HEADER..MAX_REPLY &&
            nowMs >= 0)
        val b = normalized(raw)
        val op = pending.op
        require(matches(b, 0, pending.admission()))
        val status = b.getInt(16)
        val promoted = !zero(b, 20, 16)
        val size = b.capacity() - REPLY_HEADER
        if (status < 0) {
            require(status in -16..-1 && !promoted && size == 0)
            return Reply(status, false, 0)
        }
        require(status == if (persistent(op)) COMMITTED else OK)
        require(promoted == (op == Abi.CREATE || op == Abi.UNLOCK))
        // Authoritative actor keeps a deadline of zero for a terminal
        // negative error and a committed nonpromotion write receipt.
        // Those correlated outcomes remain useful after the request's
        // deadline. Never extend promotion/disclosure authority.
        if (promoted || !persistent(op)) require(nowMs < pending.deadlineMs)
        if (promoted) {
            require(size == 0 && !matches(b, 20, pending.expectedSession()))
        }
        when (op) {
            Abi.LIVE, Abi.TRASH -> {
                require(size % SUMMARY == 0 && size / SUMMARY <= 4096)
                for (off in REPLY_HEADER until b.capacity() step SUMMARY) {
                    require(!zero(b, off, 16) && !zero(b, off + 16, 16))
                    val flags = b.get(off + 32).toInt() and 255
                    require(flags in 0..3 && ((flags and 1) != 0) == (op == Abi.TRASH))
                    if (op == Abi.LIVE) require(b.getLong(off + 33) == 0L)
                }
            }
            Abi.READ_LOCAL -> require(size in 1..Abi.MAX_REQUEST)
            in Abi.INSERT..Abi.RESTORE -> {
                require(size == RECEIPT && matches(b, REPLY_HEADER, pending.durableId()))
                receiptBody(b)
                if (op != Abi.INSERT) require(matches(b, 52, pending.itemTarget()))
            }
            Abi.RECONCILE -> {
                require(persistent(originalOperation) && !zero(pending.queriedId(), 0, 16))
                if (originalOperation == Abi.CREATE) {
                    require(size == 0 && originalTarget == null)
                } else {
                    require(size == RECEIPT && matches(b, REPLY_HEADER, pending.queriedId()))
                    receiptBody(b)
                    if (originalOperation == Abi.INSERT) require(originalTarget == null)
                    else {
                        require(originalTarget != null && directId(originalTarget))
                        val target = normalized(originalTarget)
                        require(!zero(target, 0, 16) && matches(b, 52, target))
                    }
                }
            }
        }
        return Reply(status, promoted, size)
    }

    private fun receiptBody(b: ByteBuffer) {
        require(!zero(b, 52, 16) && !zero(b, 68, 16) &&
            (b.get(84).toInt() and 255) <= 1)
    }

    /** Wipe all capacity, never just the caller's position/limit. Only
     * call for an allocation owned by this caller, after JNI relinquishes it. */
    fun wipe(buffer: ByteBuffer) {
        require(buffer.isDirect && !buffer.isReadOnly)
        val b = normalized(buffer)
        for (i in 0 until b.capacity()) b.put(i, 0.toByte())
    }
}
